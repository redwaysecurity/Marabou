import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { scanWorkerEdges } from '../../src/reachability/framework/worker-edges.js';
import { computeLoadClosure } from '../../src/reachability/analysis/load-closure.js';
import { extractImports } from '../../src/reachability/analysis/import-extract.js';

/** Call edges for web workers: the start of the script and the delivery of its messages. */
let dir: string;
const write = async (rel: string, text: string): Promise<string> => {
  const f = path.join(dir, rel);
  await fs.mkdir(path.dirname(f), { recursive: true });
  await fs.writeFile(f, text);
  return f;
};
const WRAPPER = `export class CorsWorker extends Worker {
  constructor(url, options) {
    const objectURL = URL.createObjectURL(new Blob([\`importScripts(\${JSON.stringify(url.toString())});\`]));
    super(objectURL, options);
  }
}
`;
const WORKER = `self.onmessage = (event) => { self.postMessage(event.data); };\n`;

beforeAll(async () => {
  dir = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-worker-edges-')));
});
afterAll(async () => {
  await fs.rm(dir, { recursive: true, force: true });
});

const kinds = (edges: Awaited<ReturnType<typeof scanWorkerEdges>>): string[] =>
  edges.map((e) => `${e.model.trigger.kind}:${path.basename(e.caller.file)}>${path.basename(e.callee.file)}`).sort();

describe('worker call edges', () => {
  it('new Worker(new URL(literal, import.meta.url)): page → worker script → its onmessage handler', async () => {
    const main = await write('a/main.js', `function start() { return new Worker(new URL('./w.js', import.meta.url)); }\nstart();\n`);
    const w = await write('a/w.js', WORKER);
    const edges = await scanWorkerEdges([main, w]);
    expect(kinds(edges)).toEqual(['worker-message-handler:w.js>w.js', 'worker-start:main.js>w.js']);
    const start = edges.find((e) => e.model.trigger.kind === 'worker-start')!;
    // From the function holding the construction, with the construction as the site.
    expect([start.caller.startLine, start.site?.startLine]).toEqual([1, 1]);
    expect(start.caller.startCol).toBe(1);
  });

  it('a wrapper the load closure accepted gets the same start edge from its construction site', async () => {
    const wrapper = await write('b/CorsWorker.js', WRAPPER);
    const main = await write('b/main.js', `import { CorsWorker as W } from './CorsWorker';\nconst w = new W(new URL('./w.js', import.meta.url));\n`);
    const w = await write('b/w.js', WORKER);
    const accepted = [{ file: wrapper, name: 'CorsWorker', importers: { [main]: ['./CorsWorker'] } }];
    expect(kinds(await scanWorkerEdges([main, wrapper, w], [], accepted))).toEqual(['worker-message-handler:w.js>w.js', 'worker-start:main.js>w.js']);
  });

  it('a wrapper that failed the every-use check gets NO edge (today\'s behaviour)', async () => {
    const wrapper = await write('c/CorsWorker.js', WRAPPER);
    const main = await write('c/main.js', `import { CorsWorker } from './CorsWorker';\nconst w = new CorsWorker(new URL('./w.js', import.meta.url));\n`);
    const w = await write('c/w.js', WORKER);
    expect(await scanWorkerEdges([main, wrapper, w], [], [])).toEqual([]);
  });

  it('a non-literal URL names no script: no edge', async () => {
    const main = await write('d/main.js', `export const start = (u) => new Worker(u);\n`);
    const w = await write('d/w.js', WORKER);
    expect(await scanWorkerEdges([main, w])).toEqual([]);
  });

  it('`onmessage =` is a worker handler only in a script that is started as one', async () => {
    const page = await write('e/page.js', `self.onmessage = (event) => { console.log(event.data); };\n`);
    expect(await scanWorkerEdges([page])).toEqual([]);
    // A script the closure lists as started on its own (a copied or served worker).
    expect(kinds(await scanWorkerEdges([page], [page]))).toEqual(['worker-message-handler:page.js>page.js']);
  });

  it('a locally declared Worker class is not the browser\'s', async () => {
    const main = await write('f/main.js', `class Worker { constructor(u) { this.u = u; } }\nnew Worker(new URL('./w.js', import.meta.url));\n`);
    const w = await write('f/w.js', WORKER);
    expect((await scanWorkerEdges([main, w])).filter((e) => e.model.trigger.kind === 'worker-start')).toEqual([]);
  });
});

describe('a class that extends Worker', () => {
  it('`super(blobUrl)` makes it a blob-URL wrapper; `super(url)` starts an unknown local script', () => {
    expect(extractImports(WRAPPER).blobWorkerWrappers).toEqual(['CorsWorker']);
    const passthrough = extractImports(`export class W extends Worker { constructor(u) { super(u); } }`);
    expect(passthrough.blobWorkerWrappers).toBeUndefined();
    expect(passthrough.hasOpaqueLocalDynamic).toBe(true);
  });

  it('the closure reports an accepted wrapper with its importers, and drops it when a use is not a literal URL', async () => {
    const root = path.join(dir, 'g');
    await write('g/package.json', '{ "name": "g", "version": "1.0.0" }');
    await fs.mkdir(path.join(root, 'node_modules'), { recursive: true });
    const wrapper = await write('g/src/CorsWorker.js', WRAPPER);
    const main = await write('g/src/main.js', `import { CorsWorker } from './CorsWorker';\nnew CorsWorker(new URL('./w.js', import.meta.url));\n`);
    await write('g/src/w.js', WORKER);
    const ok = await computeLoadClosure([main], root, { platform: 'web' });
    expect(ok.alignment.wrappers).toEqual([{ file: wrapper, name: 'CorsWorker', importers: { [main]: ['./CorsWorker'] } }]);
    expect(ok.alignment.roots).toContain(path.join(root, 'src/w.js'));
    await fs.writeFile(main, `import { CorsWorker } from './CorsWorker';\nexport const start = (u) => new CorsWorker(u);\n`);
    const bad = await computeLoadClosure([main], root, { platform: 'web' });
    expect(bad.alignment.wrappers).toBeUndefined();
  });
});
