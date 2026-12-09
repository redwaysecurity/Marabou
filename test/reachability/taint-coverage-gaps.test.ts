import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { detectSources } from '../../src/reachability/taint/sources.js';
import { withWorkerEntries, workerEntryFiles } from '../../src/reachability/entrypoints/workers.js';

/** Source/sink gaps found by the 2026-12-07 corpus-coverage round, one block per gap. */
const dirs: string[] = [];
afterAll(async () => {
  for (const d of dirs) await fs.rm(d, { recursive: true, force: true });
});
async function detect(code: string, name = 'server.js') {
  const dir = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-cov-')));
  dirs.push(dir);
  const file = path.join(dir, name);
  await fs.writeFile(file, code);
  return detectSources([file], { platform: 'web', networkSources: true });
}
const labels = async (code: string, name?: string) => (await detect(code, name)).hits.map((h) => `${h.taxonomy}|${h.label}|${h.line}`);

describe('a response WRITE is not a network source', () => {
  it('res.status().json(data), Response.json(data) and reply.json(x) are not sources; a body read still is', async () => {
    const l = await labels(
      [
        'export default async function handler(req, res) {',
        "  const upstream = await fetch('https://u.example.test');",
        '  const data = await upstream.json();', // 3: a READ
        '  res.status(200).json({ data });', // 4: a WRITE
        '  return Response.json({ ok: true });', // 5: a WRITE
        '}',
      ].join('\n'),
    );
    const net = l.filter((x) => x.startsWith('react-native:network'));
    expect(net.some((x) => x.endsWith('|3'))).toBe(true);
    expect(net.some((x) => x.endsWith('|4') || x.endsWith('|5'))).toBe(false);
  });
});

describe('workers: entry points and sources', () => {
  it('a worker and a service worker started by relative URL are entry points; a file nobody starts is not', async () => {
    const dir = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-cov-w-')));
    dirs.push(dir);
    const f = (n: string) => path.join(dir, n);
    await fs.writeFile(f('main.js'), "const w = new Worker(new URL('./worker.js', import.meta.url));\nnavigator.serviceWorker.register(new URL('./sw.js', import.meta.url));\n");
    await fs.writeFile(f('worker.js'), 'self.onmessage = () => {};\n');
    await fs.writeFile(f('sw.js'), "self.addEventListener('fetch', () => {});\n");
    await fs.writeFile(f('other.js'), 'export const x = 1;\n');
    const files = ['main.js', 'worker.js', 'sw.js', 'other.js'].map(f);
    expect((await workerEntryFiles(files)).map((x) => path.basename(x)).sort()).toEqual(['sw.js', 'worker.js']);
    expect((await withWorkerEntries([f('main.js')], files)).map((x) => path.basename(x))).toEqual(['main.js', 'worker.js', 'sw.js']);
    expect(await withWorkerEntries([f('main.js')], [f('main.js'), f('other.js')])).toEqual([f('main.js')]);
  });

  it('self.onmessage / onmessage assignment: event.data is a source', async () => {
    const l = await labels("self.onmessage = (event) => {\n  run(event.data.tpl);\n};\nonmessage = function (e) {\n  run(e.data);\n};\n", 'worker.js');
    expect(l.filter((x) => x.startsWith('web-client:message|worker message event')).length).toBe(2);
  });

  it("a service worker's fetch event: event.request / event.request.url is a source", async () => {
    const l = await labels("self.addEventListener('fetch', (event) => {\n  const url = new URL(event.request.url);\n  respond(url);\n});\n", 'sw.js');
    expect(l.some((x) => x.startsWith('web-client:sw-fetch|service worker fetch event'))).toBe(true);
  });
});

describe('Fastify: request.query / body / params off a handler parameter', () => {
  it('are sources when `request` is a function parameter, alongside headers and cookies', async () => {
    const l = await labels(
      "fastify.get('/a', async (request, reply) => run(request.query.tpl));\nfastify.post('/b', async (request, reply) => run(request.body.tpl));\nfastify.get('/c/:tpl', async (request, reply) => run(request.params.tpl));\nfastify.get('/d', async (request, reply) => run(request.headers['x-t']));\n",
    );
    for (const f of ['query', 'body', 'params', 'headers']) expect(l.some((x) => x.startsWith(`web-server:request|request.${f}|`))).toBe(true);
  });

  it('a module-level `request` object (a GraphQL document holder) is not an HTTP request', async () => {
    const l = await labels("import { request } from './graphql-client.js';\nexport const q = request.query;\nexport const b = request.body;\n");
    expect(l.filter((x) => x.includes('request.query') || x.includes('request.body'))).toEqual([]);
  });
});

describe('DOM navigation sinks are their own class (MARABOU-DOM-NAVIGATION)', () => {
  it('location.href =, location =, location.assign/replace and window.open are navigation sinks, not DOM-XSS', async () => {
    const d = await detect(
      "export function a(x) { window.location.href = x; }\nexport function b(x) { location = x; }\nexport function c(x) { location.assign(x); }\nexport function d(x) { window.location.replace(x); }\nexport function e(x) { window.open(x); }\nexport function f(x) { el.innerHTML = x; }\n",
      'nav.js',
    );
    expect(d.rnSinkHits.filter((h) => h.kind === 'web-navigation').map((h) => `${h.label}|${h.line}`)).toEqual([
      'location.href =|1', 'location =|2', 'location.assign()|3', 'location.replace()|4', 'window.open()|5',
    ]);
    expect(d.domXssHits.map((h) => h.line)).toEqual([6]);
  });
});

describe('Node http handlers: the raw request URL', () => {
  it('req.url / req.originalUrl are sources when `req` is a handler parameter', async () => {
    const l = await labels(
      "import { createServer } from 'node:http';\ncreateServer((req, res) => {\n  const url = new URL(req.url, 'http://localhost');\n  run(url.searchParams.get('file'));\n  run(req.originalUrl);\n});\n",
    );
    expect(l.some((x) => x.startsWith('web-server:request|req.url|'))).toBe(true);
    expect(l.some((x) => x.startsWith('web-server:request|req.originalUrl|'))).toBe(true);
  });

  it('a module-level object called req is not a request', async () => {
    const l = await labels("import { req } from './fixtures.js';\nexport const u = req.url;\n");
    expect(l.filter((x) => x.includes('req.url'))).toEqual([]);
  });
});

