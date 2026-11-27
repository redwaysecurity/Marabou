import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { mkdtemp, mkdir, realpath, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { resolveAppModuleClosure, resolveWithExtensions } from '../../src/reachability/entrypoints/resolve.js';
import { computeLoadClosure } from '../../src/reachability/analysis/load-closure.js';

/**
 * TypeScript ESM writes the EMITTED extension in a relative import — `./util.js`
 * for a `util.ts` on disk — and `moduleResolution: node16/nodenext` requires it.
 * Before this was handled the resolver probed `util.js.ts`, found nothing, and:
 *   - the app closure stopped at the entry file (measured 1 of 93 files on
 *     Marabou's own source, which uses the idiom throughout), and
 *   - the load closure counted the import unresolved, setting `bounded = false`
 *     and abandoning the not-reachable proof wholesale.
 */
describe('TypeScript ESM `.js` specifiers resolve to their `.ts` source', () => {
  let dir: string;

  beforeAll(async () => {
    // Canonical: the closure reports real paths, and macOS's temp dir is a symlink.
    dir = await realpath(await mkdtemp(path.join(tmpdir(), 'marabou-tsesm-')));
    await mkdir(path.join(dir, 'src'), { recursive: true });
    await writeFile(path.join(dir, 'package.json'), '{"name":"tsesm","version":"1.0.0","type":"module"}');
    await writeFile(path.join(dir, 'src', 'index.ts'),
      "import { helper } from './util.js';\nimport { deep } from './nested/mod.mjs';\nimport icon from './logo.png';\nexport const run = () => helper() + deep() + icon;\n");
    await writeFile(path.join(dir, 'src', 'util.ts'), "export const helper = () => 'h';\n");
    await mkdir(path.join(dir, 'src', 'nested'), { recursive: true });
    await writeFile(path.join(dir, 'src', 'nested', 'mod.mts'), "export const deep = () => 'd';\n");
  });

  afterAll(async () => { await rm(dir, { recursive: true, force: true }); });

  it('rewrites .js -> .ts and .mjs -> .mts', async () => {
    expect(await resolveWithExtensions(path.join(dir, 'src', 'util.js')))
      .toBe(path.join(dir, 'src', 'util.ts'));
    expect(await resolveWithExtensions(path.join(dir, 'src', 'nested', 'mod.mjs')))
      .toBe(path.join(dir, 'src', 'nested', 'mod.mts'));
  });

  it('follows those imports into the app module closure', async () => {
    const closure = await resolveAppModuleClosure([path.join(dir, 'src', 'index.ts')], dir, []);
    const rel = closure.map((f) => path.relative(dir, f)).sort();
    // The whole point: the walk continues past the entry instead of stopping at it.
    expect(rel).toEqual(['src/index.ts', 'src/nested/mod.mts', 'src/util.ts']);
  });

  it('keeps the load closure BOUNDED — an asset import is a leaf, not an unknown', async () => {
    const closure = await resolveAppModuleClosure([path.join(dir, 'src', 'index.ts')], dir, []);
    const load = await computeLoadClosure(closure, dir);
    // `./logo.png` cannot load code, so it must not unbind the proof; and no
    // TS-ESM specifier may be reported unresolved.
    expect(load.unresolved).toEqual([]);
    expect(load.bounded).toBe(true);
  });
});
