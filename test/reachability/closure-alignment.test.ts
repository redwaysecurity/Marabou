import { fileURLToPath } from 'node:url';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { computeLoadClosure } from '../../src/reachability/analysis/load-closure.js';
import { buildJellyArgs } from '../../src/reachability/jelly/adapter.js';

/**
 * `LoadClosure.alignment`: what the closure hands the call graph so both work
 * from the same files and the same resolution. One fixture per route.
 */
const fixtures = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures');
const rel = (root: string, v: unknown): unknown => JSON.parse(JSON.stringify(v).replaceAll(root + '/', ''));

describe('the load closure\'s alignment data', () => {
  it('a pattern import() on Node: the site maps to the files its fixed file name can match, inside and outside the prefix', async () => {
    const root = await fs.realpath(path.join(fixtures, 'web-pattern-import-node'));
    const c = await computeLoadClosure([path.join(root, 'server.js')], root, { platform: 'web' });
    expect(rel(root, c.alignment.sites)).toEqual({ 'server.js': { '6:20': ['lib/index.js', 'panels/summary/index.js'] } });
    expect(rel(root, c.alignment.files)).toEqual(['lib/index.js', 'panels/summary/index.js']);
    expect(c.alignment.roots).toEqual([]);
  });

  it('an unbuilt workspace member: the deep import of its build output maps to the source file', async () => {
    const ws = await fs.realpath(path.join(fixtures, 'web-workspace-dist-esm'));
    const root = path.join(ws, 'packages/web');
    const c = await computeLoadClosure([path.join(root, 'src/main.js')], root, { platform: 'web' });
    expect(rel(ws, c.alignment.imports)).toEqual({ 'packages/web/src/main.js': { '@ws/lib/dist/esm/render': ['packages/lib/src/render.js'] } });
  });

  it('an alias: the request maps to the file; a worker URL is a root; the accepted wrapper is listed', async () => {
    const root = await fs.realpath(path.join(fixtures, 'web-alias-worker-wrapper'));
    const c = await computeLoadClosure([path.join(root, 'src/main.js')], root, { platform: 'web' });
    expect(rel(root, c.alignment.imports)).toEqual({ 'src/main.js': { '@/workers/CorsWorker': ['src/workers/CorsWorker.js'] } });
    expect(rel(root, c.alignment.roots)).toEqual(['src/workers/render.worker.js']);
    expect(rel(root, c.alignment.wrappers)).toEqual([{ file: 'src/workers/CorsWorker.js', name: 'CorsWorker', importers: { 'src/main.js': ['@/workers/CorsWorker'] } }]);
  });

  it('a served directory: its files are roots, only when declared', async () => {
    const root = await fs.realpath(path.join(fixtures, 'web-served-dir'));
    const entry = [path.join(root, 'src/main.jsx')];
    expect((await computeLoadClosure(entry, root, { platform: 'web' })).alignment.roots).toEqual([]);
    const c = await computeLoadClosure(entry, root, { platform: 'web', servedDirs: ['static'] });
    expect(rel(root, c.alignment.roots)).toContain('static/vendor/widget.js');
  });

  it('a relative import that Node resolves by itself is not in the map', async () => {
    const root = await fs.realpath(path.join(fixtures, 'web-workspace-dist-esm'));
    const c = await computeLoadClosure([path.join(root, 'packages/lib/src/index.js')], path.join(root, 'packages/lib'), { platform: 'web' });
    expect(c.alignment.imports).toEqual({});
  });
});

describe('the map reaches Jelly as --resolution-map', () => {
  it('only when a map file was written for the run', () => {
    const base = { projectPath: '/p', entryFiles: ['/p/a.js'], vulnFile: [] } as never;
    const paths = { cgPath: 'cg', vulnPath: 'v', matchesPath: 'm', reachPath: 'r' };
    expect(buildJellyArgs(base, [], paths)).not.toContain('--resolution-map');
    const args = buildJellyArgs(base, [], { ...paths, mapPath: '/tmp/map.json' });
    expect(args.slice(args.indexOf('--resolution-map'), args.indexOf('--resolution-map') + 2)).toEqual(['--resolution-map', '/tmp/map.json']);
  });
});
