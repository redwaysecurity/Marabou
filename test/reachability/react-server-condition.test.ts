import { fileURLToPath } from 'node:url';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { computeLoadClosure } from '../../src/reachability/analysis/load-closure.js';
import { reactServerCondition, reactServerOnlyTargets } from '../../src/reachability/analysis/react-server-condition.js';

/**
 * A build only the `react-server` export condition selects stays in the load
 * closure and is left out of the call graph's resolution map, unless something in
 * the project can select that condition.
 */
const fixture = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures/web-react-server-condition');
const temps: string[] = [];
afterAll(async () => {
  for (const t of temps) await fs.rm(t, { recursive: true, force: true });
});
/** A copy of the fixture whose manifest is rewritten by `edit`. */
async function variant(edit: (m: any) => void): Promise<string> {
  const dir = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-rsc-')));
  temps.push(dir);
  await fs.cp(fixture, dir, { recursive: true });
  const file = path.join(dir, 'package.json');
  const m = JSON.parse(await fs.readFile(file, 'utf8'));
  edit(m);
  await fs.writeFile(file, JSON.stringify(m));
  return dir;
}
const mapped = async (root: string) => {
  const c = await computeLoadClosure([path.join(root, 'src/main.js')], root, { platform: 'web' });
  const targets = Object.values(c.alignment.imports[path.join(root, 'src/main.js')] ?? {}).flat().map((f) => path.relative(root, f));
  return { c, targets };
};

describe('react-server builds and the resolution map', () => {
  it('no server-components signal: the build is left out of the map and stays in the closure', async () => {
    const root = await fs.realpath(fixture);
    const { c, targets } = await mapped(root);
    expect(targets).toEqual(['node_modules/dual-kit/index.js']);
    expect(c.alignment.serverBuildsSkipped).toBe(1);
    // The closure itself is untouched: what only the server build imports still counts as loaded.
    expect(c.loadedPackages.has('server-only-dep')).toBe(true);
    expect(c.bounded).toBe(true);
  });

  it.each([
    ['a server-components dependency', (m: any) => (m.dependencies['react-server-dom-webpack'] = '19.0.0')],
    ['a framework that builds server components', (m: any) => (m.dependencies.next = '15.0.0')],
    ['an npm script naming the condition', (m: any) => (m.scripts.ssr = 'node --conditions react-server server.js')],
  ])('%s: the build goes to the call graph', async (_name, edit) => {
    const { c, targets } = await mapped(await variant(edit));
    expect(targets.sort()).toEqual(['node_modules/dual-kit/index.js', 'node_modules/dual-kit/server.js']);
    expect(c.alignment.serverBuildsSkipped).toBeUndefined();
  });

  it('a bundler config naming the condition, or one that could not be read whole, keeps the build', async () => {
    const base = await fs.realpath(fixture);
    expect((await reactServerCondition(base, base, { complete: true, strings: [] })).possible).toBe(false);
    expect((await reactServerCondition(base, base, { complete: true, strings: ['react-server'] })).possible).toBe(true);
    expect((await reactServerCondition(base, base, { complete: false, strings: [] })).possible).toBe(true);
  });

  it('no readable manifest keeps the build', async () => {
    const dir = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-rsc-')));
    temps.push(dir);
    expect((await reactServerCondition(dir, dir, { complete: true, strings: [] })).possible).toBe(true);
  });

  it('a workspace root that depends on a server-components package counts', async () => {
    const ws = await variant((m) => (m.dependencies.waku = '1.0.0'));
    const base = await fs.realpath(fixture);
    expect((await reactServerCondition(base, ws, { complete: true, strings: [] })).possible).toBe(true);
  });
});

describe('reactServerOnlyTargets', () => {
  it('keeps what only the condition selects', () => {
    expect([...reactServerOnlyTargets({ 'react-server': './s.js', default: './i.js' })]).toEqual(['./s.js']);
  });
  it('a target another condition also selects is not server-only', () => {
    expect([...reactServerOnlyTargets({ 'react-server': './x.js', default: './x.js' })]).toEqual([]);
  });
  it('nested conditions and arrays under the key belong to it', () => {
    expect([...reactServerOnlyTargets({ 'react-server': { import: './s.mjs', require: ['./s.cjs'] }, import: './i.mjs' })].sort()).toEqual(['./s.cjs', './s.mjs']);
  });
  it('a plain string or no condition yields nothing', () => {
    expect([...reactServerOnlyTargets('./i.js')]).toEqual([]);
    expect([...reactServerOnlyTargets({ import: './i.mjs', require: './i.cjs' })]).toEqual([]);
  });
});
