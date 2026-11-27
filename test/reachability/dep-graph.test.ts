import { afterAll, describe, expect, it } from 'vitest';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildReverseDependencyEdges, callerPackages } from '../../src/reachability/dep-graph.js';

const roots: string[] = [];
afterAll(async () => {
  for (const r of roots) await fs.rm(r, { recursive: true, force: true });
});

async function tmpProject(): Promise<string> {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-depgraph-'));
  roots.push(root);
  return root;
}

/** Write `<dir>/package.json`. */
async function manifest(dir: string, pkg: Record<string, unknown>): Promise<void> {
  await fs.mkdir(dir, { recursive: true });
  await fs.writeFile(path.join(dir, 'package.json'), JSON.stringify(pkg));
}

const parentsOf = (rev: Awaited<ReturnType<typeof buildReverseDependencyEdges>>, dep: string) =>
  [...(rev.get(dep) ?? [])].sort();

describe('buildReverseDependencyEdges', () => {
  it('reads the flat npm/yarn layout', async () => {
    const root = await tmpProject();
    const nm = path.join(root, 'node_modules');
    await manifest(path.join(nm, 'axios'), { name: 'axios', dependencies: { 'form-data': '^4' } });
    await manifest(path.join(nm, 'form-data'), { name: 'form-data' });

    const rev = await buildReverseDependencyEdges(root);
    expect(parentsOf(rev, 'form-data')).toEqual(['axios']);
  });

  it('reads scoped packages and nested node_modules', async () => {
    const root = await tmpProject();
    const nm = path.join(root, 'node_modules');
    await manifest(path.join(nm, '@acme', 'http'), { name: '@acme/http', dependencies: { axios: '^1' } });
    // A conflicting version nested inside the scoped package.
    await manifest(path.join(nm, '@acme', 'http', 'node_modules', 'axios'), {
      name: 'axios',
      dependencies: { 'form-data': '^4' },
    });

    const rev = await buildReverseDependencyEdges(root);
    expect(parentsOf(rev, 'axios')).toEqual(['@acme/http']);
    expect(parentsOf(rev, 'form-data')).toEqual(['axios']);
  });

  it('reads the pnpm layout, whose packages live under .pnpm behind symlinks', async () => {
    // pnpm: node_modules/<name> is a SYMLINK into
    // node_modules/.pnpm/<name>@<version>/node_modules/<name>. A walk that only
    // looks at top-level directories finds nothing here.
    const root = await tmpProject();
    const nm = path.join(root, 'node_modules');
    const store = path.join(nm, '.pnpm');
    const axiosReal = path.join(store, 'axios@1.7.2', 'node_modules', 'axios');
    const fdReal = path.join(store, 'form-data@4.0.3', 'node_modules', 'form-data');
    await manifest(axiosReal, { name: 'axios', dependencies: { 'form-data': '^4' } });
    await manifest(fdReal, { name: 'form-data' });
    await fs.mkdir(nm, { recursive: true });
    await fs.symlink(axiosReal, path.join(nm, 'axios'), 'dir');
    await fs.symlink(fdReal, path.join(nm, 'form-data'), 'dir');

    const rev = await buildReverseDependencyEdges(root);
    expect(parentsOf(rev, 'form-data')).toEqual(['axios']);
  });

  it('records optionalDependencies but not peerDependencies', async () => {
    // Peers are excluded on purpose (see DEP_FIELDS): including them explodes the
    // scope for widely-peered packages, and omitting an edge only leaves a path
    // untraced — it can never produce a false `not-reachable`.
    const root = await tmpProject();
    const nm = path.join(root, 'node_modules');
    await manifest(path.join(nm, 'plugin'), {
      name: 'plugin',
      optionalDependencies: { fsevents: '^2' },
      peerDependencies: { react: '^18' },
    });

    const rev = await buildReverseDependencyEdges(root);
    expect(parentsOf(rev, 'fsevents')).toEqual(['plugin']);
    expect(rev.get('react')).toBeUndefined();
  });

  it('trusts the manifest name over the directory name', async () => {
    // Yarn aliases / renamed installs: the folder does not always match the name.
    const root = await tmpProject();
    await manifest(path.join(root, 'node_modules', 'aliased-dir'), {
      name: 'real-name',
      dependencies: { leaf: '^1' },
    });

    const rev = await buildReverseDependencyEdges(root);
    expect(parentsOf(rev, 'leaf')).toEqual(['real-name']);
  });

  it('survives a symlink cycle and an unreadable manifest', async () => {
    const root = await tmpProject();
    const nm = path.join(root, 'node_modules');
    await manifest(path.join(nm, 'a'), { name: 'a', dependencies: { b: '^1' } });
    await fs.writeFile(path.join(nm, 'a', 'package.json'), '{ not json');
    await manifest(path.join(nm, 'b'), { name: 'b' });
    // b/node_modules points back at the top-level node_modules.
    await fs.symlink(nm, path.join(nm, 'b', 'node_modules'), 'dir');

    const rev = await buildReverseDependencyEdges(root);
    expect(rev.get('b')).toBeUndefined(); // a's manifest was unreadable → edge lost, no throw
  });

  it('returns empty when there is no node_modules', async () => {
    const rev = await buildReverseDependencyEdges(await tmpProject());
    expect(rev.size).toBe(0);
  });

  it('feeds callerPackages end to end', async () => {
    const root = await tmpProject();
    const nm = path.join(root, 'node_modules');
    await manifest(path.join(nm, '@acme', 'http'), { name: '@acme/http', dependencies: { axios: '^1' } });
    await manifest(path.join(nm, 'axios'), { name: 'axios', dependencies: { 'form-data': '^4' } });
    await manifest(path.join(nm, 'form-data'), { name: 'form-data' });

    const rev = await buildReverseDependencyEdges(root);
    expect([...callerPackages(rev, 'form-data')].sort()).toEqual(['@acme/http', 'axios', 'form-data']);
  });
});
