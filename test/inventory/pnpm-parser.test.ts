import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { PnpmLockfileParser } from '../../src/inventory/lockfile/pnpm-parser.js';
import { detectLockfileType } from '../../src/inventory/lockfile/parser.js';
import type { NormalizedDependency } from '../../src/core/index.js';

const fixtures = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures/lockfiles');

function byName(deps: NormalizedDependency[], name: string): NormalizedDependency {
  const d = deps.find((x) => x.name === name);
  if (!d) throw new Error(`dependency ${name} not found`);
  return d;
}

// The pnpm-v9 (snapshots graph) and pnpm-v6 (inline-deps graph) fixtures reproduce
// the SAME graph as the npm/yarn fixtures, so the assertions mirror them exactly —
// proving all parsers emit identical NormalizedDependency output via normalizeTree.
describe.each(['pnpm-v9', 'pnpm-v6'])('PnpmLockfileParser (%s)', (fixture) => {
  const dir = path.join(fixtures, fixture);

  it('reports support for the fixture', async () => {
    expect(await new PnpmLockfileParser().supports(dir)).toBe(true);
  });

  it('parses all prod and dev dependencies, including transitives', async () => {
    const deps = await new PnpmLockfileParser().parse(dir);
    expect(deps.map((d) => d.name).sort()).toEqual([
      'dev-only-dep',
      'dev-tool',
      'left-pad',
      'lodash',
      'transitive-lib',
    ]);
  });

  it('resolves concrete versions (peer suffix stripped)', async () => {
    const deps = await new PnpmLockfileParser().parse(dir);
    expect(byName(deps, 'lodash').version).toBe('4.17.20');
    expect(byName(deps, 'left-pad').version).toBe('1.3.0');
    // no version should retain a `(peer)` suffix
    expect(deps.every((d) => !d.version.includes('('))).toBe(true);
  });

  it('classifies direct vs transitive', async () => {
    const deps = await new PnpmLockfileParser().parse(dir);
    expect(byName(deps, 'lodash').isDirect).toBe(true);
    expect(byName(deps, 'transitive-lib').isDirect).toBe(false);
    expect(byName(deps, 'transitive-lib').isTransitive).toBe(true);
  });

  it('classifies prod vs dev scope, propagating dev to the dev subtree', async () => {
    const deps = await new PnpmLockfileParser().parse(dir);
    expect(byName(deps, 'lodash').scope).toBe('prod');
    expect(byName(deps, 'left-pad').scope).toBe('prod');
    expect(byName(deps, 'transitive-lib').scope).toBe('prod');
    expect(byName(deps, 'dev-tool').scope).toBe('dev');
    expect(byName(deps, 'dev-only-dep').scope).toBe('dev');
  });

  it('records a path from the app root to each dependency', async () => {
    const deps = await new PnpmLockfileParser().parse(dir);
    expect(byName(deps, 'transitive-lib').pathInTree).toEqual(['<app>', 'left-pad', 'transitive-lib']);
    expect(byName(deps, 'dev-only-dep').pathInTree).toEqual(['<app>', 'dev-tool', 'dev-only-dep']);
  });
});

describe('PnpmLockfileParser — peer-qualified keys & multi-document', () => {
  let tmp: string;
  beforeEach(async () => {
    tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-pnpm-'));
  });
  afterEach(async () => {
    await fs.rm(tmp, { recursive: true, force: true });
  });

  it('parses a peer-qualified version key (the @ inside the peer suffix)', async () => {
    await fs.writeFile(
      path.join(tmp, 'package.json'),
      JSON.stringify({ name: 'a', version: '1.0.0', dependencies: { '@scope/pkg': '^1.0.0' } }),
    );
    await fs.writeFile(
      path.join(tmp, 'pnpm-lock.yaml'),
      [
        "lockfileVersion: '9.0'",
        'importers:',
        '  .:',
        '    dependencies:',
        "      '@scope/pkg':",
        '        specifier: ^1.0.0',
        '        version: 1.2.3(react@18.3.1)',
        'snapshots:',
        "  '@scope/pkg@1.2.3(react@18.3.1)':",
        '    dependencies:',
        '      react: 18.3.1',
        '  react@18.3.1: {}',
      ].join('\n'),
    );
    const deps = await new PnpmLockfileParser().parse(tmp);
    // name split correctly despite the `@` inside `(react@18.3.1)`, version cleaned
    expect(byName(deps, '@scope/pkg').version).toBe('1.2.3');
    expect(byName(deps, 'react').version).toBe('18.3.1');
    expect(byName(deps, 'react').isTransitive).toBe(true);
  });

  it('resolves a monorepo sub-package via the workspace-root lockfile + its importer', async () => {
    await fs.mkdir(path.join(tmp, 'apps', 'web'), { recursive: true });
    await fs.writeFile(path.join(tmp, 'package.json'), JSON.stringify({ name: 'root', private: true }));
    await fs.writeFile(
      path.join(tmp, 'apps', 'web', 'package.json'),
      JSON.stringify({ name: 'web', dependencies: { lodash: '^4' } }),
    );
    // The lockfile lives ONLY at the workspace root, with a per-member importer.
    await fs.writeFile(
      path.join(tmp, 'pnpm-lock.yaml'),
      [
        "lockfileVersion: '9.0'",
        'importers:',
        '  .:',
        '    devDependencies:',
        '      typescript:',
        '        specifier: ^5',
        '        version: 5.4.5',
        '  apps/web:',
        '    dependencies:',
        '      lodash:',
        '        specifier: ^4',
        '        version: 4.17.21',
        'snapshots:',
        '  lodash@4.17.21: {}',
        '  typescript@5.4.5: {}',
      ].join('\n'),
    );
    const { parseLockfile } = await import('../../src/inventory/lockfile/index.js');
    // Analyzing the SUB-PACKAGE (no lockfile of its own) walks up to the root and
    // uses the `apps/web` importer — so it gets lodash, NOT the root's typescript.
    const { type, dependencies } = await parseLockfile(path.join(tmp, 'apps', 'web'));
    expect(type).toBe('pnpm');
    const names = dependencies.map((d) => d.name);
    expect(names).toContain('lodash');
    expect(names).not.toContain('typescript');
  });

  it('unions multiple YAML documents (leading pnpm config doc + real graph)', async () => {
    await fs.writeFile(path.join(tmp, 'package.json'), JSON.stringify({ name: 'a', version: '1.0.0', dependencies: { lodash: '^4' } }));
    await fs.writeFile(
      path.join(tmp, 'pnpm-lock.yaml'),
      [
        "lockfileVersion: '9.0'",
        'packageManagerDependencies: {}',
        '---',
        "lockfileVersion: '9.0'",
        'importers:',
        '  .:',
        '    dependencies:',
        '      lodash:',
        '        specifier: ^4',
        '        version: 4.17.21',
        'snapshots:',
        '  lodash@4.17.21: {}',
      ].join('\n'),
    );
    const deps = await new PnpmLockfileParser().parse(tmp);
    expect(byName(deps, 'lodash').version).toBe('4.17.21');
  });
});

describe('detectLockfileType (pnpm)', () => {
  it('detects pnpm for the pnpm-v9 fixture', async () => {
    expect(await detectLockfileType(path.join(fixtures, 'pnpm-v9'))).toBe('pnpm');
  });
});

describe.each(['pnpm-v9-alias', 'pnpm-v6-alias'])('PnpmLockfileParser — npm aliases (%s)', (fixture) => {
  // The dependency value of an alias is the TARGET's graph key (`lodash@4.17.20`,
  // or `/lodash@4.17.20` in v6), not a version. Reading it as a version named the
  // node `lodash-legacy@lodash` and lost its subtree.
  const dir = path.join(fixtures, fixture);

  it('resolves the alias to the real package and keeps its subtree', async () => {
    const deps = await new PnpmLockfileParser().parse(dir);
    expect(deps.map((d) => d.name).sort()).toEqual(['lodash', 'transitive-lib']);
    expect(byName(deps, 'lodash').version).toBe('4.17.20');
    expect(byName(deps, 'lodash').isDirect).toBe(true);
    expect(byName(deps, 'transitive-lib').isTransitive).toBe(true);
  });
});
