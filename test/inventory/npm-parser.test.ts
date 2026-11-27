import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { NpmLockfileParser } from '../../src/inventory/lockfile/npm-parser.js';
import { detectLockfileType } from '../../src/inventory/lockfile/parser.js';
import { LockfileError } from '../../src/core/index.js';
import type { NormalizedDependency } from '../../src/core/index.js';

const fixtures = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/lockfiles',
);

function byName(deps: NormalizedDependency[], name: string): NormalizedDependency {
  const d = deps.find((x) => x.name === name);
  if (!d) throw new Error(`dependency ${name} not found`);
  return d;
}

describe.each(['npm-v3', 'npm-v2'])('NpmLockfileParser (%s)', (fixture) => {
  const dir = path.join(fixtures, fixture);

  it('reports support for the fixture', async () => {
    expect(await new NpmLockfileParser().supports(dir)).toBe(true);
  });

  it('parses all prod and dev dependencies, including transitives', async () => {
    const deps = await new NpmLockfileParser().parse(dir);
    expect(deps.map((d) => d.name).sort()).toEqual([
      'dev-only-dep',
      'dev-tool',
      'left-pad',
      'lodash',
      'transitive-lib',
    ]);
  });

  it('resolves concrete versions', async () => {
    const deps = await new NpmLockfileParser().parse(dir);
    expect(byName(deps, 'lodash').version).toBe('4.17.20');
    expect(byName(deps, 'left-pad').version).toBe('1.3.0');
  });

  it('classifies direct vs transitive', async () => {
    const deps = await new NpmLockfileParser().parse(dir);
    expect(byName(deps, 'lodash').isDirect).toBe(true);
    expect(byName(deps, 'lodash').isTransitive).toBe(false);
    expect(byName(deps, 'transitive-lib').isDirect).toBe(false);
    expect(byName(deps, 'transitive-lib').isTransitive).toBe(true);
  });

  it('classifies prod vs dev scope, propagating dev to the dev subtree', async () => {
    const deps = await new NpmLockfileParser().parse(dir);
    expect(byName(deps, 'lodash').scope).toBe('prod');
    expect(byName(deps, 'left-pad').scope).toBe('prod');
    expect(byName(deps, 'transitive-lib').scope).toBe('prod');
    expect(byName(deps, 'dev-tool').scope).toBe('dev');
    expect(byName(deps, 'dev-only-dep').scope).toBe('dev');
  });

  it('records a path from the app root to each dependency', async () => {
    const deps = await new NpmLockfileParser().parse(dir);
    expect(byName(deps, 'transitive-lib').pathInTree).toEqual([
      '<app>',
      'left-pad',
      'transitive-lib',
    ]);
    expect(byName(deps, 'dev-only-dep').pathInTree).toEqual([
      '<app>',
      'dev-tool',
      'dev-only-dep',
    ]);
  });
});

describe('detectLockfileType', () => {
  it('detects npm for the fixtures', async () => {
    expect(await detectLockfileType(path.join(fixtures, 'npm-v3'))).toBe('npm');
  });

  it('throws LockfileError when no lockfile is present', async () => {
    await expect(detectLockfileType(fixtures)).rejects.toBeInstanceOf(LockfileError);
  });
});

describe('NpmLockfileParser — npm aliases', () => {
  // `"lodash-legacy": "npm:lodash@4.17.20"` installs lodash under the folder
  // `node_modules/lodash-legacy`. The inventory must name the REAL package: OSV is
  // queried by name, and `lodash-legacy` is a package that does not exist.
  const dir = path.join(fixtures, 'npm-alias');

  it('names an aliased dependency by its real package, not the alias folder', async () => {
    const deps = await new NpmLockfileParser().parse(dir);
    expect(deps.map((d) => d.name).sort()).toEqual(['lodash', 'transitive-lib']);
    const lodash = byName(deps, 'lodash');
    expect(lodash.version).toBe('4.17.20');
    expect(lodash.isDirect).toBe(true);
    expect(lodash.pathInTree).toEqual(['<app>', 'lodash']);
    expect(byName(deps, 'transitive-lib').pathInTree).toEqual(['<app>', 'lodash', 'transitive-lib']);
  });
});
