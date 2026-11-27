import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { YarnLockfileParser } from '../../src/inventory/lockfile/yarn-parser.js';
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

// The yarn-v1 and yarn-berry fixtures reproduce the SAME graph as the npm
// fixtures, so the assertions mirror npm-parser.test.ts exactly — proving both
// parsers emit identical NormalizedDependency output through normalizeTree.
describe.each(['yarn-v1', 'yarn-berry'])('YarnLockfileParser (%s)', (fixture) => {
  const dir = path.join(fixtures, fixture);

  it('reports support for the fixture', async () => {
    expect(await new YarnLockfileParser().supports(dir)).toBe(true);
  });

  it('parses all prod and dev dependencies, including transitives', async () => {
    const deps = await new YarnLockfileParser().parse(dir);
    expect(deps.map((d) => d.name).sort()).toEqual([
      'dev-only-dep',
      'dev-tool',
      'left-pad',
      'lodash',
      'transitive-lib',
    ]);
  });

  it('resolves concrete versions', async () => {
    const deps = await new YarnLockfileParser().parse(dir);
    expect(byName(deps, 'lodash').version).toBe('4.17.20');
    expect(byName(deps, 'left-pad').version).toBe('1.3.0');
  });

  it('classifies direct vs transitive', async () => {
    const deps = await new YarnLockfileParser().parse(dir);
    expect(byName(deps, 'lodash').isDirect).toBe(true);
    expect(byName(deps, 'lodash').isTransitive).toBe(false);
    expect(byName(deps, 'transitive-lib').isDirect).toBe(false);
    expect(byName(deps, 'transitive-lib').isTransitive).toBe(true);
  });

  it('classifies prod vs dev scope, propagating dev to the dev subtree', async () => {
    const deps = await new YarnLockfileParser().parse(dir);
    expect(byName(deps, 'lodash').scope).toBe('prod');
    expect(byName(deps, 'left-pad').scope).toBe('prod');
    expect(byName(deps, 'transitive-lib').scope).toBe('prod');
    expect(byName(deps, 'dev-tool').scope).toBe('dev');
    expect(byName(deps, 'dev-only-dep').scope).toBe('dev');
  });

  it('records a path from the app root to each dependency', async () => {
    const deps = await new YarnLockfileParser().parse(dir);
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

describe('YarnLockfileParser error handling', () => {
  let tmp: string;
  beforeEach(async () => {
    tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-yarn-'));
  });
  afterEach(async () => {
    await fs.rm(tmp, { recursive: true, force: true });
  });

  it('throws LockfileError when package.json is missing', async () => {
    await fs.writeFile(path.join(tmp, 'yarn.lock'), '# yarn lockfile v1\n');
    await expect(new YarnLockfileParser().parse(tmp)).rejects.toBeInstanceOf(LockfileError);
  });

  it('throws LockfileError when package.json is invalid JSON', async () => {
    await fs.writeFile(path.join(tmp, 'yarn.lock'), '# yarn lockfile v1\n');
    await fs.writeFile(path.join(tmp, 'package.json'), '{ not valid json');
    await expect(new YarnLockfileParser().parse(tmp)).rejects.toBeInstanceOf(LockfileError);
  });
});

describe('detectLockfileType (yarn)', () => {
  it('detects yarn for the yarn-v1 fixture', async () => {
    expect(await detectLockfileType(path.join(fixtures, 'yarn-v1'))).toBe('yarn');
  });
  it('detects yarn for the yarn-berry fixture', async () => {
    expect(await detectLockfileType(path.join(fixtures, 'yarn-berry'))).toBe('yarn');
  });
});

/**
 * Regression: npm ALIASES and WORKSPACE members were silently skipped.
 *
 * Both were reported as `unresolved descriptor … (skipped)` at debug level on a
 * real scan. A skipped descriptor never enters the graph, so a CVE in that
 * package — or in a subtree only reachable through it — is not reported. That is
 * a false negative in the inventory, the worst error class for this tool, and it
 * was invisible unless someone read the debug log.
 */
describe('YarnLockfileParser — aliases and workspace members', () => {
  let tmp: string;
  beforeEach(async () => {
    tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-yarn-alias-'));
  });
  afterEach(async () => {
    await fs.rm(tmp, { recursive: true, force: true });
  });

  const write = async (pkg: object, lock: string) => {
    await fs.writeFile(path.join(tmp, 'package.json'), JSON.stringify(pkg));
    await fs.writeFile(path.join(tmp, 'yarn.lock'), lock);
    return new YarnLockfileParser().parse(tmp);
  };

  it('resolves a v1 alias and records the REAL package name', async () => {
    // `string-width-cjs` is not a package: it is an alias for `string-width`.
    // Recording the alias would query OSV for a package that does not exist and
    // report a clean result for code that is really `string-width`.
    const deps = await write(
      { name: 'app', version: '1.0.0', dependencies: { 'string-width-cjs': 'npm:string-width@^4.2.0' } },
      `# yarn lockfile v1


"string-width-cjs@npm:string-width@^4.2.0":
  version "4.2.3"
  resolved "https://registry.yarnpkg.com/string-width/-/string-width-4.2.3.tgz"
`,
    );
    expect(deps.map((d) => d.name)).toContain('string-width');
    expect(deps.map((d) => d.name)).not.toContain('string-width-cjs');
    expect(byName(deps, 'string-width').version).toBe('4.2.3');
  });

  it('resolves a Berry alias, including a scoped target', async () => {
    const deps = await write(
      {
        name: 'app',
        version: '1.0.0',
        dependencies: { 'react-is-18': 'npm:react-is@^18.3.1', 'ui-alias': 'npm:@acme/ui@^2.0.0' },
      },
      `__metadata:
  version: 6

"react-is-18@npm:react-is@^18.3.1":
  version: 18.3.1

"ui-alias@npm:@acme/ui@^2.0.0":
  version: 2.1.0
`,
    );
    const names = deps.map((d) => d.name);
    expect(names).toContain('react-is');
    expect(names).toContain('@acme/ui');
    expect(names).not.toContain('react-is-18');
    expect(byName(deps, '@acme/ui').version).toBe('2.1.0');
  });

  it('follows a workspace member declared by plain version', async () => {
    // The lock registers `workspace:`, the consumer declares `1.0.1`; the keys
    // cannot match, so the member AND its exclusive subtree used to vanish.
    const deps = await write(
      { name: 'root', version: '1.0.0', dependencies: { '@acme/web': '1.0.1' } },
      `__metadata:
  version: 6

"@acme/web@workspace:packages/web":
  version: 1.0.1
  dependencies:
    lodash: ^4.17.20

"lodash@npm:^4.17.20":
  version: 4.17.20
`,
    );
    const names = deps.map((d) => d.name);
    expect(names).toContain('@acme/web');
    // The point of the fix: what is only reachable THROUGH the member.
    expect(names).toContain('lodash');
    expect(byName(deps, 'lodash').version).toBe('4.17.20');
  });

  it('still treats a bare npm: protocol as a range, not an alias', async () => {
    // `lodash@npm:^4.17.0` is a protocol prefix. Mistaking it for an alias
    // would name the package `^4.17.0`.
    const deps = await write(
      { name: 'app', version: '1.0.0', dependencies: { lodash: '^4.17.0' } },
      `__metadata:
  version: 6

"lodash@npm:^4.17.0":
  version: 4.17.21
`,
    );
    expect(deps.map((d) => d.name)).toEqual(['lodash']);
    expect(byName(deps, 'lodash').version).toBe('4.17.21');
  });

  it('keeps scoped names intact', async () => {
    const deps = await write(
      { name: 'app', version: '1.0.0', dependencies: { '@scope/pkg': '^1.0.0' } },
      `__metadata:
  version: 6

"@scope/pkg@npm:^1.0.0":
  version: 1.2.3
`,
    );
    expect(deps.map((d) => d.name)).toEqual(['@scope/pkg']);
  });
});

/**
 * A dependency the lockfile cannot resolve is dropped from the graph — that part
 * is deliberate and unchanged. What is pinned here is that it is REPORTED: it
 * used to vanish at `debug` level, which is how a missing package could sit
 * behind a reassuring "0 vulnerable" indefinitely.
 *
 * The trigger is the real-world one: a version bumped in package.json without an
 * install, so the manifest asks for 1.0.1 and the lock only knows 1.0.0.
 */
describe('yarn: unresolved descriptors are reported, not silently skipped', () => {
  let tmp: string;
  beforeEach(async () => {
    tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-yarn-unres-'));
  });
  afterEach(async () => {
    await fs.rm(tmp, { recursive: true, force: true });
  });

  async function write(pkg: object, lock: string) {
    await fs.writeFile(path.join(tmp, 'package.json'), JSON.stringify(pkg));
    await fs.writeFile(path.join(tmp, 'yarn.lock'), lock);
  }

  it('records a descriptor whose range no lock entry matches', async () => {
    await write(
      { name: 'app', version: '1.0.0', dependencies: { '@acme/ui': '1.0.1', 'left-pad': '1.0.0' } },
      '# yarn lockfile v1\n\n' +
        '"@acme/ui@1.0.0":\n  version "1.0.0"\n\n' +
        '"left-pad@1.0.0":\n  version "1.0.0"\n',
    );
    const parser = new YarnLockfileParser();
    const deps = await parser.parse(tmp);

    // The stale one is absent from the graph …
    expect(deps.map((d) => d.name)).toEqual(['left-pad']);
    // … and that absence is now stated.
    expect(parser.unresolved).toEqual([
      { name: '@acme/ui', range: '1.0.1', lockfileType: 'yarn' },
    ]);
  });

  it('reports nothing when every declared edge resolves', async () => {
    await write(
      { name: 'app', version: '1.0.0', dependencies: { 'left-pad': '1.0.0' } },
      '# yarn lockfile v1\n\n"left-pad@1.0.0":\n  version "1.0.0"\n',
    );
    const parser = new YarnLockfileParser();
    await parser.parse(tmp);
    expect(parser.unresolved).toEqual([]);
  });
});
