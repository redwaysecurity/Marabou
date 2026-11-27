import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { computeLoadClosure } from '../../src/reachability/analysis/load-closure.js';

/** Write a file, creating parent dirs. */
async function write(file: string, content: string): Promise<void> {
  await fs.mkdir(path.dirname(file), { recursive: true });
  await fs.writeFile(file, content, 'utf8');
}

/** Scaffold a package under node_modules with a package.json + entry/extra files. */
async function pkg(
  root: string,
  name: string,
  pjson: Record<string, unknown>,
  files: Record<string, string>,
): Promise<void> {
  const dir = path.join(root, 'node_modules', name);
  await write(path.join(dir, 'package.json'), JSON.stringify({ name, version: '1.0.0', ...pjson }));
  for (const [rel, content] of Object.entries(files)) await write(path.join(dir, rel), content);
}

describe('computeLoadClosure', () => {
  let root: string;
  const appFiles = () => [path.join(root, 'app', 'index.js'), path.join(root, 'app', 'util.js')];

  beforeAll(async () => {
    // Canonical: the closure reports real paths, and macOS's temp dir is a symlink.
    root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-lc-')));

    // App: imports react-native, axios (bare), a local file, and expo.
    await write(
      path.join(root, 'app', 'index.js'),
      [
        "import 'react-native';",
        "import axios from 'axios';",
        "import './util';",
        "import 'expo';",
      ].join('\n'),
    );
    await write(path.join(root, 'app', 'util.js'), "const _ = require('lodash');\n");

    // Runtime deps the app statically pulls.
    await pkg(root, 'react-native', { main: 'index.js' }, {
      'index.js': "require('./Libraries/foo');\n",
      'Libraries/foo.js': 'module.exports = 1;\n',
    });
    await pkg(root, 'axios', { main: 'index.js' }, { 'index.js': 'module.exports = {};\n' });
    await pkg(root, 'lodash', { main: 'index.js' }, { 'index.js': 'module.exports = {};\n' });

    // expo has a LOCAL dynamic require → its whole dir must be walked, which then
    // discovers a runtime dep (expo-runtime-dep) reachable only via that sibling.
    await pkg(root, 'expo', { main: 'index.js' }, {
      'index.js': "const n = 'x';\nrequire('./' + n);\n",
      'sibling.js': "require('expo-runtime-dep');\n",
    });
    await pkg(root, 'expo-runtime-dep', { main: 'index.js' }, { 'index.js': 'module.exports = 1;\n' });

    // Build tooling: tar is imported ONLY by @expo/cli, which NOTHING reachable
    // imports (the app pulls the `expo` runtime, never `@expo/cli`).
    await pkg(root, '@expo/cli', { main: 'index.js' }, { 'index.js': "require('tar');\n" });
    await pkg(root, 'tar', { main: 'index.js' }, { 'index.js': 'module.exports = {};\n' });
  });

  afterAll(async () => {
    await fs.rm(root, { recursive: true, force: true });
  });

  it('is bounded and collects the runtime packages, excluding build tooling', async () => {
    const c = await computeLoadClosure(appFiles(), root);
    expect(c.bounded).toBe(true);
    expect(c.unresolved).toEqual([]);
    expect([...c.loadedPackages].sort()).toEqual(
      ['axios', 'expo', 'expo-runtime-dep', 'lodash', 'react-native'].sort(),
    );
    // The key result: tar and @expo/cli are NOT loadable from the app.
    expect(c.loadedPackages.has('tar')).toBe(false);
    expect(c.loadedPackages.has('@expo/cli')).toBe(false);
  });

  it('walks a package fully when it has a LOCAL dynamic require (completeness)', async () => {
    // expo/sibling.js is only discovered by expanding the expo dir, and it pulls
    // expo-runtime-dep — which must therefore appear in loadedPackages.
    const c = await computeLoadClosure(appFiles(), root);
    expect(c.loadedPackages.has('expo-runtime-dep')).toBe(true);
    expect(c.bounded).toBe(true); // a LOCAL dynamic require does not unbind
  });

  it('is UNBOUNDED when a reachable module has a dynamic EXTERNAL require', async () => {
    await write(path.join(root, 'app', 'index.js'), "const k = 'axios';\nrequire(k);\n");
    const c = await computeLoadClosure([path.join(root, 'app', 'index.js')], root);
    expect(c.bounded).toBe(false);
    expect(c.externalDynamicSites).toBeGreaterThan(0);
    // WHICH file blocked it, not just how many. A count alone cannot be acted on:
    // the reader has no way to judge whether the blocker is their own code or a
    // build tool they never ship, and tracing it by hand needs an instrumented run.
    expect(c.dynamicLoadBlockers).toEqual([path.join(root, 'app', 'index.js')]);
    // restore for isolation
    await write(
      path.join(root, 'app', 'index.js'),
      ["import 'react-native';", "import axios from 'axios';", "import './util';", "import 'expo';"].join('\n'),
    );
  });

  it('treats a NOT-INSTALLED bare import as a safe leaf (does not unbind)', async () => {
    // node_modules exists here, so a missing package is genuinely absent — a bare
    // require of it throws at runtime and loads nothing (not a load ambiguity).
    const f = path.join(root, 'app', 'lonely.js');
    await write(f, "import 'this-package-does-not-exist';\n");
    const c = await computeLoadClosure([f], root);
    expect(c.bounded).toBe(true);
    expect(c.loadedPackages.has('this-package-does-not-exist')).toBe(false);
    await fs.rm(f);
  });

  it('is UNBOUNDED when an unresolved RELATIVE import could hide loads', async () => {
    const f = path.join(root, 'app', 'rel.js');
    await write(f, "import './does-not-exist-local';\n");
    const c = await computeLoadClosure([f], root);
    expect(c.bounded).toBe(false);
    expect(c.unresolved.length).toBeGreaterThan(0);
    await fs.rm(f);
  });

  it('does NOT walk .d.ts files (their type-only imports do not unbind)', async () => {
    // A local dynamic require triggers a full-dir walk of the package; its .d.ts
    // must be skipped so a declaration-only import resolving to nothing can't unbind.
    await pkg(root, 'withtypes', { main: 'index.js' }, {
      'index.js': "const n = 'x';\nrequire('./' + n);\nmodule.exports = 1;\n",
      'sub.js': 'module.exports = 1;\n',
      'types.d.ts': "export { X } from './does-not-exist';\n",
    });
    const f = path.join(root, 'app', 'usetypes.js');
    await write(f, "import 'withtypes';\n");
    const c = await computeLoadClosure([f], root);
    expect(c.bounded).toBe(true);
    await fs.rm(f);
  });

  it('stays conservative (unbounded) when node_modules is absent', async () => {
    const bare = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-lc-nnm-')));
    await write(path.join(bare, 'index.js'), "import 'lodash';\n");
    const c = await computeLoadClosure([path.join(bare, 'index.js')], bare);
    expect(c.bounded).toBe(false); // no node_modules → cannot prove not-loadable
    await fs.rm(bare, { recursive: true, force: true });
  });

  it('groups an INSTALLED package whose entry point is missing, and says what it expected', async () => {
    // The unbuilt-workspace shape: the package is present and its manifest points
    // at `dist/`, which does not exist. Measured on a real monorepo: 1098
    // unresolved imports over 40 specifiers, 1010 of them six such packages —
    // unreadable as a flat list, one build command as a grouped one.
    await pkg(root, '@ws/db', { main: './dist/index.js' }, {});
    const a = path.join(root, 'app', 'w1.js');
    const b = path.join(root, 'app', 'w2.js');
    await write(a, "import '@ws/db';\n");
    await write(b, "import '@ws/db';\n");

    const c = await computeLoadClosure([a, b], root);
    expect(c.bounded).toBe(false); // installed but unresolvable IS a real gap
    const hit = c.unresolvedPackages.find((u) => u.pkg === '@ws/db');
    expect(hit).toBeDefined();
    expect(hit!.count).toBe(2); // grouped, not one row per import site
    expect(hit!.expected).toMatch(/dist[/\\]index\.js/);

    await fs.rm(a);
    await fs.rm(b);
  });

  it('does NOT list a package that is simply absent (that one is a safe leaf)', async () => {
    const f = path.join(root, 'app', 'absent.js');
    await write(f, "import 'never-installed-pkg';\n");
    const c = await computeLoadClosure([f], root);
    // A bare require of a package that is not installed throws and loads
    // nothing, so it cannot hide a path — it must not appear as a gap.
    expect(c.unresolvedPackages.some((u) => u.pkg === 'never-installed-pkg')).toBe(false);
    await fs.rm(f);
  });

  it('resolves scoped packages and subpaths (exports map)', async () => {
    await pkg(root, '@scope/lib', { exports: { './feature': './dist/feature.js' } }, {
      'dist/feature.js': 'module.exports = 1;\n',
    });
    const f = path.join(root, 'app', 'scoped.js');
    await write(f, "import '@scope/lib/feature';\n");
    const c = await computeLoadClosure([f], root);
    expect(c.bounded).toBe(true);
    expect(c.loadedPackages.has('@scope/lib')).toBe(true);
    await fs.rm(f);
  });
});

describe('computeLoadClosure — the API-usage probe', () => {
  let root: string;

  beforeAll(async () => {
    root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-probe-')));
    // The importer spells `merge` (member) and `pick` (string key); `obj[k]()` lives
    // in a file that does NOT import lodash, so it is not that package's blocker.
    await write(
      path.join(root, 'app', 'index.js'),
      [
        "import _ from 'lodash';",
        "import './other';",
        "const out = _.merge({}, { a: 1 });",
        "const keys = ['pick'];",
        "export { out, keys };",
      ].join('\n'),
    );
    await write(path.join(root, 'app', 'other.js'), 'export function call(obj, k) { return obj[k](); }\n');
    await write(path.join(root, 'app', 'dyn.js'), "import _ from 'lodash';\nexport const f = (k) => _[k](1);\n");
    await pkg(root, 'lodash', { main: 'index.js' }, {
      'index.js': 'module.exports = { template() {}, merge() {}, pick() {} };\n',
    });
  });

  afterAll(async () => {
    await fs.rm(root, { recursive: true, force: true });
  });

  it('records where each probed name is spelled, per package, and who imports the package', async () => {
    const c = await computeLoadClosure([path.join(root, 'app', 'index.js')], root, {
      apiProbe: { packages: new Set(['lodash']), names: new Set(['template', 'merge', 'pick', 'zip']) },
    });
    const u = c.apiUsage!;
    expect(u.filesScanned).toBe(3);
    expect(Object.keys(u.names.template!)).toEqual(['lodash']); // only the package's own definition
    expect(u.names.merge).toEqual({ '<app>': { count: 1, files: ['app/index.js'] }, lodash: { count: 1, files: ['node_modules/lodash/index.js'] } });
    expect(u.names.pick!['<app>']).toEqual({ count: 1, files: ['app/index.js'] });
    expect(u.names.zip).toBeUndefined();
    expect(u.importers).toEqual({ lodash: 1 });
    expect(u.dynamicDispatch).toEqual({}); // other.js dispatches dynamically but imports nothing probed
  });

  it('flags dynamic dispatch only in a file that imports the probed package', async () => {
    const c = await computeLoadClosure([path.join(root, 'app', 'dyn.js')], root, {
      apiProbe: { packages: new Set(['lodash']), names: new Set(['template']) },
    });
    expect(c.apiUsage!.dynamicDispatch).toEqual({ lodash: { count: 1, files: ['app/dyn.js'] } });
  });

  it('collects nothing when no probe is requested', async () => {
    const c = await computeLoadClosure([path.join(root, 'app', 'index.js')], root);
    expect(c.apiUsage).toBeUndefined();
  });
});
