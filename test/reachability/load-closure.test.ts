import { resolveAppModuleClosure } from '../../src/reachability/entrypoints/resolve.js';
import { detectEntryPoints } from '../../src/reachability/entrypoints/detect.js';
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
    // `_[k](1)` is both a computed call and a computed access on the default import — one entry, both kinds.
    expect(c.apiUsage!.dynamicDispatch).toEqual({ lodash: { count: 1, files: ['app/dyn.js'], kinds: ['computed-call', 'computed-access'] } });
  });

  it('collects nothing when no probe is requested', async () => {
    const c = await computeLoadClosure([path.join(root, 'app', 'index.js')], root);
    expect(c.apiUsage).toBeUndefined();
  });

  /** One app file, the probe on lodash; returns that package's blocker entry (or undefined). */
  async function blockerFor(code: string) {
    const dir = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-probe2-')));
    await write(path.join(dir, 'app', 'index.js'), code);
    await pkg(dir, 'lodash', { main: 'index.js' }, { 'index.js': 'module.exports = { template() {}, sub: { template() {} } };\n' });
    await write(path.join(dir, 'node_modules', 'lodash', 'fp.js'), "export * from './index.js';\n"); // the package re-exporting itself is fine
    try {
      const c = await computeLoadClosure([path.join(dir, 'app', 'index.js')], dir, {
        apiProbe: { packages: new Set(['lodash']), names: new Set(['template']) },
      });
      return c.apiUsage!.dynamicDispatch.lodash;
    } finally {
      await fs.rm(dir, { recursive: true, force: true });
    }
  }

  it('`export * from` the package outside it is a blocker; inside the package it is not', async () => {
    expect((await blockerFor("export * from 'lodash';\n"))?.kinds).toEqual(['export-all']);
    expect(await blockerFor("import _ from 'lodash';\nexport const x = _.sub.template();\n")).toBeUndefined();
  });

  it('a computed access on any import binding is a blocker, read or call', async () => {
    expect((await blockerFor("import * as L from 'lodash';\nexport const f = (k) => { const g = L[k]; return g(); };\n"))?.kinds).toContain('computed-access');
    expect((await blockerFor("import { sub } from 'lodash';\nexport const f = (k) => sub[k]();\n"))?.kinds).toContain('computed-access');
    expect((await blockerFor("import _ from 'lodash';\nexport const f = (k) => _.sub[k].call(null);\n"))?.kinds).toContain('computed-access');
    expect((await blockerFor("import _ from 'lodash';\nexport const f = () => _['sub'].template();\n"))).toBeUndefined(); // a literal key is spelled
  });

  it('a namespace, default, require or dynamic-import binding used as a value is a blocker', async () => {
    expect((await blockerFor("import * as L from 'lodash';\nexport const all = Object.values(L);\n"))?.kinds).toContain('opaque-use');
    expect((await blockerFor("import _ from 'lodash';\nconst o = _;\nexport { o };\n"))?.kinds).toContain('opaque-use');
    expect((await blockerFor("const _ = require('lodash');\nmodule.exports = { use: (f) => f(_) };\n"))?.kinds).toContain('opaque-use');
    expect((await blockerFor("export async function f() { const m = await import('lodash'); return [m]; }\n"))?.kinds).toContain('opaque-use');
    expect((await blockerFor("export const p = import('lodash').then((m) => m[Math.random() > 0.5 ? 'a' : 'b']());\n"))?.kinds).toContain('computed-access');
    // A named import may flow as a value (documented residual), and literal chains ending in a call are fine.
    expect(await blockerFor("import { sub } from 'lodash';\nexport const r = [1].map(sub);\n")).toBeUndefined();
    expect(await blockerFor("import * as L from 'lodash';\nexport const r = L.sub.template();\nL.sub.template();\n")).toBeUndefined();
  });

  it('a value handed back to the package through literals and constants is accounted for, a foreign call is not', async () => {
    // The node-forge corpus shape: a constant of the package inside a schema object
    // that only ever goes into the package's own call.
    const forge = [
      "import f from 'lodash';",
      'const SCHEMA = { tag: f.sub.KIND, value: [{ tag: f.sub.KIND }] };',
      'export function check(x) { return f.sub.template(x, SCHEMA); }',
      '',
    ].join('\n');
    expect(await blockerFor(forge)).toBeUndefined();
    expect(await blockerFor("import f from 'lodash';\nconst K = f.sub.KIND;\nexport const r = f.sub.template(K);\n")).toBeUndefined();
    // An alias of the whole module is judged by its own uses.
    expect(await blockerFor("import f from 'lodash';\nconst o = f;\nexport const r = o.sub.template();\n")).toBeUndefined();
    expect((await blockerFor("import f from 'lodash';\nconst o = f;\nexport const r = (k) => o[k]();\n"))?.kinds).toContain('computed-access');
    // Escapes the proof cannot follow still block: a foreign call, an export, a reassigned binding.
    expect((await blockerFor("import f from 'lodash';\ndeclare function other(v: unknown): void;\nexport const r = other(f.sub.KIND);\n"))?.kinds).toContain('opaque-use');
    expect((await blockerFor("import f from 'lodash';\nconst K = f.sub.KIND;\nexport { K };\n"))?.kinds).toContain('opaque-use');
    expect((await blockerFor("import f from 'lodash';\nlet K = f.sub.KIND;\nK = 1;\nexport const r = f.sub.template(K);\n"))?.kinds).toContain('opaque-use');
  });

  it('an unparseable importer makes every import opaque', async () => {
    expect((await blockerFor("import _ from 'lodash';\nexport const r = _.sub.template(;\n"))?.kinds).toContain('unparsed');
  });
});

describe('computeLoadClosure — build-injected runtimes are force-loaded, with the reason', () => {
  /** A fresh project whose only source file imports nothing; `files` are the config files under test. */
  async function closureWith(files: Record<string, string>) {
    const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-inj-')));
    await write(path.join(root, 'src', 'index.js'), 'export const x = 1;\n');
    await fs.mkdir(path.join(root, 'node_modules'), { recursive: true });
    for (const [rel, content] of Object.entries(files)) await write(path.join(root, rel), content);
    try {
      return await computeLoadClosure([path.join(root, 'src', 'index.js')], root);
    } finally {
      await fs.rm(root, { recursive: true, force: true });
    }
  }
  const babel = (cfg: unknown) => JSON.stringify(cfg);

  it('adds nothing when no build config injects a runtime (and `next` is absent)', async () => {
    const c = await closureWith({ 'package.json': '{"name":"app","dependencies":{"@babel/runtime":"7.26.9","core-js":"3.0.0","tslib":"2.0.0"}}' });
    expect(c.frameworkRuntime.size).toBe(0);
    expect(c.frameworkRuntimeWhy).toEqual({});
    expect(c.loadedPackages.has('@babel/runtime')).toBe(false); // declared, never loaded
  });

  it('@babel/plugin-transform-runtime in babel.config.json injects @babel/runtime', async () => {
    const c = await closureWith({
      'babel.config.json': babel({ presets: [['@babel/preset-env', { targets: 'defaults' }]], plugins: [['@babel/plugin-transform-runtime', { helpers: true, regenerator: false }]] }),
    });
    expect([...c.frameworkRuntime]).toEqual(['@babel/runtime']);
    expect(c.loadedPackages.has('@babel/runtime')).toBe(true);
    expect(c.frameworkRuntimeWhy['@babel/runtime']).toContain('babel.config.json');
    expect(c.frameworkRuntimeWhy['@babel/runtime']).toContain('@babel/plugin-transform-runtime');
    // preset-env without useBuiltIns injects no polyfills.
    expect(c.frameworkRuntime.has('core-js')).toBe(false);
  });

  it('transform-runtime with `helpers: false` injects nothing; `corejs: 3` targets the corejs3 runtime', async () => {
    const off = await closureWith({ '.babelrc': babel({ plugins: [['@babel/plugin-transform-runtime', { helpers: false }]] }) });
    expect(off.frameworkRuntime.size).toBe(0);
    const cj = await closureWith({ '.babelrc.json': babel({ plugins: [['transform-runtime', { corejs: 3 }]] }) });
    expect([...cj.frameworkRuntime]).toEqual(['@babel/runtime-corejs3']);
    expect(cj.frameworkRuntimeWhy['@babel/runtime-corejs3']).toContain('.babelrc.json');
  });

  it('@babel/preset-env useBuiltIns usage|entry injects core-js and regenerator-runtime; false does not', async () => {
    const on = await closureWith({ 'babel.config.json': babel({ presets: [['@babel/preset-env', { useBuiltIns: 'usage', corejs: 3 }]] }) });
    expect([...on.frameworkRuntime].sort()).toEqual(['core-js', 'regenerator-runtime']);
    expect(on.frameworkRuntimeWhy['core-js']).toContain('useBuiltIns: "usage"');
    const entry = await closureWith({ 'babel.config.json': babel({ env: { production: { presets: [['@babel/env', { useBuiltIns: 'entry' }]] } } }) });
    expect(entry.frameworkRuntime.has('core-js')).toBe(true); // found under `env`
    const off = await closureWith({ 'babel.config.json': babel({ presets: [['@babel/preset-env', { useBuiltIns: false }]] }) });
    expect(off.frameworkRuntime.size).toBe(0);
  });

  it('reads the package.json "babel" key and scans a JavaScript config textually', async () => {
    const pj = await closureWith({ 'package.json': JSON.stringify({ name: 'app', babel: { plugins: ['@babel/plugin-transform-runtime'] } }) });
    expect([...pj.frameworkRuntime]).toEqual(['@babel/runtime']);
    expect(pj.frameworkRuntimeWhy['@babel/runtime']).toContain('package.json "babel"');
    const js = await closureWith({ 'babel.config.js': "module.exports = { plugins: [['@babel/plugin-transform-runtime', { corejs: 2 }]] };\n" });
    expect([...js.frameworkRuntime]).toEqual(['@babel/runtime-corejs2']);
    expect(js.frameworkRuntimeWhy['@babel/runtime-corejs2']).toContain('not executed');
    const jsOff = await closureWith({ 'babel.config.cjs': "module.exports = { plugins: [['@babel/plugin-transform-runtime', { helpers: false }]] };\n" });
    expect(jsOff.frameworkRuntime.size).toBe(0);
  });

  describe('a JavaScript Babel config is read from its AST, never executed', () => {
    const rt = "'@babel/plugin-transform-runtime'";
    const cases: [string, string, string[]][] = [
      ['`helpers: false` on ANOTHER plugin does not switch transform-runtime off',
        `module.exports = { plugins: [[${rt}, { corejs: 3 }], ['some-other-plugin', { helpers: false }]] };`, ['@babel/runtime-corejs3']],
      ['`helpers: false` in a comment does not either',
        `// helpers: false was tried once\nmodule.exports = { plugins: [${rt}] };`, ['@babel/runtime']],
      ['a literal `helpers: false` on the plugin itself switches it off',
        `module.exports = { plugins: [[${rt}, { helpers: false }]] };`, []],
      ['a non-literal `helpers` cannot be decided: the package counts',
        `const prod = process.env.NODE_ENV === 'production';\nmodule.exports = { plugins: [[${rt}, { helpers: prod }]] };`, ['@babel/runtime']],
      ['options held in a variable cannot be read: every runtime flavour counts',
        `const opts = { helpers: false };\nmodule.exports = { plugins: [[${rt}, opts]] };`, ['@babel/runtime', '@babel/runtime-corejs2', '@babel/runtime-corejs3']],
      ['a non-literal `corejs` counts every flavour',
        `module.exports = (api) => ({ plugins: [[${rt}, { corejs: api.env('legacy') ? 2 : 3 }]] });`, ['@babel/runtime', '@babel/runtime-corejs2', '@babel/runtime-corejs3']],
      ['a plugin named through require.resolve is the same plugin',
        `module.exports = { plugins: [[require.resolve(${rt}), { corejs: { version: 3 } }]] };`, ['@babel/runtime-corejs3']],
      ['a plugin name held in a variable counts, options unknown',
        `const runtime = ${rt};\nmodule.exports = { plugins: [[runtime, { helpers: false }]] };`, ['@babel/runtime', '@babel/runtime-corejs2', '@babel/runtime-corejs3']],
      ['a `useBuiltIns` that is not a literal cannot be decided: the polyfills count',
        `const mode = process.env.POLYFILL;\nmodule.exports = { presets: [['@babel/preset-env', { useBuiltIns: mode }]] };`, ['core-js', 'regenerator-runtime']],
      ['a ternary `useBuiltIns` counts too',
        `module.exports = { presets: [['@babel/preset-env', { useBuiltIns: process.env.X ? 'usage' : false }]] };`, ['core-js', 'regenerator-runtime']],
      ['a preset tuple built apart from the list is still read',
        `const env = ['@babel/preset-env', { useBuiltIns: 'entry', corejs: 3 }];\nmodule.exports = { presets: [env] };`, ['core-js', 'regenerator-runtime']],
      ['preset-env with literal options and no useBuiltIns injects nothing',
        `module.exports = { presets: [['@babel/preset-env', { targets: 'defaults' }], '@babel/preset-react'] };`, []],
      ['a plugin only named in a comment is not enabled',
        `// plugins: [${rt}]\nmodule.exports = { presets: ['@babel/preset-react'] };`, []],
    ];
    for (const [name, code, want] of cases) {
      it(name, async () => {
        const c = await closureWith({ 'babel.config.js': code + '\n' });
        expect([...c.frameworkRuntime].sort()).toEqual(want);
      });
    }

    it('a config that does not parse falls back to the text, where any mention counts', async () => {
      const c = await closureWith({ 'babel.config.js': `module.exports = { plugins: [[${rt}, { helpers: false }]] ;;; ( \n` });
      expect([...c.frameworkRuntime]).toContain('@babel/runtime');
    });
  });

  it('tsconfig importHelpers injects tslib — also through `extends`, and not when false', async () => {
    const on = await closureWith({ 'tsconfig.json': '{\n  // helpers from tslib\n  "compilerOptions": { "importHelpers": true, },\n}\n' });
    expect([...on.frameworkRuntime]).toEqual(['tslib']);
    expect(on.frameworkRuntimeWhy['tslib']).toContain('tsconfig.json');
    const ext = await closureWith({ 'tsconfig.json': '{ "extends": "./tsconfig.base" }', 'tsconfig.base.json': '{ "compilerOptions": { "importHelpers": true } }' });
    expect([...ext.frameworkRuntime]).toEqual(['tslib']);
    expect(ext.frameworkRuntimeWhy['tslib']).toContain('tsconfig.base.json');
    const off = await closureWith({ 'tsconfig.json': '{ "extends": "./tsconfig.base", "compilerOptions": { "importHelpers": false } }', 'tsconfig.base.json': '{ "compilerOptions": { "importHelpers": true } }' });
    expect(off.frameworkRuntime.size).toBe(0);
  });

  it('keeps the Next.js runtime rule and its reason', async () => {
    const c = await closureWith({ 'package.json': '{"name":"app","dependencies":{"next":"16.2.4"}}' });
    expect([...c.frameworkRuntime]).toEqual(['next']);
    expect(c.frameworkRuntimeWhy['next']).toContain('Next.js server');
  });
});

describe('computeLoadClosure: worker and service-worker scripts are loads (2026-12-07, corpus COV-workers)', () => {
  let root: string;
  beforeAll(async () => {
    root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-lc-worker-')));
    await pkg(root, 'lodash', { main: 'index.js' }, { 'index.js': 'module.exports = {};' });
    await pkg(root, 'left-pad', { main: 'index.js' }, { 'index.js': 'module.exports = {};' });
    await write(path.join(root, 'package.json'), JSON.stringify({ name: 'app', version: '1.0.0' }));
    await write(path.join(root, 'src', 'worker.js'), "import _ from 'lodash';\nself.onmessage = (e) => _.template(e.data)();\n");
    await write(path.join(root, 'src', 'sw.js'), "import pad from 'left-pad';\nself.addEventListener('fetch', () => pad('x'));\n");
  });
  afterAll(async () => {
    await fs.rm(root, { recursive: true, force: true });
  });
  const closure = async (main: string) => {
    await write(path.join(root, 'src', 'main.js'), main);
    return computeLoadClosure([path.join(root, 'src', 'main.js')], root);
  };

  it('follows new Worker(new URL(rel, import.meta.url)) and serviceWorker.register(new URL(…)) as static edges', async () => {
    const c = await closure(
      "const w = new Worker(new URL('./worker.js', import.meta.url), { type: 'module' });\n" +
        "navigator.serviceWorker.register(new URL('./sw.js', import.meta.url));\n",
    );
    expect(c.bounded).toBe(true);
    expect(c.loadedPackages.has('lodash')).toBe(true);
    expect(c.loadedPackages.has('left-pad')).toBe(true);
  });

  it('follows a relative string literal, and walks the whole package for an absolute path or a variable', async () => {
    const literal = await closure("new SharedWorker('./worker.js');\n");
    expect(literal.loadedPackages.has('lodash')).toBe(true);
    expect(literal.loadedPackages.has('left-pad')).toBe(false);
    // '/sw.js' is a web path, not a file path: the script is SOME local file → walk them all.
    const absolute = await closure("navigator.serviceWorker.register('/sw.js');\n");
    expect(absolute.loadedPackages.has('left-pad')).toBe(true);
    expect(absolute.loadedPackages.has('lodash')).toBe(true);
    const variable = await closure("export const start = (url) => new Worker(url);\n");
    expect(variable.loadedPackages.has('lodash')).toBe(true);
  });

  it('without a worker construction the worker file is not loaded (the control)', async () => {
    const c = await closure("export const nothing = 1;\n");
    expect(c.loadedPackages.has('lodash')).toBe(false);
  });
});

describe('a workspace MEMBER as the project: dependencies hoisted to the monorepo root (2026-12-07, COV-monorepo-workspaces)', () => {
  let root: string;
  let member: string;
  beforeAll(async () => {
    root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-lc-ws-')));
    member = path.join(root, 'packages', 'web');
    await write(path.join(root, 'package.json'), JSON.stringify({ name: 'mono', workspaces: ['packages/*'] }));
    await pkg(root, 'lodash', { main: 'index.js' }, { 'index.js': 'module.exports = {};' });
    await write(path.join(root, 'packages', 'lib', 'package.json'), JSON.stringify({ name: '@acme/lib', version: '1.0.0', main: 'index.js' }));
    await write(path.join(root, 'packages', 'lib', 'index.js'), "const _ = require('lodash');\nmodule.exports = { render: (s) => _.template(s)() };\n");
    await fs.mkdir(path.join(root, 'node_modules', '@acme'), { recursive: true });
    await fs.symlink(path.join(root, 'packages', 'lib'), path.join(root, 'node_modules', '@acme', 'lib'), 'dir');
    await write(path.join(member, 'package.json'), JSON.stringify({ name: '@acme/web', version: '1.0.0' }));
    await write(path.join(member, 'src', 'main.js'), "const { render } = require('@acme/lib');\nrender('x');\n");
  });
  afterAll(async () => {
    await fs.rm(root, { recursive: true, force: true });
  });

  it('counts the root install as installed, and never proves the sibling library\'s dependency unloaded', async () => {
    const { hasNodeModules } = await import('../../src/reachability/index.js');
    expect(await hasNodeModules(member)).toBe(true); // hoisted to the root: no node_modules in the member itself
    expect(await hasNodeModules(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-lc-none-')))).toBe(false);
    const c = await computeLoadClosure([path.join(member, 'src', 'main.js')], member);
    // Before: '@acme/lib' was "not installed" (a safe leaf) and lodash was absent from a bounded closure — a false proof.
    expect(c.loadedPackages.has('@acme/lib')).toBe(true);
    expect(c.loadedPackages.has('lodash')).toBe(true);
  });
});

describe('computeLoadClosure: specifiers that resolve to something that cannot load code', () => {
  async function closureWith(files: Record<string, string>) {
    const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-lc-leaf-')));
    for (const [f, c] of Object.entries(files)) await write(path.join(root, f), c);
    return { root, closure: await computeLoadClosure([path.join(root, 'index.js')], root) };
  }

  it('an extensionless subpath reaches an exports map that only declares "./*.js"', async () => {
    const { closure } = await closureWith({
      'index.js': "require('membrane/formatter');\n",
      'node_modules/membrane/package.json':
        '{"name":"membrane","main":"dist/index.cjs.js","exports":{".":"./dist/index.cjs.js","./*.js":{"require":"./dist/*.cjs.js"}}}',
      'node_modules/membrane/dist/index.cjs.js': 'module.exports = 1;\n',
      'node_modules/membrane/dist/formatter.cjs.js': "require('inner');\n",
      'node_modules/inner/package.json': '{"name":"inner"}',
      'node_modules/inner/index.js': 'module.exports = 1;\n',
    });
    expect(closure.unresolvedPackages).toEqual([]);
    expect(closure.loadedPackages.has('inner')).toBe(true);
  });

  it('a package whose entry is a JSON file is a data leaf', async () => {
    const { closure } = await closureWith({
      'index.js': "require('spdx-license-ids');\nrequire('spdx-license-ids/deprecated');\nrequire('tlds');\n",
      'node_modules/spdx-license-ids/package.json': '{"name":"spdx-license-ids"}',
      'node_modules/spdx-license-ids/index.json': '[]',
      'node_modules/spdx-license-ids/deprecated.json': '[]',
      'node_modules/tlds/package.json': '{"name":"tlds","main":"index.json"}',
      'node_modules/tlds/index.json': '[]',
    });
    expect(closure.unresolvedPackages).toEqual([]);
    expect(closure.bounded).toBe(true);
  });

  it('a subpath the installed package does not contain stays unresolved', async () => {
    const { closure } = await closureWith({
      'index.js': "require('eslint/lib/util/glob-utils');\n",
      'node_modules/eslint/package.json': '{"name":"eslint","main":"lib/api.js"}',
      'node_modules/eslint/lib/api.js': 'module.exports = 1;\n',
    });
    expect(closure.unresolvedPackages.map((u) => u.pkg)).toEqual(['eslint']);
    expect(closure.bounded).toBe(false);
  });

  it('a types-only package (only a .d.ts at its entry) is a leaf, not an unresolved load', async () => {
    const { closure } = await closureWith({
      'index.js': "import 'csstype';\nimport '@react-types/shared';\nimport 'crashme/dist/types';\n",
      'node_modules/csstype/package.json': '{"name":"csstype","types":"index.d.ts"}',
      'node_modules/csstype/index.d.ts': 'export type A = 1;\n',
      'node_modules/@react-types/shared/package.json': '{"name":"@react-types/shared","types":"src/index.d.ts"}',
      'node_modules/@react-types/shared/src/index.d.ts': 'export type A = 1;\n',
      'node_modules/crashme/package.json': '{"name":"crashme","main":"dist/lib.js"}',
      'node_modules/crashme/dist/lib.js': 'module.exports = 1;\n',
      'node_modules/crashme/dist/types.d.ts': 'export type A = 1;\n',
    });
    expect(closure.unresolvedPackages).toEqual([]);
    expect(closure.bounded).toBe(true);
    // Recorded as reached: one fewer package prunable, never one more.
    expect(closure.loadedPackages.has('csstype')).toBe(true);
  });

  it('types-only applies ONLY where no JS exists: `types` beside a JS `main`/`exports` follows the JS', async () => {
    const { closure } = await closureWith({
      'index.js': "import 'typed';\nimport 'typed/sub';\nimport 'mapped';\nimport 'mapped/feature';\n",
      // `types` names a .d.ts, `main` names JS: the JS is the entry.
      'node_modules/typed/package.json': '{"name":"typed","main":"lib/index.js","types":"lib/index.d.ts"}',
      'node_modules/typed/lib/index.js': "require('via-main');\n",
      'node_modules/typed/lib/index.d.ts': 'export {};\n',
      // A subpath with both `sub.js` and `sub.d.ts`.
      'node_modules/typed/sub.js': "require('via-sub');\n",
      'node_modules/typed/sub.d.ts': 'export {};\n',
      // An exports map whose conditions carry `types` first.
      'node_modules/mapped/package.json':
        '{"name":"mapped","types":"./dist/index.d.ts","exports":{".":{"types":"./dist/index.d.ts","default":"./dist/index.js"},"./feature":{"types":"./dist/feature.d.ts","default":"./dist/feature.js"}}}',
      'node_modules/mapped/dist/index.js': "require('via-exports');\n",
      'node_modules/mapped/dist/index.d.ts': 'export {};\n',
      'node_modules/mapped/dist/feature.js': "require('via-exports-sub');\n",
      'node_modules/mapped/dist/feature.d.ts': 'export {};\n',
      ...Object.fromEntries(
        ['via-main', 'via-sub', 'via-exports', 'via-exports-sub'].flatMap((n) => [
          [`node_modules/${n}/package.json`, `{"name":"${n}"}`],
          [`node_modules/${n}/index.js`, 'module.exports = 1;\n'],
        ]),
      ),
    });
    for (const n of ['via-main', 'via-sub', 'via-exports', 'via-exports-sub']) {
      expect(closure.loadedPackages.has(n), n).toBe(true);
    }
    expect(closure.bounded).toBe(true);
  });

  it('a declaration beside a native binding is NOT a types-only leaf', async () => {
    const { closure } = await closureWith({
      'index.js': "require('addon');\n",
      'node_modules/addon/package.json': '{"name":"addon","main":"binding.node","types":"binding.d.ts"}',
      'node_modules/addon/binding.node': '',
      'node_modules/addon/binding.d.ts': 'export {};\n',
    });
    expect(closure.unresolvedPackages.map((u) => u.pkg)).toEqual(['addon']);
    expect(closure.bounded).toBe(false);
  });

  it('the implicit index is not walked beside a manifest entry that exists', async () => {
    // fast-json-patch ships a stray index.ts whose imports point at unpublished sources.
    const { root, closure } = await closureWith({
      'index.js': "require('fjp');\n",
      'node_modules/fjp/package.json': '{"name":"fjp","main":"index.js","module":"index.mjs"}',
      'node_modules/fjp/index.js': 'module.exports = 1;\n',
      'node_modules/fjp/index.mjs': 'export default 1;\n',
      'node_modules/fjp/index.ts': "export * from './src/core';\n",
    });
    expect(closure.unresolved).toEqual([]);
    expect(closure.bounded).toBe(true);
    void root;
  });

  it('the implicit index is still the entry when the manifest names none that exists', async () => {
    const { closure } = await closureWith({
      'index.js': "require('noentry');\n",
      'node_modules/noentry/package.json': '{"name":"noentry","main":"gone.js"}',
      'node_modules/noentry/index.js': "require('inner');\n",
      'node_modules/inner/package.json': '{"name":"inner"}',
      'node_modules/inner/index.js': 'module.exports = 1;\n',
    });
    expect(closure.loadedPackages.has('inner')).toBe(true);
    expect(closure.bounded).toBe(true);
  });

  it('a declared main that is MISSING falls back to index.*, as Node does, even beside a .d.ts', async () => {
    const { closure } = await closureWith({
      'index.js': "require('fallback');\nrequire('fallback-ts');\n",
      'node_modules/fallback/package.json': '{"name":"fallback","main":"dist/gone.js","types":"index.d.ts"}',
      'node_modules/fallback/index.js': "require('via-index');\n",
      'node_modules/fallback/index.d.ts': 'export {};\n',
      // Same, where the only index is TypeScript source.
      'node_modules/fallback-ts/package.json': '{"name":"fallback-ts","main":"./lib/missing"}',
      'node_modules/fallback-ts/index.ts': "import 'via-index-ts';\n",
      'node_modules/via-index/package.json': '{"name":"via-index"}',
      'node_modules/via-index/index.js': 'module.exports = 1;\n',
      'node_modules/via-index-ts/package.json': '{"name":"via-index-ts"}',
      'node_modules/via-index-ts/index.js': 'module.exports = 1;\n',
    });
    expect(closure.loadedPackages.has('via-index')).toBe(true);
    expect(closure.loadedPackages.has('via-index-ts')).toBe(true);
    expect(closure.unresolvedPackages).toEqual([]);
    expect(closure.bounded).toBe(true);
  });
});

describe('computeLoadClosure: a worker URL that names a package', () => {
  async function closureWith(files: Record<string, string>) {
    const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-lc-wurl-')));
    for (const [f, c] of Object.entries(files)) await write(path.join(root, f), c);
    return { root, closure: await computeLoadClosure([path.join(root, 'src', 'index.js')], root) };
  }
  const editor = {
    'node_modules/editor/package.json': '{"name":"editor","main":"index.js"}',
    'node_modules/editor/index.js': 'module.exports = 1;\n',
    'node_modules/editor/esm/json.worker.js': "import 'worker-dep';\n",
    'node_modules/worker-dep/package.json': '{"name":"worker-dep"}',
    'node_modules/worker-dep/index.js': 'module.exports = 1;\n',
    // Tooling the app never imports: reached only if the whole project is walked.
    'eslint.config.js': "require('tooling');\n",
    'node_modules/tooling/package.json': '{"name":"tooling"}',
    'node_modules/tooling/index.js': 'module.exports = require(process.env.X);\n',
  };

  it('follows the package file and does NOT walk the whole project', async () => {
    const { closure } = await closureWith({
      'src/index.js': "new Worker(new URL('editor/esm/json.worker', import.meta.url));\n",
      ...editor,
    });
    expect(closure.loadedPackages.has('editor')).toBe(true);
    expect(closure.loadedPackages.has('worker-dep')).toBe(true);
    expect(closure.loadedPackages.has('tooling')).toBe(false);
    expect(closure.bounded).toBe(true);
  });

  it('also follows a LOCAL file at that relative path, which a bundler prefers', async () => {
    const { closure } = await closureWith({
      'src/index.js': "new Worker(new URL('editor/esm/json.worker', import.meta.url));\n",
      'src/editor/esm/json.worker.js': "import 'local-only-dep';\n",
      'node_modules/local-only-dep/package.json': '{"name":"local-only-dep"}',
      'node_modules/local-only-dep/index.js': 'module.exports = 1;\n',
      ...editor,
    });
    expect(closure.loadedPackages.has('local-only-dep')).toBe(true);
    expect(closure.loadedPackages.has('worker-dep')).toBe(true);
  });

  it('an installed package that lacks the named file keeps the closure unbounded', async () => {
    const { closure } = await closureWith({
      'src/index.js': "new Worker(new URL('editor/esm/gone.worker', import.meta.url));\n",
      ...editor,
    });
    expect(closure.unresolvedPackages.map((u) => u.pkg)).toEqual(['editor']);
    expect(closure.bounded).toBe(false);
  });

  it('a non-literal worker URL still walks the project', async () => {
    const { closure } = await closureWith({
      'src/index.js': 'new Worker(new URL(name, import.meta.url));\n',
      ...editor,
    });
    expect(closure.loadedPackages.has('tooling')).toBe(true);
    expect(closure.bounded).toBe(false);
  });
});

describe('computeLoadClosure: a relative dynamic load with a readable pattern', () => {
  type Opts = Parameters<typeof computeLoadClosure>[2];
  async function closureWith(files: Record<string, string>, opts: Opts = {}) {
    const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-lc-pat-')));
    for (const [f, c] of Object.entries(files)) await write(path.join(root, f), c);
    const app = Object.keys(files)
      // The app's import closure: its top-level files, never what only a pattern names.
      .filter((f) => /^src\/[^/]+\.js$/.test(f))
      .map((f) => path.join(root, f));
    return computeLoadClosure(app, root, opts);
  }
  const dep = (n: string) => ({
    [`node_modules/${n}/package.json`]: `{"name":"${n}"}`,
    [`node_modules/${n}/index.js`]: 'module.exports = 1;\n',
  });
  const project = {
    // Inside the pattern's directory: a bundler's context module includes it.
    'src/panels/graph/module.js': "require('in-context');\n",
    // Outside it: only a whole-project walk reaches these.
    'tools/admin.js': "require('tooling');\n",
    ...dep('in-context'),
    ...dep('tooling'),
  };
  /** A bundled SPA: a bundler, a DOM mount, nothing that runs in Node. */
  const spa = {
    'package.json': '{"dependencies":{"react-dom":"18.0.0"},"devDependencies":{"webpack":"5.0.0"}}',
    'src/index.js': "import { createRoot } from 'react-dom/client';\ncreateRoot(el).render(null);\nimport(`./panels/${id}/module`);\n",
    ...dep('react-dom'),
    'node_modules/react-dom/client.js': 'module.exports = 1;\n',
    ...project,
  };
  const web = { platform: 'web' as const };

  it('a pattern that ends in a data extension walks nothing, on any platform', async () => {
    for (const opts of [{}, web, { platform: 'react-native' as const }]) {
      const c = await closureWith({ 'src/index.js': 'import(`../locales/${code}/app.json`);\n', ...project }, opts);
      expect(c.loadedPackages.has('tooling'), JSON.stringify(opts)).toBe(false);
      expect(c.loadedPackages.has('in-context'), JSON.stringify(opts)).toBe(false);
      expect(c.bounded, JSON.stringify(opts)).toBe(true);
    }
  });

  it('in a browser-bundle app, a pattern with a directory prefix walks that directory only', async () => {
    const c = await closureWith(spa, web);
    expect(c.loadedPackages.has('in-context')).toBe(true);
    expect(c.loadedPackages.has('tooling')).toBe(false);
    expect(c.bounded).toBe(true);
  });

  it('a Node server keeps the project-wide walk: the variable can hold ../ and leave the directory', async () => {
    // At run time `name` is '../../tools/admin': Node resolves './plugins/../../tools/admin'
    // to tools/admin.js, outside ./plugins/. Only the project-wide walk sees it.
    const c = await closureWith(
      {
        'package.json': '{"dependencies":{"express":"4.0.0"},"devDependencies":{"webpack":"5.0.0"}}',
        'src/index.js':
          "const app = require('express')();\nconst name = '../../tools/admin';\nrequire('./plugins/' + name);\n",
        'src/plugins/a.js': 'module.exports = 1;\n',
        ...dep('express'),
        ...project,
      },
      web,
    );
    expect(c.loadedPackages.has('tooling')).toBe(true);
  });

  it('every sign of Node execution keeps the project-wide walk', async () => {
    const cases: Record<string, [Record<string, string>, Opts]> = {
      'platform unknown': [{}, {}],
      'react-native': [{}, { platform: 'react-native' }],
      'runtime scripts declared': [{}, { platform: 'web', hasRuntimeScripts: true }],
      'no bundler': [{ 'package.json': '{"dependencies":{"react-dom":"18.0.0"}}' }, web],
      'a meta-framework': [
        { 'package.json': '{"dependencies":{"react-dom":"18.0.0","next":"15.0.0"},"devDependencies":{"webpack":"5.0.0"}}' },
        web,
      ],
      'a Node-only import in an app file': [{ 'src/util.js': "import fs from 'node:fs';\n" }, web],
      "a server renderer's Node build in an app file": [{ 'src/ssr.js': "import { renderToPipeableStream } from 'react-dom/server.node';\n" }, web],
      'no DOM mount': [{ 'src/index.js': 'import(`./panels/${id}/module`);\n' }, web],
    };
    for (const [name, [override, opts]] of Object.entries(cases)) {
      const c = await closureWith({ ...spa, ...override }, opts);
      expect(c.loadedPackages.has('in-context'), name).toBe(true);
      expect(c.loadedPackages.has('tooling'), name).toBe(true);
    }
  });

  it('a prefix that leaves the package, or an opaque local load beside the pattern, walks the whole package', async () => {
    const mount = "import { createRoot } from 'react-dom/client';\ncreateRoot(el).render(null);\n";
    const escaping = await closureWith({ ...spa, 'src/index.js': mount + 'import(`../../${anything}`);\n' }, web);
    expect(escaping.loadedPackages.has('tooling')).toBe(true);
    // A worker started from an unknown URL: where Node may run the app, an unknown local file (the
    // package is walked); in a browser bundle, a file the app serves — the pattern's directory still is walked.
    const worker = { ...spa, 'src/index.js': mount + 'import(`./panels/${id}/module`);\nnew Worker(url);\n' };
    expect((await closureWith(worker, {})).loadedPackages.has('tooling')).toBe(true);
    const served = await closureWith(worker, web);
    expect(served.loadedPackages.has('tooling')).toBe(false);
    expect(served.loadedPackages.has('in-context')).toBe(true);
    const mixed = await closureWith(
      { ...spa, 'src/index.js': mount + 'import(`../locales/${c}.json`);\nimport(`./panels/${id}/module`);\n' },
      web,
    );
    expect(mixed.loadedPackages.has('in-context')).toBe(true);
    expect(mixed.loadedPackages.has('tooling')).toBe(false);
  });
});

describe('computeLoadClosure: a worker started from a blob URL inside a wrapper class', () => {
  async function closureWith(files: Record<string, string>) {
    const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-lc-wrap-')));
    for (const [f, c] of Object.entries(files)) await write(path.join(root, f), c);
    return computeLoadClosure([path.join(root, 'src', 'index.js')], root);
  }
  const dep = (n: string) => ({
    [`node_modules/${n}/package.json`]: `{"name":"${n}"}`,
    [`node_modules/${n}/index.js`]: 'module.exports = 1;\n',
  });
  const WRAPPER = `export class CorsWorker {
    constructor(url, options) {
      const objectURL = URL.createObjectURL(new Blob([\`importScripts('\${url.toString()}');\`]));
      return new Worker(objectURL, options);
    }
  }
`;
  const base = {
    'src/utils/CorsWorker.js': WRAPPER,
    'src/a.worker.js': "import 'worker-dep';\n",
    // Reached only by walking the whole project.
    'tools/admin.js': "require('tooling');\n",
    ...dep('worker-dep'),
    ...dep('tooling'),
  };
  const literal = "new URL('./a.worker', import.meta.url)";
  const walked = (c: Awaited<ReturnType<typeof closureWith>>) => c.loadedPackages.has('tooling');

  it('every call site passes new URL(literal, import.meta.url): no walk, the scripts are edges', async () => {
    const c = await closureWith({
      ...base,
      'src/index.js': `import { CorsWorker as Worker } from './utils/CorsWorker';\nimport './other';\nnew Worker(${literal}, { name: 'a' });\n`,
      'src/other.js': `import { CorsWorker } from './utils/CorsWorker';\nexport const w = () => new CorsWorker(${literal});\n`,
    });
    expect(walked(c)).toBe(false);
    expect(c.loadedPackages.has('worker-dep')).toBe(true);
    expect(c.bounded).toBe(true);
  });

  it('a barrel that re-exports the class under its own name is followed to its importers', async () => {
    const files = {
      ...base,
      'src/utils/index.js': "export * from './CorsWorker';\n",
      'src/index.js': `import { CorsWorker } from './utils';\nnew CorsWorker(${literal});\n`,
    };
    expect(walked(await closureWith(files))).toBe(false);
    expect(
      walked(await closureWith({ ...files, 'src/index.js': `import * as utils from './utils';\nnew utils.CorsWorker(${literal});\nregister(utils);\n` })),
    ).toBe(true);
    expect(
      walked(await closureWith({ ...files, 'src/index.js': `import * as utils from './utils';\nnew utils.CorsWorker(${literal});\n` })),
    ).toBe(false);
  });

  it('any other use of the class keeps the walk', async () => {
    const imp = "import { CorsWorker } from './utils/CorsWorker';\n";
    const uses: Record<string, string> = {
      'a non-literal argument': imp + 'new CorsWorker(someUrl);\n',
      'a URL not based on import.meta.url': imp + "new CorsWorker(new URL('./a.worker', location.href));\n",
      'a subclass': imp + `class Mine extends CorsWorker {}\nnew Mine(${literal});\n`,
      'the class passed as a value': imp + `start(CorsWorker);\nnew CorsWorker(${literal});\n`,
      'a local alias': imp + `const W = CorsWorker;\nnew W(${literal});\n`,
      'the class stored in an object': imp + 'export const workers = { CorsWorker };\n',
      'a re-export under another name': "export { CorsWorker as Starter } from './utils/CorsWorker';\n",
      'the module loaded with require': "const m = require('./utils/CorsWorker');\n",
      'the module loaded with import()': "import('./utils/CorsWorker').then(use);\n",
      'a computed read off the namespace': "import * as ns from './utils/CorsWorker';\nnew ns[k](x);\n",
    };
    for (const [name, code] of Object.entries(uses)) {
      expect(walked(await closureWith({ ...base, 'src/index.js': code })), name).toBe(true);
    }
  });

  it('importers are found through the app\'s aliases, by resolved file', async () => {
    const aliased = {
      ...base,
      'tsconfig.json': '{ "compilerOptions": { "baseUrl": "src", "paths": { "@workers/*": ["utils/*"] } } }',
    };
    // A literal call site through a tsconfig path: still no walk, and the alias is followed.
    expect(
      walked(await closureWith({ ...aliased, 'src/index.js': `import { CorsWorker as W } from '@workers/CorsWorker';\nnew W(${literal});\n` })),
    ).toBe(false);
    // The same alias with a non-literal argument, and through baseUrl.
    expect(
      walked(await closureWith({ ...aliased, 'src/index.js': "import { CorsWorker as W } from '@workers/CorsWorker';\nnew W(u);\n" })),
    ).toBe(true);
    expect(
      walked(await closureWith({ ...aliased, 'src/index.js': "import { CorsWorker } from 'utils/CorsWorker';\nnew CorsWorker(u);\n" })),
    ).toBe(true);
  });

  it('a namespace reached under an unrelated alias and indexed by a computed key keeps the walk', async () => {
    for (const [name, config] of Object.entries({
      'webpack resolve.alias': {
        'webpack.config.js':
          "const path = require('path');\nmodule.exports = { resolve: { alias: { starter$: path.resolve(__dirname, 'src/utils/CorsWorker.js') } } };\n",
      },
      'vite resolve.alias': {
        'vite.config.ts':
          "import { fileURLToPath } from 'node:url';\nexport default { resolve: { alias: [{ find: 'starter', replacement: fileURLToPath(new URL('./src/utils/CorsWorker.js', import.meta.url)) }] } };\n",
      },
      'webpack resolve.modules': {
        'build/webpack.common.js': "const path = require('path');\nmodule.exports = { resolve: { modules: ['node_modules', path.resolve('src/utils')] } };\n",
        'package.json': '{"scripts":{"build":"webpack --config build/webpack.common.js"}}',
        'src/utils/starter.js': "export * from './CorsWorker';\n",
      },
    })) {
      const computed = await closureWith({ ...base, ...config, 'src/index.js': `import * as ns from 'starter';\nnew ns[kind](${literal});\n` });
      expect(walked(computed), name).toBe(true);
      const literalUse = await closureWith({ ...base, ...config, 'src/index.js': `import * as ns from 'starter';\nnew ns.CorsWorker(${literal});\n` });
      expect(walked(literalUse), name).toBe(false);
    }
  });

  it('a bundler config that cannot be read whole makes an unplaced request a possible importer', async () => {
    const config = { 'webpack.config.js': 'module.exports = { resolve: { alias: { ...require("./aliases") } } };\n' };
    const asValue = await closureWith({ ...base, ...config, 'src/index.js': `import * as ns from 'somewhere';\nregister(ns);\nimport { CorsWorker } from './utils/CorsWorker';\nnew CorsWorker(${literal});\n` });
    expect(walked(asValue)).toBe(true);
    // The same file with a complete (here: absent) config: `somewhere` is simply not installed.
    const complete = await closureWith({ ...base, 'src/index.js': `import * as ns from 'somewhere';\nregister(ns);\nimport { CorsWorker } from './utils/CorsWorker';\nnew CorsWorker(${literal});\n` });
    expect(walked(complete)).toBe(false);
  });

  it('the class as a default export keeps the walk', async () => {
    const c = await closureWith({
      ...base,
      'src/utils/CorsWorker.js': WRAPPER.replace('export class', 'export default class'),
      'src/index.js': `import Anything from './utils/CorsWorker';\nnew Anything(u);\n`,
    });
    expect(walked(c)).toBe(true);
  });

  it('a use inside the wrapper file itself counts', async () => {
    const c = await closureWith({
      ...base,
      'src/utils/CorsWorker.js': WRAPPER + 'export const start = (u) => new CorsWorker(u);\n',
      'src/index.js': `import { start } from './utils/CorsWorker';\nstart(x);\n`,
    });
    expect(walked(c)).toBe(true);
  });

  it('a file that could reach the class through a pattern import keeps the walk', async () => {
    const c = await closureWith({
      ...base,
      'package.json': '{"dependencies":{"react-dom":"18.0.0"},"devDependencies":{"webpack":"5.0.0"}}',
      'src/index.js': `import { CorsWorker } from './utils/CorsWorker';\nnew CorsWorker(${literal});\ncreateRoot(el);\nimport(\`./utils/\${n}\`);\n`,
    });
    expect(walked(c)).toBe(true);
  });
});

describe('computeLoadClosure: a dynamic load in a browser bundle (option C)', () => {
  type Opts = Parameters<typeof computeLoadClosure>[2];
  const web: Opts = { platform: 'web' };
  async function closureWith(files: Record<string, string>, opts: Opts = web) {
    const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-lc-optc-')));
    for (const [f, c] of Object.entries(files)) await write(path.join(root, f), c);
    return computeLoadClosure([path.join(root, 'src', 'index.js')], root, opts);
  }
  const dep = (n: string, code = 'module.exports = 1;\n') => ({
    [`node_modules/${n}/package.json`]: `{"name":"${n}","version":"1.0.0"}`,
    [`node_modules/${n}/index.js`]: code,
  });
  /** A webpack 5 SPA whose dependency `loader` holds the dynamic load under test. */
  const spa = (dynamic: string, extra: Record<string, string> = {}) => ({
    'package.json': '{"dependencies":{"react-dom":"18.0.0","loader":"1.0.0"},"devDependencies":{"webpack":"^5.0.0"}}',
    'src/index.js': "import { createRoot } from 'react-dom/client';\nimport 'loader';\ncreateRoot(el).render(null);\n",
    ...dep('react-dom'),
    'node_modules/react-dom/client.js': 'module.exports = 1;\n',
    'node_modules/webpack/package.json': '{"name":"webpack","version":"5.97.1"}',
    ...dep('loader', dynamic),
    // Installed, imported by nothing.
    ...dep('never-imported'),
    ...extra,
  });

  it('a request with no literal part does not unbound the closure', async () => {
    const c = await closureWith(spa('module.exports = (name) => require(name);\n'));
    expect(c.bounded).toBe(true);
    expect(c.externalDynamicSites).toBe(0);
    expect(c.loadedPackages.has('never-imported')).toBe(false);
    expect(c.bundledDynamic?.count).toBe(1);
    expect(c.bundledDynamic?.files[0]).toMatch(/node_modules\/loader\/index\.js$/);
    expect(c.bundledDynamic?.why).toContain('webpack 5.97.1');
  });

  it('keeps the closure unbounded wherever the browser-bundle conditions do not hold', async () => {
    const dynamic = 'module.exports = (name) => require(name);\n';
    const cases: Record<string, [Record<string, string>, Opts]> = {
      'platform unknown': [{}, {}],
      'react-native': [{}, { platform: 'react-native' }],
      'runtime scripts': [{}, { platform: 'web', hasRuntimeScripts: true }],
      'a Node server': [{ 'package.json': '{"dependencies":{"react-dom":"18.0.0","express":"4.0.0"},"devDependencies":{"webpack":"^5.0.0"}}' }, web],
      'a Node-only import in the app': [{ 'src/index.js': "import fs from 'fs';\nimport { createRoot } from 'react-dom/client';\nimport 'loader';\ncreateRoot(el);\nfs.readFileSync(x);\n" }, web],
      'webpack 4': [{ 'node_modules/webpack/package.json': '{"name":"webpack","version":"4.47.0"}' }, web],
      Parcel: [{ 'package.json': '{"dependencies":{"react-dom":"18.0.0"},"devDependencies":{"parcel":"^2.0.0"}}' }, web],
      'Vite 8': [
        { 'package.json': '{"dependencies":{"react-dom":"18.0.0"},"devDependencies":{"vite":"^8.0.0"}}', 'node_modules/vite/package.json': '{"name":"vite","version":"8.4.0"}' },
        web,
      ],
      'a context RegExp in the config': [{ 'webpack.config.js': 'module.exports = { module: { parser: { javascript: { exprContextRegExp: /^\\.\\// } } } };\n' }, web],
      ContextReplacementPlugin: [{ 'webpack.config.js': 'module.exports = { plugins: [new webpack.ContextReplacementPlugin(/x/, /y/)] };\n' }, web],
      'dynamicRequireTargets': [
        {
          'package.json': '{"dependencies":{"react-dom":"18.0.0"},"devDependencies":{"vite":"^7.0.0"}}',
          'node_modules/vite/package.json': '{"name":"vite","version":"7.1.0"}',
          'vite.config.js': "export default { build: { commonjsOptions: { dynamicRequireTargets: ['node_modules/never-imported/*.js'] } } };\n",
        },
        web,
      ],
      'a config that cannot be read whole': [{ 'webpack.config.js': 'module.exports = { resolve: { alias: makeAliases() } };\n' }, web],
    };
    for (const [name, [override, opts]] of Object.entries(cases)) {
      const c = await closureWith({ ...spa(dynamic), ...override }, opts);
      expect(c.bounded, name).toBe(false);
      expect(c.bundledDynamic, name).toBeUndefined();
    }
  });

  it('Vite 7 and Rollup qualify like webpack 5', async () => {
    const c = await closureWith({
      ...spa('module.exports = (name) => import(name);\n'),
      'package.json': '{"dependencies":{"react-dom":"18.0.0"},"devDependencies":{"vite":"^7.0.0","rollup":"^4.0.0"}}',
      'node_modules/vite/package.json': '{"name":"vite","version":"7.1.0"}',
      'index.html': '<script type="module" src="/src/index.js"></script>',
    });
    expect(c.bounded).toBe(true);
    expect(c.bundledDynamic?.why).toContain('vite 7.1.0');
  });

  it('a pattern inside a named package walks that directory of the package', async () => {
    const c = await closureWith(
      spa("module.exports = (lang) => require('i18n-data/locale/' + lang);\n", {
        'node_modules/i18n-data/package.json': '{"name":"i18n-data","version":"1.0.0","main":"index.js"}',
        'node_modules/i18n-data/index.js': 'module.exports = 1;\n',
        'node_modules/i18n-data/locale/fr.js': "require('locale-dep');\n",
        'node_modules/i18n-data/tools/build.js': "require('never-imported');\n",
        ...dep('locale-dep'),
      }),
    );
    expect(c.bounded).toBe(true);
    expect(c.loadedPackages.has('i18n-data')).toBe(true);
    expect(c.loadedPackages.has('locale-dep')).toBe(true);
    expect(c.loadedPackages.has('never-imported')).toBe(false);
  });

  it('a pattern with no complete package name keeps today\'s rule', async () => {
    for (const dynamic of ["require('plugin-' + name);\n", 'import(`@acme/${name}`);\n', 'import(`@acme/${name}/x`);\n', "require('https://cdn.example/' + name);\n"]) {
      const c = await closureWith(spa(dynamic));
      expect(c.bounded, dynamic).toBe(false);
      expect(c.dynamicLoadBlockers[0], dynamic).toMatch(/loader\/index\.js$/);
    }
  });

  it('a request with only a literal tail walks the directory of the requiring file', async () => {
    const c = await closureWith(
      spa("module.exports = (name) => require(name + '/plugin.js');\n", {
        'node_modules/loader/builtin/plugin.js': "require('tail-dep');\n",
        ...dep('tail-dep'),
      }),
    );
    expect(c.bounded).toBe(true);
    expect(c.loadedPackages.has('tail-dep')).toBe(true);
  });

  it('a spread, and a file that cannot be parsed, stay blockers', async () => {
    expect((await closureWith(spa('module.exports = (...a) => require(...a);\n'))).bounded).toBe(false);
    expect((await closureWith(spa('const x = require(name);\nfunction ( {{{\n'))).bounded).toBe(false);
  });

  it('a package the bundler config names by string is never proven unloaded', async () => {
    const c = await closureWith(
      spa('module.exports = (name) => require(name);\n', {
        'webpack.config.js':
          "const Copy = require('copy-webpack-plugin');\nmodule.exports = { plugins: [new Copy({ patterns: [{ from: 'node_modules/never-imported/dist', to: 'vendor' }] })] };\n",
      }),
    );
    expect(c.bounded).toBe(true);
    expect(c.loadedPackages.has('never-imported')).toBe(true);
    expect(c.frameworkRuntimeWhy['never-imported']).toContain('names never-imported by string');
  });

  it('an explicit bundler context walks its directory on any platform; an unreadable one unbounds', async () => {
    const files = {
      'src/index.js': "const ctx = require.context('./locales', true, /\\.js$/);\n",
      'src/locales/fr.js': "require('locale-dep');\n",
      ...dep('locale-dep'),
    };
    const c = await closureWith(files, {});
    expect(c.loadedPackages.has('locale-dep')).toBe(true);
    expect(c.bounded).toBe(true);
    expect((await closureWith({ ...files, 'src/index.js': 'require.context(dir, true);\n' }, {})).bounded).toBe(false);
  });

  it('a context with a literal RegExp holds only the files that match it', async () => {
    const c = await closureWith(
      {
        'src/index.js': "const ext = require.context('.', true, /extensions\\/index\\.js$/);\n",
        'src/extensions/index.js': "require('ext-dep');\n",
        'src/panel.test.js': "require('test-only-dep');\n",
        ...dep('ext-dep'),
        ...dep('test-only-dep'),
      },
      {},
    );
    expect(c.loadedPackages.has('ext-dep')).toBe(true);
    expect(c.loadedPackages.has('test-only-dep')).toBe(false);
    expect(c.bounded).toBe(true);
  });
});

describe('computeLoadClosure + entry detection: a build with two entries', () => {
  // Only the SECOND bundle (`swagger`) loads the vulnerable package.
  const files = {
    'package.json': '{"dependencies":{"react-dom":"18.0.0","vulnerable":"1.0.0","loader":"1.0.0"},"devDependencies":{"webpack":"^5.0.0"}}',
    'webpack.config.js': "module.exports = { entry: { app: './src/app/index.js', swagger: './src/swagger/index.js' } };\n",
    'src/app/index.js': "import { createRoot } from 'react-dom/client';\nimport 'loader';\ncreateRoot(el).render(null);\n",
    'src/swagger/index.js': "import './page';\n",
    'src/swagger/page.js': "import vulnerable from 'vulnerable';\nvulnerable.parse(location.hash);\n",
    'node_modules/react-dom/package.json': '{"name":"react-dom","version":"18.0.0"}',
    'node_modules/react-dom/client.js': 'module.exports = 1;\n',
    'node_modules/react-dom/index.js': 'module.exports = 1;\n',
    'node_modules/webpack/package.json': '{"name":"webpack","version":"5.97.1"}',
    'node_modules/vulnerable/package.json': '{"name":"vulnerable","version":"1.0.0"}',
    'node_modules/vulnerable/index.js': 'module.exports = { parse() {} };\n',
    'node_modules/loader/package.json': '{"name":"loader","version":"1.0.0"}',
    // A dynamic load option C would discount: without the entry rule the closure would be BOUNDED.
    'node_modules/loader/index.js': 'module.exports = (name) => require(name);\n',
  };
  async function setup(extra: Record<string, string> = {}) {
    const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-lc-entries-')));
    for (const [f, c] of Object.entries({ ...files, ...extra })) await write(path.join(root, f), c);
    return root;
  }

  it('detection roots the scan at both entries, so the package is loaded', async () => {
    const root = await setup();
    const entries = await detectEntryPoints(root, { platform: 'web' });
    expect(entries.map((f) => path.relative(root, f)).sort()).toEqual(['src/app/index.js', 'src/swagger/index.js']);
    const app = await resolveAppModuleClosure(entries, root);
    const c = await computeLoadClosure(app, root, { platform: 'web' });
    expect(c.loadedPackages.has('vulnerable')).toBe(true);
    expect(c.bounded).toBe(true); // option C applies: every entry is in the scan
  });

  it('an explicit --entry that names only the first: the second bundle is still followed — loaded, never not-reachable', async () => {
    const root = await setup();
    const entries = await detectEntryPoints(root, { platform: 'web', entryPoints: ['src/app/index.js'] });
    expect(entries.map((f) => path.relative(root, f))).toEqual(['src/app/index.js']);
    const app = await resolveAppModuleClosure(entries, root);
    const c = await computeLoadClosure(app, root, { platform: 'web' });
    expect(c.loadedPackages.has('vulnerable')).toBe(true);
  });

  it('a computed entry: option C does not apply, the closure stays unbounded and says why', async () => {
    const root = await setup({ 'webpack.config.js': "module.exports = { entry: () => findEntries() };\n" });
    const app = await resolveAppModuleClosure([path.join(root, 'src/app/index.js')], root);
    const c = await computeLoadClosure(app, root, { platform: 'web' });
    expect(c.bounded).toBe(false);
    expect(c.bundledDynamic).toBeUndefined();
    expect(c.bundleRuleOff).toMatch(/entries could not all be read .*computes an entry/);
    // …so the package the unseen bundle loads cannot be proven unloaded.
    expect(c.bounded === true && !c.loadedPackages.has('vulnerable')).toBe(false);
  });
});

describe('computeLoadClosure: a package-private #import follows every condition', () => {
  it('the browser branch is walked, not only the one Node picks', async () => {
    const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-lc-imports-')));
    const files: Record<string, string> = {
      'src/index.js': "import 'ui';\n",
      'node_modules/ui/package.json': JSON.stringify({
        name: 'ui', version: '1.0.0', main: 'index.js',
        imports: { '#impl': { browser: './browser.js', node: './node.js', default: './node.js' }, '#dep/*': { browser: 'only-browser/*' } },
      }),
      'node_modules/ui/index.js': "require('#impl');\nrequire('#dep/x.js');\n",
      'node_modules/ui/node.js': 'module.exports = 1;\n',
      'node_modules/ui/browser.js': "module.exports = require('vulnerable');\n",
      'node_modules/vulnerable/package.json': '{"name":"vulnerable","version":"1.0.0"}',
      'node_modules/vulnerable/index.js': 'module.exports = 1;\n',
      'node_modules/only-browser/package.json': '{"name":"only-browser","version":"1.0.0"}',
      'node_modules/only-browser/x.js': 'module.exports = 1;\n',
    };
    for (const [f, c] of Object.entries(files)) await write(path.join(root, f), c);
    const c = await computeLoadClosure([path.join(root, 'src/index.js')], root);
    expect(c.loadedPackages.has('vulnerable')).toBe(true);
    expect(c.loadedPackages.has('only-browser')).toBe(true);
    expect(c.bounded).toBe(true);
  });
});

describe('computeLoadClosure: run-time loaders in a browser bundle reach only the files the app serves', () => {
  type Opts = Parameters<typeof computeLoadClosure>[2];
  async function closureWith(files: Record<string, string>, opts: Opts = { platform: 'web' }) {
    const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-lc-served-')));
    for (const [f, c] of Object.entries(files)) await write(path.join(root, f), c);
    return computeLoadClosure([path.join(root, 'src', 'index.js')], root, opts);
  }
  const dep = (n: string, code = 'module.exports = 1;\n') => ({
    [`node_modules/${n}/package.json`]: `{"name":"${n}","version":"1.0.0"}`,
    [`node_modules/${n}/index.js`]: code,
  });
  /** An editor package: its ESM build starts a worker from a URL it is handed; its `min/` build is an AMD bundle. */
  const editor = {
    'node_modules/editor/package.json': '{"name":"editor","version":"1.0.0","module":"esm/index.js","main":"esm/index.js"}',
    'node_modules/editor/esm/index.js': 'export function start(workerUrl) { return new Worker(workerUrl); }\n',
    // Reached by nothing the app imports: only a fetch of the copied file can run it.
    'node_modules/editor/min/worker.js': "importScripts(self.base + '/loader.js');\nrequire('in-copied-worker');\nrequire([moduleId], function (m) { m.run(); });\n",
    'node_modules/editor/min/loader.js': 'self.require = function (deps, cb) {};\n',
    // Never copied, never imported.
    'node_modules/editor/dev/extra.js': "require('only-in-dev-build');\n",
  };
  const spa = (config: string | undefined, extra: Record<string, string> = {}) => ({
    'package.json': '{"dependencies":{"react-dom":"18.0.0","editor":"1.0.0"},"devDependencies":{"webpack":"^5.0.0"}}',
    'src/index.js': "import { createRoot } from 'react-dom/client';\nimport { start } from 'editor';\nstart('/static/min/worker.js');\ncreateRoot(el).render(null);\n",
    ...(config === undefined ? {} : { 'webpack.config.js': config }),
    ...dep('react-dom'),
    'node_modules/react-dom/client.js': 'module.exports = 1;\n',
    'node_modules/webpack/package.json': '{"name":"webpack","version":"5.97.1"}',
    ...editor,
    ...dep('in-copied-worker'),
    ...dep('only-in-dev-build'),
    ...dep('never-imported'),
    ...extra,
  });
  const copy = (from: string) =>
    `const CopyPlugin = require('copy-webpack-plugin');\nconst path = require('path');\nmodule.exports = { plugins: [new CopyPlugin({ patterns: [${from}] })] };\n`;

  it('a copied worker: the copied files are followed, the rest of the package is not walked', async () => {
    const c = await closureWith(spa(copy("{ from: 'node_modules/editor/min', to: 'static/min' }")));
    expect(c.bounded).toBe(true);
    expect(c.copiedPackages).toEqual({ editor: 'node_modules/editor/min' });
    // What the copied worker imports is loaded…
    expect(c.loadedPackages.has('in-copied-worker')).toBe(true);
    // …what only an uncopied, unimported file imports is not; nor is an unrelated package.
    expect(c.loadedPackages.has('only-in-dev-build')).toBe(false);
    expect(c.loadedPackages.has('never-imported')).toBe(false);
    expect(c.frameworkRuntimeWhy.editor).toMatch(/copies node_modules\/editor\/min into its output/);
    expect(c.boundedNote).toMatch(/run-time loader .* to the files the app serves/);
  });

  it('other copy forms: a glob, path.resolve, a context, a string pattern, require.resolve', async () => {
    for (const from of [
      "{ from: 'node_modules/editor/min/**/*' }",
      "{ from: path.resolve(__dirname, 'node_modules/editor/min') }",
      "{ from: 'min', context: path.resolve(__dirname, 'node_modules/editor') }",
      "'node_modules/editor/min'",
      "{ from: require.resolve('editor/min/worker.js') }",
    ]) {
      const c = await closureWith(spa(copy(from)));
      expect(c.bounded, from).toBe(true);
      expect(Object.keys(c.copiedPackages ?? {}), from).toEqual(['editor']);
      expect(c.loadedPackages.has('in-copied-worker'), from).toBe(true);
    }
  });

  it('nothing copied: the worker URL can only be a bundle chunk, so nothing is added', async () => {
    const c = await closureWith(spa('module.exports = {};\n'));
    expect(c.bounded).toBe(true);
    expect(c.copiedPackages).toBeUndefined();
    expect(c.loadedPackages.has('in-copied-worker')).toBe(false);
    expect(c.loadedPackages.has('editor')).toBe(true); // imported
  });

  it('an unreadable copy config keeps today\'s walk, the closure unbounded, and says why', async () => {
    const cases: Record<string, string> = {
      'a computed source': copy('{ from: editorDir() }'),
      'patterns built elsewhere': "const CopyPlugin = require('copy-webpack-plugin');\nmodule.exports = { plugins: [new CopyPlugin({ patterns: makePatterns() })] };\n",
      'a spread': copy("...shared, { from: 'node_modules/editor/min' }"),
      'the plugin handed to a helper': "const CopyPlugin = require('copy-webpack-plugin');\nmodule.exports = { plugins: plugins(CopyPlugin) };\n",
    };
    for (const [name, config] of Object.entries(cases)) {
      const c = await closureWith(spa(config));
      // The whole package is walked (as before the rule), which reaches the AMD loader: unbounded.
      expect(c.bounded, name).toBe(false);
      expect(c.loadedPackages.has('only-in-dev-build'), name).toBe(true);
      expect(c.bundleRuleOff, name).toMatch(/copy rules could not all be read/);
      expect(c.boundedNote, name).toBeUndefined();
    }
  });

  it('an AMD loader with a non-literal list: served files only in a browser bundle, a blocker elsewhere', async () => {
    const amd = {
      'src/index.js': "import { createRoot } from 'react-dom/client';\nimport 'amd-loader';\ncreateRoot(el).render(null);\n",
      ...dep('amd-loader', "module.exports = function load(id, cb) { require([id], cb); };\n"),
    };
    const browser = await closureWith(spa('module.exports = {};\n', amd));
    expect(browser.bounded).toBe(true);
    expect(browser.bundledDynamic?.files[0]).toMatch(/amd-loader\/index\.js$/);
    // Node may run the code: the list could name anything.
    const server = await closureWith(
      spa('module.exports = {};\n', { ...amd, 'package.json': '{"dependencies":{"react-dom":"18.0.0","express":"4.0.0"},"devDependencies":{"webpack":"^5.0.0"}}' }),
    );
    expect(server.bounded).toBe(false);
    expect(server.dynamicLoadBlockers[0]).toMatch(/amd-loader\/index\.js$/);
    // A spread list stays unreadable everywhere.
    const spread = await closureWith(spa('module.exports = {};\n', { ...amd, ...dep('amd-loader', 'module.exports = (ids, cb) => require([...ids], cb);\n') }));
    expect(spread.bounded).toBe(false);
  });

  it('SystemJS and importScripts: non-literal targets are served files; outside a browser bundle they are not discounted', async () => {
    const sys = {
      'src/index.js': "import { createRoot } from 'react-dom/client';\nimport 'plugin-host';\ncreateRoot(el).render(null);\n",
      ...dep('plugin-host', "module.exports = (id) => System.import(id);\n"),
      'node_modules/plugin-host/worker.js': 'importScripts(self.name);\n',
    };
    expect((await closureWith(spa('module.exports = {};\n', sys))).bounded).toBe(true);
    expect((await closureWith(spa('module.exports = {};\n', sys), {})).bounded).toBe(false);
  });

  it('an external URL is reported and bounds nothing', async () => {
    const cdn = {
      'src/index.js':
        "import { createRoot } from 'react-dom/client';\nnew Worker('https://cdn.example.com/editor/worker.js');\nSystem.import('//plugins.example.org/x.js');\ncreateRoot(el).render(null);\n",
    };
    const c = await closureWith(spa('module.exports = {};\n', cdn));
    expect(c.externalUrlLoads?.map((u) => u.url)).toEqual(['https://cdn.example.com/editor/worker.js', '//plugins.example.org/x.js']);
    expect(c.bounded).toBe(true);
    expect(c.boundedNote).toMatch(/fetch code from an external URL \(cdn\.example\.com, plugins\.example\.org\), which is outside the lockfile and not analysed/);
    // The same URL where Node may run the app: reported, and it does not make anything provable.
    const node = await closureWith(spa(undefined, { ...cdn, ...dep('loader', 'module.exports = (n) => require(n);\n'), 'src/extra.js': '' }), {});
    expect(node.externalUrlLoads).toHaveLength(2);
  });

  it('Vite: publicDir and a static-copy target', async () => {
    const vite = (config: string, extra: Record<string, string> = {}) => ({
      ...spa(undefined, extra),
      'package.json': '{"dependencies":{"react-dom":"18.0.0","editor":"1.0.0"},"devDependencies":{"vite":"^7.0.0"}}',
      'node_modules/vite/package.json': '{"name":"vite","version":"7.1.0"}',
      'index.html': '<script type="module" src="/src/index.js"></script>',
      'vite.config.js': config,
    });
    const target = await closureWith(
      vite("import { viteStaticCopy } from 'vite-plugin-static-copy';\nexport default { plugins: [viteStaticCopy({ targets: [{ src: 'node_modules/editor/min/*', dest: 'min' }] })] };\n"),
    );
    expect(target.bounded).toBe(true);
    expect(Object.keys(target.copiedPackages ?? {})).toEqual(['editor']);
    expect(target.loadedPackages.has('in-copied-worker')).toBe(true);
    const computed = await closureWith(vite('export default { publicDir: process.env.PUBLIC };\n'));
    expect(computed.bounded).toBe(false);
    expect(computed.bundleRuleOff).toMatch(/computes publicDir/);
  });
});

describe('computeLoadClosure: directories a backend serves beyond the build output (servedDirs)', () => {
  const files = {
    'package.json': '{"dependencies":{"react-dom":"18.0.0"}}',
    'src/index.js': "import { createRoot } from 'react-dom/client';\ncreateRoot(el).render(null);\n",
    'node_modules/react-dom/package.json': '{"name":"react-dom","version":"18.0.0"}',
    'node_modules/react-dom/client.js': 'module.exports = 1;\n',
    'node_modules/react-dom/index.js': 'module.exports = 1;\n',
    'node_modules/vulnerable/package.json': '{"name":"vulnerable","version":"1.0.0"}',
    'node_modules/vulnerable/index.js': "module.exports = require('its-dep');\n",
    'node_modules/its-dep/package.json': '{"name":"its-dep","version":"1.0.0"}',
    'node_modules/its-dep/index.js': 'module.exports = 1;\n',
    'node_modules/by-path/package.json': '{"name":"by-path","version":"1.0.0"}',
    'node_modules/by-path/dist/by-path.min.js': "require('by-path-dep');\n",
    'node_modules/by-path-dep/package.json': '{"name":"by-path-dep","version":"1.0.0"}',
    'node_modules/by-path-dep/index.js': 'module.exports = 1;\n',
    'node_modules/untouched/package.json': '{"name":"untouched","version":"1.0.0"}',
    'node_modules/untouched/index.js': 'module.exports = 1;\n',
    'static/vendor/widget.js': "var v = require('vulnerable');\n",
    'static/pages/legacy.html': '<script src="/node_modules/by-path/dist/by-path.min.js"></script>\n',
  };
  async function closureWith(servedDirs?: string[]) {
    const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-lc-serveddir-')));
    for (const [f, c] of Object.entries(files)) await write(path.join(root, f), c);
    return computeLoadClosure([path.join(root, 'src', 'index.js')], root, { platform: 'web', ...(servedDirs ? { servedDirs } : {}) });
  }

  it('without the setting: today\'s behaviour — the directory is not read', async () => {
    const c = await closureWith();
    expect(c.bounded).toBe(true);
    expect(c.loadedPackages.has('vulnerable')).toBe(false);
    expect(c.loadedPackages.has('by-path')).toBe(false);
    expect(c.copiedPackages).toBeUndefined();
  });

  it('a file there importing a package: loaded, with what it imports in turn', async () => {
    const c = await closureWith(['static']);
    expect(c.loadedPackages.has('vulnerable')).toBe(true);
    expect(c.loadedPackages.has('its-dep')).toBe(true);
    expect(c.loadedPackages.has('untouched')).toBe(false);
    expect(c.bounded).toBe(true);
  });

  it('a file there naming node_modules/<pkg>/…: the package is loaded and the named file followed', async () => {
    const c = await closureWith(['static/pages']);
    expect(c.loadedPackages.has('by-path')).toBe(true);
    expect(c.loadedPackages.has('by-path-dep')).toBe(true);
    expect(c.frameworkRuntimeWhy['by-path']).toMatch(/static\/pages\/legacy\.html in the served directory static\/pages, which names node_modules\/by-path\/dist\/by-path\.min\.js is served to the page/);
    expect(c.loadedPackages.has('vulnerable')).toBe(false); // the other directory was not declared
  });

  it('a declared directory that does not exist is skipped', async () => {
    const c = await closureWith(['nope']);
    expect(c.bounded).toBe(true);
    expect(c.loadedPackages.has('vulnerable')).toBe(false);
  });
});
