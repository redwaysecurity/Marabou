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
    expect(js.frameworkRuntimeWhy['@babel/runtime-corejs2']).toContain('scanned as text');
    const jsOff = await closureWith({ 'babel.config.cjs': "module.exports = { plugins: [['@babel/plugin-transform-runtime', { helpers: false }]] };\n" });
    expect(jsOff.frameworkRuntime.size).toBe(0);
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
