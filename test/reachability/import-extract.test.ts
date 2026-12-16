import { describe, expect, it } from 'vitest';
import { extractImports } from '../../src/reachability/analysis/import-extract.js';

/**
 * The shared import extractor is the single source of truth for every module-graph
 * walker (app closure, load closure, dynamic-site classifier). These lock in the
 * behavior the three used to implement separately.
 */
describe('extractImports', () => {
  it('captures every literal static form (import/export-from/side-effect/require/dynamic-import)', () => {
    const code = `
      import a from './a';
      import { b } from 'pkg-b';
      export { c } from './c';
      export * from './d';
      import './side-effect';
      const e = require('pkg-e');
      const f = await import('pkg-f');
    `;
    const { statics } = extractImports(code);
    expect(new Set(statics)).toEqual(
      new Set(['./a', 'pkg-b', './c', './d', './side-effect', 'pkg-e', 'pkg-f']),
    );
  });

  it('skips type-only imports/exports (erased at runtime, never loaded)', () => {
    const code = `
      import type { T } from './types';
      import { type Only } from './inline-types-only';
      export type { U } from './more-types';
      import { type Mixed, real } from './mixed';
    `;
    const { statics } = extractImports(code);
    // whole \`import type\`/\`export type\` dropped; a value import that merely carries
    // an inline \`type\` specifier is kept (it still loads the module at runtime).
    expect(statics).not.toContain('./types');
    expect(statics).not.toContain('./more-types');
    expect(statics).toContain('./mixed');
  });

  /**
   * Flow, not TypeScript. React Native's own `index.js` opens with ~70 of these,
   * and Babel cannot enable the `flow` and `typescript` plugins together — so a
   * single TS pass hard-fails on RN core, which is why `parseModule` retries with
   * the Flow dialect. If that retry regressed, RN's entry file would fall back to
   * the regex scan, where `import typeof` DOES look like a real import: every one
   * of those ~70 component modules would be recorded as loadable.
   */
  it('skips Flow `import typeof` (type-only, erased at runtime)', () => {
    const code = `
      import typeof Button from './Libraries/Components/Button';
      import typeof Clipboard from './Libraries/Components/Clipboard/Clipboard';
      import typeof TextInput from './Libraries/Components/TextInput/TextInput';
      import typeof {Named} from './Libraries/Named';
      import realThing from './runtime/thing';
      const lazy = require('./runtime/lazy');
    `;
    const { statics } = extractImports(code);
    expect(statics).toEqual(['./runtime/thing', './runtime/lazy']);
  });

  it('parses a Flow module at all — the dialect retry behind the RN entry file', () => {
    // Flow-only syntax that the TypeScript plugin rejects outright. Reaching the
    // regex fallback here would still "work", so the assertion is on the RESULT
    // the fallback cannot produce: the type-only import excluded.
    const code = `
      import typeof Thing from './type-only';
      type Props = {+readOnly: string, ...};
      function f(x: ?string): Props %checks { return x; }
      const real = require('./real');
    `;
    const { statics } = extractImports(code);
    expect(statics).toEqual(['./real']);
  });

  it('survives a malformed line without inventing a load', () => {
    // A truncated paste (`port typeof` for `import typeof`). Babel runs with
    // errorRecovery, so the broken line becomes an expression statement rather
    // than taking the whole file down.
    const code = `
      port typeof Button from './Libraries/Components/Button';
      import typeof Clipboard from './Libraries/Components/Clipboard';
      import real from './real';
    `;
    const { statics } = extractImports(code);
    expect(statics).toContain('./real');
    expect(statics).not.toContain('./Libraries/Components/Clipboard');
  });

  it('does NOT match import/require text inside comments or strings', () => {
    const code = `
      // import x from './commented-out';
      const s = "require('./in-a-string')";
      import real from './real';
    `;
    const { statics } = extractImports(code);
    expect(statics).toEqual(['./real']);
  });

  it('flags a bare/computed dynamic require as external-capable', () => {
    const { hasExternalDynamic, hasLocalDynamic } = extractImports('const m = require(name);');
    expect(hasExternalDynamic).toBe(true);
    expect(hasLocalDynamic).toBe(false);
  });

  it('flags a relative-prefixed dynamic require/import as local-only', () => {
    const r = extractImports("const m = require('./' + name);");
    expect(r.hasLocalDynamic).toBe(true);
    expect(r.hasExternalDynamic).toBe(false);
    const t = extractImports('const m = await import(`../mods/${name}`);');
    expect(t.hasLocalDynamic).toBe(true);
    expect(t.hasExternalDynamic).toBe(false);
  });

  it('treats a spread require(...args) as opaque/external', () => {
    expect(extractImports('require(...args);').hasExternalDynamic).toBe(true);
  });

  it('falls back to a regex scan when Babel cannot parse the file', () => {
    // Deliberately unparseable under both TS and Flow, but literal imports remain
    // extractable and a non-literal require is conservatively flagged.
    const code = `
      import x from './still-visible';
      const y = require(dynamicName);
      @@@ this is not valid js @@@ <<< >>>
    `;
    const { statics, hasExternalDynamic } = extractImports(code);
    expect(statics).toContain('./still-visible');
    expect(hasExternalDynamic).toBe(true);
  });

  it('the regex fallback: only a CLOSED literal is a static load — a literal head is still a computed request (audit item 8)', () => {
    const broken = '\n@@@ this is not valid js @@@ <<< >>>\n';
    const dynamic = (code: string) => extractImports(code + broken).hasExternalDynamic;
    expect(dynamic("const m = require('./locale/' + name);")).toBe(true);
    expect(dynamic('const m = require("./locale/" + name);')).toBe(true);
    expect(dynamic("const m = import('./pages/' + page + '.js');")).toBe(true);
    expect(dynamic('const m = require(`./locale/${name}`);')).toBe(true);
    expect(dynamic("const m = require( 'lodash' );")).toBe(false);
    expect(dynamic("const m = await import(\"lodash\");\nrequire('a');")).toBe(false);
    // …and the closed literals are still the static edges.
    expect(extractImports("require('a'); require('./b/' + c);" + broken).statics).toEqual(['a']);
  });

  it('a worker URL that names a PACKAGE is a load edge, not an unknown local file', () => {
    const r = extractImports(
      "new Worker(new URL('monaco-editor/esm/vs/language/json/json.worker', import.meta.url));\n" +
        "new SharedWorker(new URL('@acme/workers/sync', import.meta.url));\n",
    );
    expect(r.statics).toEqual(['monaco-editor/esm/vs/language/json/json.worker', '@acme/workers/sync']);
    expect(r.urlPackageSpecifiers).toEqual(r.statics);
    expect(r.hasLocalDynamic).toBe(false);
    expect(r.workers).toBeUndefined();
  });

  it('a worker URL that is a web path, has a scheme, or is not a literal stays an unknown local load', () => {
    for (const code of [
      "new Worker(new URL('/static/worker.js', import.meta.url));",
      "new Worker(new URL('https://cdn.example/worker.js', import.meta.url));",
      "new Worker(new URL(name, import.meta.url));",
      "new Worker(new URL('pkg/worker', base));", // not import.meta.url: not a bundler module request
    ]) {
      const r = extractImports(code);
      expect(r.hasLocalDynamic, code).toBe(true);
      expect(r.statics, code).toEqual([]);
    }
  });

  it('records the pattern of each relative dynamic load', () => {
    const r = extractImports(
      'import(`../../locales/${code}/app.json`);\n' + "require('./panels/' + id + '/module');\n" + 'import(`./${name}`);\n',
    );
    expect(r.hasLocalDynamic).toBe(true);
    expect(r.hasOpaqueLocalDynamic).toBeUndefined();
    expect(r.localDynamicSites).toEqual([
      // `line`/`col`: where the call starts — the key of the call graph's resolution map.
      { prefix: '../../locales/', suffix: '/app.json', line: 1, col: 0 },
      { prefix: './panels/', suffix: '/module', line: 2, col: 0 },
      { prefix: './', suffix: '', line: 3, col: 0 },
    ]);
  });

  it('a worker started from a non-literal URL is an OPAQUE local load: no pattern describes it', () => {
    const r = extractImports('import(`./a/${x}.json`);\nnew Worker(url);\n');
    expect(r.hasOpaqueLocalDynamic).toBe(true);
  });

  it('new X(new URL(literal, import.meta.url)) is a load edge for ANY constructor', () => {
    const r = extractImports(
      "new CorsWorker(new URL('./live.worker', import.meta.url), { name: 'live' });\n" +
        "new pool.Runner(new URL('./pooled.worker', import.meta.url));\n" + // a member callee too
        "new Wrapper(new URL('monaco-editor/esm/editor.worker', import.meta.url));\n",
    );
    expect(r.statics).toEqual(['./live.worker', './pooled.worker', 'monaco-editor/esm/editor.worker']);
    expect(r.workers).toEqual(['./live.worker', './pooled.worker']);
    expect(r.urlPackageSpecifiers).toEqual(['monaco-editor/esm/editor.worker']);
    expect(r.hasLocalDynamic).toBe(false);
  });

  it('a non-literal URL under an arbitrary constructor adds no edge and no walk', () => {
    const r = extractImports("new Thing(new URL(name, import.meta.url));\nnew Thing(new URL('./x', base));\nnew Thing(url);\n");
    expect(r.statics).toEqual([]);
    expect(r.hasLocalDynamic).toBe(false);
  });

  describe('blob-URL worker wrappers', () => {
    const wrapper = (blob: string, extra = '') =>
      `export class CorsSharedWorker {
         constructor(url: URL, options?: WorkerOptions) {
           const scriptUrl = url.toString();
           const base = new URL('.', url).toString();
           const objectURL = URL.createObjectURL(new Blob([${blob}], { type: 'application/javascript' }));
           ${extra}
           const worker = new SharedWorker(objectURL, options);
           URL.revokeObjectURL(objectURL);
           return worker;
         }
       }`;

    it('a class whose blob is built from its first parameter only is a wrapper, not an opaque local load', () => {
      const r = extractImports(wrapper("`__public_path__ = '${base}'; importScripts('${scriptUrl}');`"));
      expect(r.blobWorkerWrappers).toEqual(['CorsSharedWorker']);
      expect(r.hasLocalDynamic).toBe(false);
    });

    it('a blob that uses anything else, or a second worker from another URL, is an opaque local load', () => {
      for (const code of [
        wrapper("`importScripts('${scriptUrl}', '${window.extraScript}');`"),
        wrapper('`importScripts(${scriptUrl});`', 'new Worker(options.fallback);'),
        wrapper('`importScripts(${scriptUrl});`', 'url = other;'),
        wrapper('`importScripts(${scriptUrl});`').replace('new SharedWorker(objectURL', 'new SharedWorker(scriptUrl'),
        wrapper('...parts'),
      ]) {
        const r = extractImports(code);
        expect(r.blobWorkerWrappers, code).toBeUndefined();
        expect(r.hasLocalDynamic, code).toBe(true);
      }
    });
  });

  describe('what a dynamic request looks like', () => {
    const kinds = (code: string) => extractImports(code).externalDynamic?.map((d) => d.kind);

    it('a request with no literal part is `expr`; with one, a `pattern` carrying its head and tail', () => {
      expect(kinds('require(name); import(url); require(a + b); require(`${a}${b}`);')).toEqual(['expr', 'expr', 'expr', 'expr']);
      const r = extractImports("require('pkg/locale/' + x); import(`@acme/icons/svg/${n}.js`); require(x + '/package.json'); require('plugin-' + n);");
      expect(r.externalDynamic).toEqual([
        { kind: 'pattern', prefix: 'pkg/locale/', suffix: '' },
        { kind: 'pattern', prefix: '@acme/icons/svg/', suffix: '.js' },
        { kind: 'pattern', prefix: '', suffix: '/package.json' },
        { kind: 'pattern', prefix: 'plugin-', suffix: '' },
      ]);
      expect(r.hasExternalDynamic).toBe(true);
    });

    it('a template with nothing to interpolate, and each literal branch of a choice, is a static load', () => {
      const r = extractImports("require(`path`); require(prod ? './a.prod' : './a.dev'); require(x || 'fallback');");
      expect(r.statics).toEqual(['path', './a.prod', './a.dev', 'fallback']);
      expect(r.externalDynamic).toEqual([{ kind: 'expr' }]); // the `x` of `x || 'fallback'`
      expect(extractImports("require(prod ? 'a' : 'b');").hasExternalDynamic).toBe(false);
    });

    it('an AMD require with literal names follows them and is `amd`; a non-literal list is `runtime`; a spread is `unreadable`', () => {
      const r = extractImports("require(['vs/editor/editor.main', 'x'], cb); require(...args); require([name], cb); require([...names], cb);");
      expect(r.statics).toEqual(['vs/editor/editor.main', 'x']);
      expect(r.externalDynamic?.map((d) => d.kind)).toEqual(['amd', 'unreadable', 'runtime', 'unreadable']);
      // Run-time loaders: SystemJS, importScripts, worker URLs.
      const s = extractImports("System.import(id); SystemJS.import('lodash'); System.import('https://cdn.example/x.js'); importScripts('./a.js', u, '//cdn.example/b.js'); new Worker(w);");
      expect(s.externalDynamic).toEqual([{ kind: 'runtime' }]);
      expect(s.statics).toEqual(['lodash']);
      expect(s.externalUrls).toEqual(['https://cdn.example/x.js', '//cdn.example/b.js']);
      expect(s.runtimeLocal).toEqual(['./a.js']);
      expect(s.hasOpaqueLocalDynamic && s.runtimeLoaderOnly).toBe(true);
    });

    it('explicit bundler contexts carry their literal directory', () => {
      const r = extractImports(
        "require.context('./locales', true, /\\.json$/); import.meta.glob('./pages/**/*.tsx'); import.meta.glob(['/src/a/*.ts', pattern]); import.meta.webpackContext(dir);",
      );
      expect(r.contexts).toEqual([{ dir: './locales', filter: { source: '\\.json$', flags: '' } }, { dir: './pages/' }, { dir: '/src/a/' }, { dir: undefined }, { dir: undefined }]);
    });
  });
});
