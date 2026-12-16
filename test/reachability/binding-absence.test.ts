import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { apiProbeFor, bindingPattern, bindingPatterns, proveApiAbsent } from '../../src/reachability/analysis/api-absence.js';
import { ApiUsageCollector, specPackage, type ApiUsageIndex } from '../../src/reachability/analysis/api-usage-probe.js';
import { extractImports } from '../../src/reachability/analysis/import-extract.js';
import type { VulnerableFunctionSpec } from '../../src/reachability/spec/schema.js';

/**
 * The BINDING-absence proof (2026-12-04, item 6): patterns that name no member —
 * `call <axios>`, `call <lodash/template>`, `component <next/script>` — are
 * decided by following every binding of the module, not by a name. One test per
 * edge case of the approved design (1–12) plus the bundler-runtime rule.
 */

const ROOT = fs.mkdtempSync(path.join(os.tmpdir(), 'marabou-binding-'));
afterAll(() => fs.rmSync(ROOT, { recursive: true, force: true }));

function spec(apiPattern: string | string[], pkg = 'axios'): VulnerableFunctionSpec {
  return { advisoryId: 'ADV', aliases: [], package: pkg, versionRange: '<9', apiPattern };
}

/** Run the real extractor + collector over in-memory files, as the load closure does. */
function index(files: Record<string, string>, specs: VulnerableFunctionSpec[], pkgJson: Record<string, object> = {}): ApiUsageIndex {
  for (const [pkg, pj] of Object.entries(pkgJson)) {
    const dir = path.join(ROOT, 'node_modules', pkg);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify(pj));
  }
  const probe = apiProbeFor(specs);
  const c = new ApiUsageCollector(probe, ROOT);
  for (const [rel, code] of Object.entries(files)) {
    const imports = extractImports(code, probe.names);
    const imported = new Set(imports.statics.filter((s) => !s.startsWith('.')).map(specPackage));
    c.record(path.join(ROOT, rel), imports.probe!, imported, specPackage);
  }
  return c.toIndex();
}

function prove(pattern: string | string[], files: Record<string, string>, pkg = 'axios', pkgJson: Record<string, object> = {}) {
  const s = spec(pattern, pkg);
  return proveApiAbsent(s, index(files, [s], pkgJson), true);
}

/** Manifests without an exports map for the packages whose subpaths the tests name. */
const NO_EXPORTS = { lodash: { name: 'lodash' }, next: { name: 'next' }, 'react-router': { name: 'react-router' } };

const blockerOf = (r: ReturnType<typeof prove>) => (r.kind === 'blocked' ? r.blocker : `<${r.kind}>`);

describe('binding-absence: the baseline', () => {
  it('bindingPattern recognises a module call, a module render and a rendered member — nothing else', () => {
    expect(bindingPattern('call <axios>')).toEqual({ spec: 'axios', pkg: 'axios', shape: 'call' });
    expect(bindingPattern('call <lodash/template> [1,]')).toEqual({ spec: 'lodash/template', pkg: 'lodash', shape: 'call' });
    expect(bindingPattern('component <next/script>')).toEqual({ spec: 'next/script', pkg: 'next', shape: 'render' });
    expect(bindingPattern('component <react-router/dom>.HydratedRouter')).toMatchObject({ spec: 'react-router/dom', member: 'HydratedRouter' });
    expect(bindingPattern('call <axios>.create()')).toBeUndefined();
    expect(bindingPattern('call <axios>**')).toBeUndefined();
    expect(bindingPattern('import <axios>')).toBeUndefined();
  });

  it('brace alternation in the module specifier expands to one module each (`<lodash/{trim,toNumber}>`)', () => {
    expect(bindingPatterns('call <lodash/{trim,toNumber}>')?.map((b) => b.spec)).toEqual(['lodash/trim', 'lodash/toNumber']);
    const files = { 'a.js': "import toNumber from 'lodash/toNumber';\ntoNumber('1');" };
    expect(blockerOf(prove('call <lodash/{trim,toNumber}>', files, 'lodash', NO_EXPORTS))).toContain('the binding of "lodash/toNumber" is called');
    expect(prove('call <lodash/{trim,trimEnd}>', files, 'lodash', NO_EXPORTS)).toMatchObject({ kind: 'proven', bindings: ['"lodash/trim" called', '"lodash/trimEnd" called'] });
  });

  it('is PROVEN, by binding-absence, when the module is only member-called — and lists the binding checked', () => {
    const r = prove('call <axios>', { 'src/api.js': "import axios from 'axios';\nexport const load = (u) => axios.get(u);" });
    expect(r).toMatchObject({ kind: 'proven', by: 'binding-absence', bindings: ['"axios" called'] });
  });

  it('is BLOCKED when the app calls the module itself, naming the file', () => {
    const r = prove('call <axios>', { 'src/api.js': "import axios from 'axios';\nexport const send = (c) => axios(c);" });
    expect(blockerOf(r)).toBe('the binding of "axios" is called (src/api.js)');
  });
});

describe('binding-absence: the edge cases of the approved design', () => {
  it('1. a local re-export hands the module to files that never import it → blocked', () => {
    for (const reexport of ["export { default as http } from 'axios';", "export * as http from 'axios';"]) {
      const r = prove('call <axios>', {
        'src/http.js': reexport,
        'src/use.js': "import { http } from './http';\nhttp({ url: '/x' });",
      });
      expect(blockerOf(r)).toContain('"axios" is re-exported by a file outside it (src/http.js)');
    }
  });

  it('2. immediate forms — require()(), (await import()).default(), import().then(m => m.default()) — are calls', () => {
    expect(blockerOf(prove('call <axios>', { 'a.js': "require('axios')({ url: '/x' });" }))).toContain('is called');
    expect(blockerOf(prove('call <axios>', { 'a.js': "export async function f(c) { return (await import('axios')).default(c); }" }))).toContain('is called');
    expect(blockerOf(prove('call <axios>', { 'a.js': "import('axios').then((m) => m.default({ url: '/x' }));" }))).toContain('is called');
    expect(blockerOf(prove('call <lodash/template>', { 'a.js': "require('lodash/template')('<%= x %>');" }, 'lodash', NO_EXPORTS))).toContain(
      'the binding of "lodash/template" is called',
    );
  });

  it('3. `.default` of a namespace, and require(P).default, are the module itself', () => {
    expect(blockerOf(prove('call <axios>', { 'a.js': "import * as A from 'axios';\nA.default({ url: '/x' });" }))).toContain('is called');
    expect(blockerOf(prove('call <axios>', { 'a.js': "import * as A from 'axios';\nA['default']({ url: '/x' });" }))).toContain('is called');
    expect(blockerOf(prove('call <axios>', { 'a.js': "const a = require('axios').default;\na({ url: '/x' });" }))).toContain('is called');
    expect(blockerOf(prove('call <axios>', { 'a.js': "import { default as a } from 'axios';\na({ url: '/x' });" }))).toContain('is called');
  });

  it('4. indirect invocation: .call/.apply/.bind are calls, Reflect.apply is an escape', () => {
    for (const code of ['axios.call(null, c);', 'axios.apply(null, [c]);', 'const f = axios.bind(null); f(c);']) {
      expect(blockerOf(prove('call <axios>', { 'a.js': `import axios from 'axios';\nconst c = {};\n${code}` }))).toContain('is called');
    }
    expect(blockerOf(prove('call <axios>', { 'a.js': "import axios from 'axios';\nReflect.apply(axios, null, [{}]);" }))).toMatch(
      /plain value|passes its namespace around/,
    );
  });

  it('5. TypeScript and interop: import = require, __importDefault, and type-only imports', () => {
    const eq = prove('call <axios>', { 'a.ts': "import axios = require('axios');\naxios({ url: '/x' });" });
    expect(blockerOf(eq)).toContain('is called');
    expect(extractImports("import axios = require('axios');").statics).toContain('axios'); // the load closure sees the load too
    const interop = prove('call <axios>', {
      'a.js': "const axios_1 = __importDefault(require('axios'));\n(0, axios_1.default)({ url: '/x' });",
    });
    expect(blockerOf(interop)).toContain('is called');
    const typeOnly = prove('call <axios>', { 'a.ts': "import type { AxiosInstance } from 'axios';\nexport let i: AxiosInstance;" });
    expect(typeOnly.kind).toBe('proven');
  });

  it('6. destructuring: literal keys name members (proven), a computed key or a rest element block', () => {
    expect(prove('call <axios>', { 'a.js': "import axios from 'axios';\nconst { get, create } = axios;\nget('/x');" }).kind).toBe('proven');
    expect(prove('call <axios>', { 'a.js': "import axios from 'axios';\nconst k = 'get';\nconst { [k]: f } = axios;\nf('/x');" }).kind).toBe(
      'blocked',
    );
    expect(prove('call <axios>', { 'a.js': "import axios from 'axios';\nconst { ...all } = axios;\nall.get('/x');" }).kind).toBe('blocked');
    // `{ default: a }` IS the module.
    expect(blockerOf(prove('call <axios>', { 'a.js': "const { default: a } = require('axios');\na({});" }))).toContain('is called');
  });

  it('7. assignment to a container is an escape → blocked', () => {
    for (const code of ['window.http = axios;', 'this.http = axios;', 'cache.set("http", axios);', 'module.exports.axios = axios;']) {
      const r = prove('call <axios>', { 'a.js': `import axios from 'axios';\nconst cache = new Map();\n${code}` });
      expect(r.kind, code).toBe('blocked');
    }
  });

  it('8. subpaths: extension and /index normalise, other packages and other subpaths do not count, an exports map blocks', () => {
    expect(blockerOf(prove('call <lodash/template>', { 'a.js': "require('lodash/template.js')('x');" }, 'lodash', NO_EXPORTS))).toContain('is called');
    expect(blockerOf(prove('call <lodash/template>', { 'a.js': "require('lodash/template/index')('x');" }, 'lodash', NO_EXPORTS))).toContain('is called');
    expect(prove('call <lodash/template>', { 'a.js': "require('lodash.template')('x');" }, 'lodash', NO_EXPORTS).kind).toBe('proven');
    expect(prove('call <lodash/template>', { 'a.js': "require('lodash/fp/template')('x');" }, 'lodash', NO_EXPORTS).kind).toBe('proven');
    // An unknown manifest counts as an exports map: the conservative reading.
    expect(blockerOf(prove('call <unseen/template>', { 'a.js': "import { x } from 'unseen';" }, 'unseen'))).toContain('declares an exports map');
    const withExports = prove('call <aliased/template>', { 'a.js': "import { x } from 'aliased';" }, 'aliased', {
      aliased: { name: 'aliased', exports: { './template': './dist/t.js' } },
    });
    expect(blockerOf(withExports)).toContain('declares an exports map');
  });

  it('9. a path alias changes nothing: the local module re-exporting or exporting the binding blocks', () => {
    const reexport = prove('call <axios>', {
      'src/lib/http.ts': "export { default } from 'axios';",
      'src/use.ts': "import http from '@/lib/http';\nhttp({ url: '/x' });",
    });
    expect(blockerOf(reexport)).toContain('re-exported');
    const exported = prove('call <axios>', {
      'src/lib/http.ts': "import axios from 'axios';\nexport default axios;",
      'src/use.ts': "import http from '@/lib/http';\nhttp({ url: '/x' });",
    });
    expect(exported.kind).toBe('blocked');
  });

  it('10. a file the parser cannot read, importing the package, blocks', () => {
    const r = prove('call <axios>', { 'a.js': "import axios from 'axios';\nconst x = {{{ unparsable\naxios.get('/x');" });
    expect(blockerOf(r)).toContain('could not be parsed');
  });

  it('10b. …and so does one that only RE-EXPORTS it by name (audit item 8)', () => {
    const r = prove('call <axios>', {
      'src/lib/http.js': "export { default as http } from 'axios';\nconst x = {{{ unparsable\n",
      'src/use.js': "import { http } from './lib/http';\nhttp({ url: '/x' });",
    });
    expect(r.kind).toBe('blocked');
    const probe = extractImports("export { a, b as c } from 'axios';\nexport type { T } from 'axios-types';\nexport * from 'follow-redirects';\nconst x = {{{ unparsable\n", new Set(['get'])).probe!;
    expect(probe.reexportFrom).toEqual(['axios']);
    expect(probe.exportAllFrom).toEqual(['follow-redirects']);
  });

  it('10c. a pattern ending in `.default` names the default export, which a default import calls without spelling it', () => {
    const called = { 'a.js': "import axios from 'axios';\naxios({ url: '/x' });" };
    // Alone (no `call <axios>` beside it), it used to be a NAME pattern: nobody spells `default`, so it was proved absent.
    expect(prove('call <axios>.default', called).kind).toBe('blocked');
    expect(prove(['call <axios>.default', 'call <axios>.request'], called).kind).toBe('blocked');
    expect(prove('call <axios>.default', { 'a.js': "const axios = require('axios');\naxios({ url: '/x' });" }).kind).toBe('blocked');
    expect(prove('call <axios>.default', { 'a.js': "const ax = require('axios');\nax.default({ url: '/x' });" }).kind).toBe('blocked');
    // It is the module's binding called — the same answer as `call <axios>`, in both directions.
    const unused = { 'a.js': "import axios from 'axios';\naxios.get('/x');", 'b.js': "export default function b() {}\nexport const c = require('./a').default;" };
    expect(prove('call <axios>.default', unused)).toMatchObject({ kind: 'proven', by: 'binding-absence' });
    expect(prove(['call <axios>', 'call <axios>.default'], unused)).toMatchObject({ kind: 'proven', by: 'binding-absence' });
    // Every way the default export is reached is a BINDING the proof follows — it is decided, not ignored.
    const reached: Record<string, string> = {
      'the namespace member': "import * as ns from 'axios';\nns.default({ url: '/x' });",
      'the namespace itself (CJS interop)': "import * as ns from 'axios';\nns({ url: '/x' });",
      'a named import of default': "import { default as ax } from 'axios';\nax({ url: '/x' });",
      'require().default, inline': "require('axios').default({ url: '/x' });",
      'a destructured require': "const { default: ax } = require('axios');\nax({ url: '/x' });",
      'an interop wrapper': "const ax = __importDefault(require('axios'));\n(0, ax.default)({ url: '/x' });",
      'a string key': "const ax = require('axios');\nax['default']({ url: '/x' });",
      'a dynamic import': "import('axios').then((m) => m.default({ url: '/x' }));",
      'new': "import Axios from 'axios';\nnew Axios({});",
      'a const alias': "import axios from 'axios';\nconst send = axios;\nsend({ url: '/x' });",
      'a deep specifier of the package': "import axios from 'axios/dist/node/axios.cjs';\naxios({ url: '/x' });",
    };
    for (const [name, code] of Object.entries(reached)) expect(blockerOf(prove('call <axios>.default', { 'a.js': code })), name).toContain('is called');
    const hidden: Record<string, string> = {
      'a computed key': "const ax = require('axios');\nax[k]({ url: '/x' });",
      'passed as a value': "import axios from 'axios';\nregister(axios);",
      'exported': "import axios from 'axios';\nexport const client = axios;",
      'reassigned': "let ax = require('axios');\nax = wrap(ax);\nax({});",
      're-exported': "export { default } from 'axios';",
    };
    for (const [name, code] of Object.entries(hidden)) expect(prove('call <axios>.default', { 'a.js': code }).kind, name).toBe('blocked');
    // A named export called is not the default export.
    expect(prove('call <axios>.default', { 'a.js': "import { get } from 'axios';\nget('/x');" }).kind).toBe('proven');
    // A deeper or wildcard path ending in `.default` is read by neither proof.
    expect(prove('call <axios>.create().default', called).kind).toBe('not-applicable');
    expect(prove('read <axios>**.default', called).kind).toBe('not-applicable');
    // A member BEHIND the default export is an ordinary member name.
    expect(prove('call <axios>.default.request', called).kind).toBe('proven');
    // A rendered default export is found through the binding.
    expect(prove('component <next/script>.default', { 'a.jsx': "import Script from 'next/script';\nexport default () => <Script src=\"/x.js\" />;" }, 'next').kind).toBe('blocked');
  });

  it('11. shadowing: a local binding with the same name is not the import', () => {
    const r = prove('call <axios>', {
      'a.js': "import axios from 'axios';\nexport function f(axios) { return axios(1); }\naxios.get('/x');",
    });
    expect(r.kind).toBe('proven');
  });

  it('12. components: rendered, aliased, passed as a value, in a route table — and a member rendered or not', () => {
    const p = 'component <next/script>';
    expect(blockerOf(prove(p, { 'a.jsx': "import Script from 'next/script';\nexport default () => <Script src='/a.js' />;" }, 'next', NO_EXPORTS))).toContain(
      'is rendered',
    );
    expect(blockerOf(prove(p, { 'a.jsx': "import Script from 'next/script';\nconst S = Script;\nexport default () => <S />;" }, 'next', NO_EXPORTS))).toContain(
      'is rendered',
    );
    expect(prove(p, { 'a.js': "import Script from 'next/script';\nimport { createElement } from 'react';\ncreateElement(Script);" }, 'next', NO_EXPORTS).kind).toBe(
      'blocked',
    );
    expect(prove(p, { 'a.jsx': "import Script from 'next/script';\nexport const routes = [{ element: <Script /> }];" }, 'next', NO_EXPORTS).kind).toBe('blocked');
    expect(prove(p, { 'a.js': "import Script from 'next/script';\nexport const components = { Script };" }, 'next', NO_EXPORTS).kind).toBe('blocked');

    const member = 'component <react-router/dom>.HydratedRouter';
    expect(
      blockerOf(prove(member, { 'a.jsx': "import { HydratedRouter } from 'react-router/dom';\nexport default () => <HydratedRouter />;" }, 'react-router', NO_EXPORTS)),
    ).toContain('`HydratedRouter` is taken from "react-router/dom"');
    expect(
      prove(member, { 'a.jsx': "import { RouterProvider } from 'react-router/dom';\nexport default () => <RouterProvider />;" }, 'react-router', NO_EXPORTS).kind,
    ).toBe('proven');
    // A string spelling the member's name is NOT a binding: this is where the binding proof beats the name scan.
    expect(prove(member, { 'a.js': "import { RouterProvider } from 'react-router/dom';\nexport const label = 'HydratedRouter';" }, 'react-router', NO_EXPORTS).kind).toBe(
      'proven',
    );
  });

  it('bundler runtime: a file importing the package inside a webpack/esbuild module table blocks', () => {
    const webpack = prove('call <axios>', {
      'dist/bundle.js': "var __webpack_modules__ = { 1: (m) => { m.exports = require('axios'); } };\nfunction __webpack_require__(id) { /* … */ }\n",
    });
    expect(blockerOf(webpack)).toContain('carries a bundler runtime');
    const esbuild = prove('call <axios>', {
      'dist/index.js': "var require_util = __commonJS({ 'src/util.js'(exports, module) { module.exports = 1; } });\nvar axios = __toESM(require('axios'));\naxios.default.get('/x');",
    });
    expect(blockerOf(esbuild)).toContain('carries a bundler runtime');
  });
});
