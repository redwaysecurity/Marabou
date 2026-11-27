import { afterAll, describe, expect, it } from 'vitest';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { scanFrameworkInvocations } from '../../src/reachability/framework/invocations.js';
import {
  FRAMEWORK_INVOCATIONS,
  IMPORT_CALL_INVOCATIONS,
  requiredPackages,
} from '../../src/reachability/framework/registry.js';

/**
 * Unit tests for the `import-call` models — lazy loading (`next/dynamic`,
 * `React.lazy`) and compiled rendering (`createElement`, the JSX runtime).
 *
 * The shapes are the ones a micro-frontend actually ships: an app page that
 * lazily loads a PACKAGE, and a package whose `dist/` is babel-compiled
 * CommonJS (`_interopRequireDefault(require(…))`, `exports["default"] = X`,
 * `(0, _dynamic["default"])(function () { return Promise.resolve().then(…) })`).
 * Each positive is paired with the negative that keeps it honest: the symbol
 * must come from the right MODULE, and a target the scan cannot resolve inside
 * the analysed files yields no edge.
 */
const roots: string[] = [];
afterAll(async () => {
  for (const r of roots) await fs.rm(r, { recursive: true, force: true });
});

/** Write `files` to a temp dir and scan the code files (the analysed closure). */
async function scan(files: Record<string, string>, deps?: string[]) {
  // Canonical: edges carry real paths, and macOS's temp dir is a symlink.
  const dir = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-lazy-')));
  roots.push(dir);
  const code: string[] = [];
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, rel);
    await fs.mkdir(path.dirname(abs), { recursive: true });
    await fs.writeFile(abs, content);
    if (/\.(jsx?|tsx?|mjs|cjs)$/.test(rel)) code.push(abs);
  }
  const edges = await scanFrameworkInvocations(code, [], deps ? new Set(deps) : undefined);
  const rel = (f: string) => path.relative(dir, f);
  /** `caller-file -> callee-file:line [framework]`, sorted. */
  const pairs = edges
    .map((e) => `${rel(e.caller.file)} -> ${rel(e.callee.file)}:${e.callee.startLine} [${e.model.framework}]`)
    .sort();
  return { dir, edges, pairs };
}

/** Babel's own interop helpers, as a compiled file inlines them. */
const INTEROP = `
function _interopRequireDefault(e) { return e && e.__esModule ? e : { "default": e }; }
function _interopRequireWildcard(e) { return e; }`;

describe('import-call registry entries', () => {
  it('indexes every import-call model and gates each on its own package', () => {
    const declared = FRAMEWORK_INVOCATIONS.filter((m) => m.trigger.kind === 'import-call');
    expect(IMPORT_CALL_INVOCATIONS).toHaveLength(declared.length);
    const gates = IMPORT_CALL_INVOCATIONS.map((m) => requiredPackages(m)?.join(','));
    // `next/dynamic` speaks about Next.js, the rest about React — never ungated.
    expect(gates.sort()).toEqual(['next', 'react', 'react', 'react']);
  });
});

describe('next/dynamic — the app page', () => {
  it('links the loader AND the component the page renders', async () => {
    const { pairs } = await scan({
      'pages/index.jsx': `
        import dynamic from 'next/dynamic';
        export default function Home() {
          const Panel = dynamic(() => import('../components/Panel'));
          return <Panel />;
        }`,
      'components/Panel.jsx': `
        export default function Panel() { return null; }`,
    });
    expect(pairs).toEqual([
      'pages/index.jsx -> components/Panel.jsx:2 [next]', // the render
      'pages/index.jsx -> pages/index.jsx:4 [next]', // the loader Next invokes
    ]);
  });

  it('renders the member a loader picks with .then(m => m.X)', async () => {
    const { pairs } = await scan({
      'pages/index.jsx': `
        import dynamic from 'next/dynamic';
        const Chart = dynamic(() => import('../lib/charts').then((mod) => mod.Chart));
        export default function Home() { return <Chart />; }`,
      'lib/charts.jsx': `
        export default function Other() { return null; }
        export function Chart() { return null; }`,
    });
    expect(pairs).toContain('pages/index.jsx -> lib/charts.jsx:3 [next]');
    expect(pairs).not.toContain('pages/index.jsx -> lib/charts.jsx:2 [next]');
  });

  it('follows a bare specifier into an installed package in the analysed set', async () => {
    const { pairs } = await scan({
      'pages/index.jsx': `
        import dynamic from 'next/dynamic';
        const Module = dynamic(() => import('@acme/ui'));
        export default function Home() { return <Module route="home" />; }`,
      'node_modules/@acme/ui/package.json': JSON.stringify({ name: '@acme/ui', main: 'dist/index.js' }),
      'node_modules/@acme/ui/dist/index.js': `"use strict";
exports["default"] = void 0;
var UiModule = function UiModule(_ref) { return null; };
var _default = exports["default"] = UiModule;`,
    });
    expect(pairs).toContain('pages/index.jsx -> node_modules/@acme/ui/dist/index.js:3 [next]');
  });

  it('follows the COMPILED dynamic() a published package ships, to its render site', async () => {
    const { pairs } = await scan({
      'dist/pages/index.js': `"use strict";
${INTEROP}
var _dynamic = _interopRequireDefault(require("next/dynamic"));
var _react = _interopRequireDefault(require("react"));
var WelcomePage = (0, _dynamic["default"])(function () {
  return Promise.resolve().then(function () {
    return _interopRequireWildcard(require("./welcome"));
  });
});
var Router = function Router() {
  return _react["default"].createElement(WelcomePage, null);
};
var _default = exports["default"] = Router;`,
      'dist/pages/welcome/index.js': `"use strict";
exports["default"] = void 0;
var WelcomePage = function WelcomePage() { return null; };
var _default = exports["default"] = WelcomePage;`,
    });
    // The render happens in Router, which is what makes it reachable — not at
    // the module-scope dynamic() call.
    expect(pairs).toContain('dist/pages/index.js -> dist/pages/welcome/index.js:3 [next]');
  });

  it('keeps the loader edge but adds NO render edge for a computed specifier', async () => {
    const { pairs } = await scan({
      'pages/index.jsx': `
        import dynamic from 'next/dynamic';
        export default function Home({ name }) {
          const Page = dynamic(() => import(name));
          return <Page />;
        }`,
    });
    expect(pairs).toEqual(['pages/index.jsx -> pages/index.jsx:4 [next]']);
  });

  it('does NOT render a module outside the analysed files', async () => {
    const { pairs } = await scan({
      'pages/index.jsx': `
        import dynamic from 'next/dynamic';
        const Missing = dynamic(() => import('./NotAnalysed'));
        export default function Home() { return <Missing />; }`,
    });
    expect(pairs.filter((p) => !p.startsWith('pages/index.jsx -> pages/index.jsx'))).toEqual([]);
  });

  it('does NOT treat a same-named function from another module as next/dynamic', async () => {
    const { pairs } = await scan({
      'pages/index.jsx': `
        import dynamic from '../lib/my-dynamic';
        const Panel = dynamic(() => import('../components/Panel'));
        export default function Home() { return <Panel />; }`,
      'lib/my-dynamic.js': `export default function dynamic(f) { return f; }`,
      'components/Panel.jsx': `export default function Panel() { return null; }`,
    });
    expect(pairs).toEqual([]);
  });

  it('resolves nothing for a binding declared twice in one file (ambiguous)', async () => {
    const { pairs } = await scan({
      'pages/index.jsx': `
        import dynamic from 'next/dynamic';
        function A() { const Page = dynamic(() => import('../components/A')); return <Page />; }
        function B() { const Page = dynamic(() => import('../components/B')); return <Page />; }
        export default A;`,
      'components/A.jsx': `export default function A() { return null; }`,
      'components/B.jsx': `export default function B() { return null; }`,
    });
    expect(pairs.some((p) => p.includes('components/'))).toBe(false);
  });

  it('is withheld in a project that does not depend on next', async () => {
    const { pairs } = await scan(
      {
        'pages/index.jsx': `
          import dynamic from 'next/dynamic';
          const Panel = dynamic(() => import('../components/Panel'));
          export default function Home() { return <Panel />; }`,
        'components/Panel.jsx': `export default function Panel() { return null; }`,
      },
      ['react'],
    );
    expect(pairs).toEqual([]);
  });
});

describe('React.lazy', () => {
  it('links the lazily loaded component, through React.lazy and a bare lazy()', async () => {
    const { pairs } = await scan({
      'src/App.jsx': `
        import React, { lazy } from 'react';
        const Chart = React.lazy(() => import('./Chart'));
        const Table = lazy(() => import('./Table'));
        export function App() { return <><Chart /><Table /></>; }`,
      'src/Chart.jsx': `export default function Chart() { return null; }`,
      'src/Table.jsx': `export default function Table() { return null; }`,
    });
    expect(pairs).toContain('src/App.jsx -> src/Chart.jsx:1 [react]');
    expect(pairs).toContain('src/App.jsx -> src/Table.jsx:1 [react]');
  });
});

describe('compiled rendering — createElement and the JSX runtime', () => {
  it('links createElement(_mod["default"]) to the required module\'s default export', async () => {
    const { pairs } = await scan({
      'dist/index.js': `"use strict";
${INTEROP}
var _react = _interopRequireDefault(require("react"));
var _Panel = _interopRequireDefault(require("./Panel"));
var UiModule = function UiModule(_ref) {
  return _react["default"].createElement(_Panel["default"], { route: _ref.route });
};
var _default = exports["default"] = UiModule;`,
      'dist/Panel.js': `"use strict";
exports["default"] = void 0;
var Panel = function Panel(props) { return null; };
var _default = exports["default"] = Panel;`,
    });
    expect(pairs).toEqual(['dist/index.js -> dist/Panel.js:3 [react]']);
  });

  it('links jsx() from react/jsx-runtime through a defineProperty re-export barrel', async () => {
    const { pairs } = await scan({
      'dist/View.js': `"use strict";
var _jsxRuntime = require("react/jsx-runtime");
var _ui = require("./ui");
function View() { return (0, _jsxRuntime.jsx)(_ui.Box, {}); }
exports.View = View;`,
      'dist/ui/index.js': `"use strict";
${INTEROP}
Object.defineProperty(exports, "__esModule", { value: true });
Object.defineProperty(exports, "Box", { enumerable: true, get: function get() { return _Box["default"]; } });
var _Box = _interopRequireDefault(require("./Box"));`,
      'dist/ui/Box.js': `"use strict";
function Box(props) { return null; }
exports["default"] = Box;`,
    });
    expect(pairs).toEqual(['dist/View.js -> dist/ui/Box.js:2 [react]']);
  });

  it('sees through memo() and forwardRef() to the component React calls', async () => {
    const { pairs } = await scan({
      'src/App.jsx': `
        import React, { memo, forwardRef } from 'react';
        function Inner() { return null; }
        const Card = memo(Inner);
        const Field = forwardRef(function Field(props, ref) { return null; });
        export function App() { return <><Card /><Field /></>; }`,
    });
    expect(pairs).toContain('src/App.jsx -> src/App.jsx:3 [react]');
    expect(pairs).toContain('src/App.jsx -> src/App.jsx:5 [react]');
  });

  it('does NOT link a built-in element, nor a createElement that is not React\'s', async () => {
    const { pairs } = await scan({
      'src/a.js': `
        import React from 'react';
        import Fake from './fake-react';
        function Panel() { return null; }
        export function A() { return [React.createElement('div'), Fake.createElement(Panel)]; }`,
      'src/fake-react.js': `export default { createElement() {} };`,
    });
    expect(pairs).toEqual([]);
  });
});
