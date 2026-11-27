import { afterAll, describe, expect, it } from 'vitest';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { detectSources } from '../../src/reachability/taint/sources.js';

/**
 * The React bridges on COMPILED code — no Jelly, just what the Babel scan emits.
 *
 * A package analysed through `--app-packages` only ever ships transpiled output,
 * where `const [x, setX] = useState(v)` has become `var _s = (0, _react.useState)(v),
 * x = _s[0], setX = _s[1];` and `<C p={v}/>` has become
 * `_react["default"].createElement(C, { p: v })`. The source-level bridges never
 * saw either shape. Each positive here is paired with the negative that keeps it
 * from over-reaching.
 */
const roots: string[] = [];
afterAll(async () => {
  for (const r of roots) await fs.rm(r, { recursive: true, force: true });
});

async function scan(files: Record<string, string>) {
  // Canonical: bridge endpoints carry real paths, and macOS's temp dir is a symlink.
  const dir = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-taint-react-')));
  roots.push(dir);
  const written: string[] = [];
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, rel);
    await fs.mkdir(path.dirname(abs), { recursive: true });
    await fs.writeFile(abs, content);
    written.push(abs);
  }
  const detected = await detectSources(written, { platform: 'web' });
  const rel = (f: string) => path.relative(dir, f);
  /** `kind: fromFile:line(name) -> toFile:line(name)` for every react bridge request. */
  const requests = detected.passThrough
    .filter((r) => r.kind === 'react-state-init' || r.kind === 'react-prop')
    .flatMap((r) =>
      r.from.map(
        (f) => `${r.kind}: ${rel(f.file)}:${f.line}(${f.name ?? '-'}) -> ${rel(r.to.file)}:${r.to.line}(${r.to.name ?? '-'})`,
      ),
    )
    .sort();
  return { detected, requests };
}

const INTEROP = `function _interopRequireDefault(e) { return e && e.__esModule ? e : { "default": e }; }`;

describe('compiled useState — the setter bridge', () => {
  it('pairs a babel-lowered holder, so setX(v) taints x', async () => {
    const { detected } = await scan({
      'Comp.js': `
var _react = require("react");
function Comp() {
  var _useState3 = (0, _react.useState)([]),
    items = _useState3[0],
    setItems = _useState3[1];
  setItems(input);
}`,
    });
    expect(detected.bridges.some((b) => b.stateName === 'items' && b.argName === 'input')).toBe(true);
  });

  it('pairs through _slicedToArray and through tslib __read', async () => {
    const { detected } = await scan({
      'Comp.js': `
var _react = require("react");
function A() {
  var _useState = (0, _react.useState)(''), _useState2 = _slicedToArray(_useState, 2), a = _useState2[0], setA = _useState2[1];
  setA(inputA);
}
function B() {
  var _a = __read((0, _react.useState)(''), 2), b = _a[0], setB = _a[1];
  setB(inputB);
}`,
    });
    expect(detected.bridges.some((b) => b.stateName === 'a' && b.argName === 'inputA')).toBe(true);
    expect(detected.bridges.some((b) => b.stateName === 'b' && b.argName === 'inputB')).toBe(true);
  });

  it('never pairs a setter with a state from ANOTHER component reusing the holder name', async () => {
    const { detected } = await scan({
      'Two.js': `
var _react = require("react");
function One() { var _useState = (0, _react.useState)(''), one = _useState[0], setOne = _useState[1]; setOne(x); }
function Two() { var _useState = (0, _react.useState)(''), two = _useState[0], setTwo = _useState[1]; setTwo(y); }`,
    });
    const pairs = detected.bridges.map((b) => `${b.argName}->${b.stateName}`).sort();
    expect(pairs).toEqual(['x->one', 'y->two']);
  });
});

describe('useState initial value — react-state-init', () => {
  it('bridges the initial value in the ESM, compiled and lazy forms', async () => {
    const { requests } = await scan({
      'Esm.jsx': `
import { useState } from 'react';
export function Esm({ seed }) {
  const [a] = useState(seed);
  const [b, setB] = useState(() => seed);
  return null;
}`,
      'Compiled.js': `
var _react = require("react");
function Compiled(_ref) {
  var items = _ref.items;
  var _useState4 = (0, _react.useState)(items[0]),
    active = _useState4[0],
    setActive = _useState4[1];
}`,
    });
    expect(requests).toContain('react-state-init: Esm.jsx:4(seed) -> Esm.jsx:4(a)');
    expect(requests).toContain('react-state-init: Esm.jsx:5(seed) -> Esm.jsx:5(b)');
    // `items[0]` has no name — resolved by location — into the compiled state var.
    expect(requests).toContain('react-state-init: Compiled.js:5(-) -> Compiled.js:6(active)');
  });

  it('does NOT bridge a constant initial value', async () => {
    const { requests } = await scan({
      'C.jsx': `
import { useState } from 'react';
export function C() { const [a] = useState(''); const [b] = useState([]); const [c] = useState(0); return null; }`,
    });
    expect(requests.filter((r) => r.startsWith('react-state-init'))).toEqual([]);
  });
});

describe('props through compiled rendering — react-prop', () => {
  it('bridges each prop, by name, to where the component binds it (cross-file, compiled)', async () => {
    const { requests } = await scan({
      'dist/index.js': `"use strict";
${INTEROP}
var _react = _interopRequireDefault(require("react"));
var _Modal = _interopRequireDefault(require("./Modal"));
function Page(props) {
  return _react["default"].createElement(_Modal["default"], { items: fetched, title: "fixed", other: props.x });
}`,
      'dist/Modal.js': `"use strict";
exports["default"] = void 0;
var Modal = function Modal(_ref) {
  var items = _ref.items,
    title = _ref.title;
  return null;
};
var _default = exports["default"] = Modal;`,
    });
    // `items` → the binding; the constant `title` is not bridged; `other` is never read.
    expect(requests).toEqual(['react-prop: dist/index.js:6(fetched) -> dist/Modal.js:4(items)']);
  });

  it('bridges into a destructured parameter, and through the JSX runtime', async () => {
    const { requests } = await scan({
      'View.js': `
var _jsxRuntime = require("react/jsx-runtime");
function Card({ label, onPick }) { return null; }
function View() { return (0, _jsxRuntime.jsx)(Card, { label: userText }); }`,
    });
    expect(requests).toEqual(['react-prop: View.js:4(userText) -> View.js:3(label)']);
  });

  it('bridges the props of a lazily loaded component rendered in JSX', async () => {
    const { requests } = await scan({
      'pages/index.jsx': `
import dynamic from 'next/dynamic';
const Panel = dynamic(() => import('../components/Panel'));
export default function Home({ query }) { return <Panel term={query} />; }`,
      'components/Panel.jsx': `
export default function Panel(props) {
  const { term } = props;
  return null;
}`,
    });
    expect(requests).toEqual(['react-prop: pages/index.jsx:4(query) -> components/Panel.jsx:3(term)']);
  });

  it('does NOT bridge a createElement that is not React’s', async () => {
    const { requests } = await scan({
      'a.js': `
var h = require("./not-react");
function Child(_ref) { var v = _ref.v; }
function A() { return h.createElement(Child, { v: tainted }); }`,
      'not-react.js': `exports.createElement = function () {};`,
    });
    expect(requests).toEqual([]);
  });
});
