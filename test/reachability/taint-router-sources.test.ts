import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { detectSources } from '../../src/reachability/taint/sources.js';

/**
 * Next's `useRouter()` is the primary user input of a pages-router app: the URL
 * params are read OFF the router object (`router.query.id`). Jelly does not
 * propagate property reads, so — exactly like an HTTP request object — the router
 * binding is a raw base and its DERIVED bindings are what get anchored.
 */
const SRC = [
  "import { useRouter } from 'next/router';",
  'export default function Page() {',
  '  const router = useRouter();',
  '  const tpl = router.query.tpl;', // derived → anchored
  '  const { id } = router.query;', // destructured off a derived read → anchored
  '  const ready = router.isReady;', // NOT an input field → must not anchor
  '  return render(tpl, id, ready);',
  '}',
].join('\n');

/** The destructured form: `const { query } = useRouter()`. */
const SRC_DESTRUCTURED = [
  "import { useRouter } from 'next/router';",
  'export default function Page() {',
  '  const { query, isReady } = useRouter();',
  '  return render(query, isReady);',
  '}',
].join('\n');

/**
 * The COMPILED form a dependency actually ships in its `dist/`: the CJS interop
 * guard `(0, _router.useRouter)()`. A micro-frontend package never presents the
 * source form, so matching only a bare identifier callee misses every hook in it.
 */
const SRC_COMPILED = [
  "var _router = require('next/router');",
  'function Page() {',
  '  var router = (0, _router.useRouter)();',
  '  var contractNumber = router.query.contractNumber;',
  '  return render(contractNumber);',
  '}',
].join('\n');

/**
 * Compiled JSX (automatic runtime): `<Input onChange={h}/>` becomes
 * `jsx(Input, { onChange: h })`, so the handler is an OBJECT PROPERTY. This is the
 * only form a dependency's `dist/` ever presents.
 */
const SRC_COMPILED_JSX = [
  "var _jsxRuntime = require('react/jsx-runtime');",
  'function Form() {',
  '  return (0, _jsxRuntime.jsx)(_atoms.InputRegular, {',
  "    type: 'text',",
  '    onChange: function onChange(value) {',
  '      return setActualValue(value.target.value);',
  '    },',
  '  });',
  '}',
].join('\n');

/** A bare `{ onChange: fn }` config object is NOT a rendered input handler. */
const SRC_CONFIG_OBJ = [
  'var opts = {',
  '  onChange: function onChange(e) {',
  '    return log(e.target.value);',
  '  },',
  '};',
  'configure(opts);',
].join('\n');

describe('Next useRouter as a client-side taint source', () => {
  let dir: string;
  let file: string;
  let destructuredFile: string;
  let compiledFile: string;
  let compiledJsxFile: string;
  let configObjFile: string;
  beforeAll(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-router-'));
    file = path.join(dir, 'Page.tsx');
    destructuredFile = path.join(dir, 'Destructured.tsx');
    compiledFile = path.join(dir, 'compiled.js');
    compiledJsxFile = path.join(dir, 'compiled-jsx.js');
    configObjFile = path.join(dir, 'config-obj.js');
    await fs.writeFile(file, SRC, 'utf8');
    await fs.writeFile(destructuredFile, SRC_DESTRUCTURED, 'utf8');
    await fs.writeFile(compiledFile, SRC_COMPILED, 'utf8');
    await fs.writeFile(compiledJsxFile, SRC_COMPILED_JSX, 'utf8');
    await fs.writeFile(configObjFile, SRC_CONFIG_OBJ, 'utf8');
  });
  afterAll(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  it('anchors the bindings derived from router.query', async () => {
    const { hits } = await detectSources([file], { platform: 'web' });
    const names = hits.map((h) => h.name);
    expect(names).toContain('tpl');
    expect(names).toContain('id');
  });

  it('tags them CLIENT input, not server — else runtime scoping drops the flow', async () => {
    const { hits } = await detectSources([file], { platform: 'web' });
    const derived = hits.filter((h) => h.name === 'tpl' || h.name === 'id');
    expect(derived.length).toBeGreaterThan(0);
    for (const h of derived) expect(h.taxonomy).toBe('web-client:url');
    expect(hits.some((h) => h.taxonomy === 'web-server:request')).toBe(false);
  });

  it('does not anchor the router object itself, nor its non-input fields', async () => {
    const { hits } = await detectSources([file], { platform: 'web' });
    const names = hits.map((h) => h.name);
    expect(names).not.toContain('router'); // the object never reaches a sink by itself
    expect(names).not.toContain('ready'); // `router.isReady` is not user input
  });

  it('handles the destructured form `const { query } = useRouter()`', async () => {
    const { hits } = await detectSources([destructuredFile], { platform: 'web' });
    const names = hits.map((h) => h.name);
    expect(names).toContain('query');
    expect(names).not.toContain('isReady'); // gated by ROUTER_FIELDS
    expect(hits.find((h) => h.name === 'query')?.taxonomy).toBe('web-client:url');
  });

  it('is web-only — the RN taxonomy must not pick it up', async () => {
    const { hits } = await detectSources([file], { platform: 'react-native' });
    expect(hits.map((h) => h.name)).not.toContain('tpl');
  });

  it('sees through the compiled `(0, _router.useRouter)()` interop form', async () => {
    const { hits } = await detectSources([compiledFile], { platform: 'web' });
    const hit = hits.find((h) => h.name === 'contractNumber');
    expect(hit).toBeDefined();
    expect(hit?.taxonomy).toBe('web-client:url');
  });

  it('detects an input handler in COMPILED JSX (jsx(X, { onChange }) props object)', async () => {
    const { hits } = await detectSources([compiledJsxFile], { platform: 'web' });
    const input = hits.filter((h) => h.taxonomy === 'web-client:dom-input');
    expect(input.length).toBeGreaterThan(0);
    expect(input.some((h) => /target\.value/.test(h.label))).toBe(true);
  });

  it('does not treat a plain `{ onChange: fn }` config object as an input', async () => {
    const { hits } = await detectSources([configObjFile], { platform: 'web' });
    expect(hits.some((h) => h.taxonomy === 'web-client:dom-input')).toBe(false);
  });
});
