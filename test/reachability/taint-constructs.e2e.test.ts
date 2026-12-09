import { fileURLToPath } from 'node:url';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { analyzeTaint } from '../../src/reachability/taint/analyze.js';
import { detectEntryPoints } from '../../src/reachability/entrypoints/detect.js';
import { resolveAppModuleClosure } from '../../src/reachability/entrypoints/resolve.js';
import { runJelly } from '../../src/reachability/jelly/adapter.js';
import type { TaintAnalysisResult } from '../../src/reachability/taint/types.js';

/**
 * End-to-end taint test (REAL Jelly): user input in `App.tsx` flows through each
 * builtin taint-transparent construct into `sink(...)`. Asserts the taint model
 * reaches every case (and NOT the constant `@case:negative` control).
 *
 * ONE fixture, ONE case list, THREE backends. The value-flow graph is swappable
 * (`jelly` solves in-process, `dataflow` reads a serialized fixpoint, `inhouse`
 * builds a Babel def-use graph), and the bridges that carry these constructs are
 * applied to whichever graph comes back — so a construct that works on one backend
 * and not another is a bug in the backend, not a property of the construct.
 * Duplicating the cases per backend is what let that drift go unnoticed: measured
 * before this, `values.push(q)` reached the sink on NO backend and `{ url }` on
 * only some, with nothing failing.
 */
const fixture = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures/taint-constructs');
const appTsx = path.join(fixture, 'App.tsx');

/**
 * Constructs every backend must carry, because none of them depends on Jelly's
 * solver: the bridges are emitted by the shared Babel scan in `sources.ts` and
 * applied to the finished graph.
 */
const CONTAINER_CASES = [
  // `[q]` — a tainted ELEMENT must taint the array VARIABLE, which is what a sink
  // taking the whole array (or spreading it) observes. Reading the element back
  // out (`arr[0]`) already worked; the container did not.
  'array-element',
  // `{ url: q }` — the object sibling. The shape real code uses: a config object
  // built by the caller and handed whole to an HTTP client.
  'object-property',
  // `o.p = q` — the same gap with no literal, for a config object built
  // incrementally. Shares ONE AssignmentExpression visitor with `plus-assign`:
  // a second key would silently shadow it, since the last key wins.
  'object-property-assign',
  'object-property-shorthand', // `{ url }` rather than `{ url: q }`
  'object-property-indirect', // through an intermediate binding
  'container-push', // `values.push(q)` — the container built up, not written out
  'dom-append', // `doc.documentElement.appendChild(doc.createComment(q))` → `sink(doc)`
  'dom-set-attribute', // `el.setAttribute('k', q)` → `sink(el)`
  'new-instance', // `new Holder(q)` → `sink(instance)`
  'parse-result-member', // `const p = JSON.parse(q); p.e` — a field of the parse result
  'parse-result-destructure', // `const { n } = JSON.parse(q)`
  'string-match', // `q.match(re)` — a derived value, like split
  'match-logical-receiver', // `(q.match(re) || []).forEach(cb)` — the receiver behind a default
  'dom-content-read', // `host.innerHTML = q; host.textContent` — the content read back
  'dom-content-read-spread', // `form.append(...host.childNodes)` — spread into a DOM mutator
  'dom-implementation-factory', // `impl.createDocumentType('x', '', q)` → `impl.createDocument(…, doctype)`
  'array-callback-result', // `['x'].map(() => String(q))` — the callback's return value
  'array-callback-result-block', // the same with a block body and `return`
  'destructure-array', // `const [, b] = q.split('.')` — a token-less initialiser
  'destructure-object', // `const { 0: b } = q.split('.')`
  'array-callback-element', // `q.split(',').forEach((cell) => …)` — the element parameter
  'container-nested', // that container placed inside another container
  'es5-closure-container', // an ES5 fn filling a container it closes over
  'es5-param-mutation', // an ES5 fn mutating an object it was handed
  // React on COMPILED code — what a package analysed via `--app-packages` ships.
  'react-state-compiled', // `var _s = (0, _react.useState)(), x = _s[0], setX = _s[1]`
  'react-state-init', // `const [x] = useState(q)` — the INITIAL value
  'react-state-init-compiled', // the same, lowered
  'react-prop', // `createElement(Child, { pv: q })` → `var pv = _ref.pv` in Child
] as const;

/** Constructs that additionally require a real value-flow solve. */
const SOLVER_CASES = [
  'concat', 'template', 'json-parse', 'decode', 'string',
  'str-concat', 'obj-entries', 'plus-assign', 'concat-chain', 'obj-spread',
  // Direct concat/template in the sink argument (no intermediate binding).
  'concat-direct', 'concat-direct-multi', 'template-direct',
  // `sink(...xs)` — a spread in a CALL's arguments, which Jelly does not model
  // ("SpreadElement in arguments").
  //
  // NOTE this case passes with or without the sink resolver's SpreadElement
  // branch, so it asserts the invariant but does NOT pin that fix. The reason is
  // local to this fixture — its `sink` is an identity function that returns its
  // argument, and the harness supplies a matchLoc spanning the whole line — NOT
  // the backend: measured with one harness toggling only `dataflowTaint`, the
  // construct is lost under BOTH `jelly` and `dataflow` without the branch. A
  // fixture whose sink is a real package member call (`axios.get(...xs)`) does
  // pin it: 0 confirmed findings without, 26 with.
  'spread-args',
  'array-element-spread',
] as const;

let appFiles: string[];
let cases: Map<string, number>;
let advisories: { advisoryId: string; matchLocs: string[] }[];
let workdir: string | undefined;
let artifact: string | undefined;

beforeAll(async () => {
  const entries = await detectEntryPoints(fixture);
  appFiles = await resolveAppModuleClosure(entries, fixture);

  // Map each `sink(...) // @case:NAME` marker to its line.
  const lines = (await fs.readFile(appTsx, 'utf8')).split('\n');
  cases = new Map<string, number>();
  lines.forEach((l, i) => {
    const m = /@case:([\w-]+)/.exec(l);
    if (m && l.includes('sink(')) cases.set(m[1]!, i + 1);
  });
  advisories = [...cases].map(([name, line]) => ({
    advisoryId: name,
    matchLocs: [`${appTsx}:${line}:1:${line}:200`],
  }));

  // The dataflow backend reads a serialized fixpoint. Exported from the Jelly
  // SUBPROCESS, not in-process: this file already solves in-process for the
  // `jelly` backend, and a second in-process solve would hit Jelly's process-wide
  // `token conflict`.
  workdir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-constructs-'));
  const out = path.join(workdir, 'dataflow.json');
  const jelly = await runJelly({ projectPath: fixture, entryFiles: appFiles, vulnFile: [], dataflowJsonPath: out });
  artifact = jelly.dataflowArtifact;
}, 180_000);

afterAll(async () => {
  if (workdir) await fs.rm(workdir, { recursive: true, force: true }).catch(() => {});
});

/** Run the taint pass on one backend. Same fixture, same advisories, same bridges. */
async function run(backend: 'jelly' | 'dataflow' | 'inhouse'): Promise<TaintAnalysisResult> {
  const prev = process.env.MARABOU_TAINT_BACKEND;
  // The SCOPE selects the backend; the env var is read only on the app-only branch.
  if (backend === 'inhouse') process.env.MARABOU_TAINT_BACKEND = 'inhouse';
  else delete process.env.MARABOU_TAINT_BACKEND;
  try {
    return await analyzeTaint({
      projectPath: fixture,
      appFiles,
      advisories,
      ...(backend === 'inhouse' ? { scope: 'app-only' as const } : {}),
      ...(backend === 'dataflow' ? { dataflowArtifact: artifact! } : {}),
    });
  } finally {
    if (prev === undefined) delete process.env.MARABOU_TAINT_BACKEND;
    else process.env.MARABOU_TAINT_BACKEND = prev;
  }
}

describe('taint pass-through — builtin constructs reach the sink', () => {
  it('propagates through concat / template / JSON.parse / decode / String / spread / …', async () => {
    expect(cases.size).toBeGreaterThanOrEqual(10);
    const res = await run('jelly');

    expect(res.error).toBeUndefined();
    expect(res.sourcesDetected.length).toBeGreaterThan(0);

    const status = (name: string) => res.perAdvisory[name]?.status;
    for (const name of [...SOLVER_CASES, ...CONTAINER_CASES]) {
      expect(status(name), `${name} should reach the sink`).toBe('reaches');
    }
    // Control: a constant string is not user input → must not reach.
    expect(status('negative')).not.toBe('reaches');

    // PROVENANCE: each construct is attributed to ITSELF, not to one catch-all
    // label. Every one of these used to arrive as `'string-method'` — a name
    // that is wrong for most of them and uninformative for the rest — so a
    // reader could not tell a `JSON.parse` hop from an `arr.map()` one.
    const technique = (name: string) =>
      (res.perAdvisory[name]?.path ?? []).map((n) => n.technique).filter(Boolean);
    expect(technique('concat')).toContain('plus-concat');
    expect(technique('template')).toContain('template-literal');
    expect(technique('json-parse')).toContain('member-transparent');
    expect(technique('decode')).toContain('global-transparent');
    expect(technique('str-concat')).toContain('passthrough-chain');
    expect(technique('plus-assign')).toContain('plus-assign');
    expect(technique('obj-spread')).toContain('spread');
    // `values.push(q)` makes the SAME claim as `[q]` — "an element is inside this
    // container" — so it carries that name rather than a second one meaning the
    // same thing.
    expect(technique('container-push')).toContain('element-to-container');
    expect(technique('object-property-shorthand')).toContain('property-to-object');
    expect(technique('react-state-compiled')).toContain('react-state');
    expect(technique('react-state-init')).toContain('react-state-init');
    expect(technique('react-state-init-compiled')).toContain('react-state-init');
    expect(technique('react-prop')).toContain('react-prop');

    // The COARSE family still rides alongside, because both renderers are keyed
    // on it and it is persisted as JSONB.
    const families = (res.perAdvisory['json-parse']?.path ?? []).map((n) => n.bridge);
    expect(families).toContain('string-method');
  }, 120_000);
});

/**
 * The parity guard. One expectation set, run against every backend that can
 * express these constructs — so a change that fixes (or breaks) one backend and
 * not the other fails HERE rather than silently costing recall on whichever
 * surface happens to use it.
 */
describe.each(['jelly', 'dataflow', 'inhouse'] as const)(
  'container bridges — %s backend',
  (backend) => {
    it(
      'carries a tainted value into a container and on to the sink',
      async () => {
        const res = await run(backend);
        expect(res.error).toBeUndefined();
        expect(res.backend).toBe(backend);
        for (const name of CONTAINER_CASES) {
          expect(res.perAdvisory[name]?.status, `${name} (${backend})`).toBe('reaches');
        }
        // The negative control travels with the cases: an over-approximation that
        // taints everything would satisfy every assertion above.
        expect(res.perAdvisory['negative']?.status).not.toBe('reaches');
      },
      180_000,
    );
  },
);
