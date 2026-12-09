import { describe, expect, it } from 'vitest';
import {
  MARABOU,
  ON_PATH,
  JELLY,
  applyHidden,
  elementTitle,
  callEdgeLabel,
  callNodeName,
  callNodeSignature,
  callNodeKind,
  callNodeParts,
  dependencyNodeParts,
  definitionNodeLabel,
  definitionNodeParts,
  definitionSpan,
  dependencyEdgeLabel,
  transformEdgeSpan,
  dependencyHighlight,
  edgeStroke,
  emptyLayerReason,
  focusTrace,
  importContinuations,
  filterConflict,
  orderedLayout,
  primaryTechnique,
  selectVisible,
  techniquesInUse,
  transformEdgeLabel,
  applyTraceSteps,
} from '../../web/src/flow.js';
import type {
  CallNodePayload,
  DefinitionNodePayload,
  DependencyFlowLayer,
  EnrichedFlowGraph,
  FlowEdge,
  FlowNode,
  TransformEdgeData,
} from '../../web/src/types.js';

/**
 * The flow-graph page's filter logic.
 *
 * This file exists because the page shipped four filter bugs in a row, every one
 * found by a person clicking rather than by a test: the origin filter emptied
 * the call layer, the technique filter emptied it again, an empty-by-construction
 * combination was reported as a fault, and the counts beside the graph compared
 * a subgraph against the whole app. The logic lived inside a `useMemo`, where
 * nothing could reach it.
 *
 * The invariant behind all four: origin and technique are properties of a
 * RELATION. In the call layer EVERY node is Jelly's — a function belongs to
 * whoever wrote it — and only the edge reaching it can be Marabou's.
 */

const node = (id: string, origin: 'jelly' | 'marabou', technique: string): FlowNode<unknown> => ({
  id,
  layer: 'call',
  origin,
  provenance: [{ origin, technique }],
  roles: [],
  payload: {},
  expandable: false,
});

const edge = (from: string, to: string, origin: 'jelly' | 'marabou', technique: string): FlowEdge => ({
  id: `${from}->${to}`,
  from,
  to,
  layer: 'call',
  origin,
  provenance: [{ origin, technique }],
});

const JELLY_T = 'cg.jelly.fun2fun';
const RN_T = 'cg.marabou.fw:react-native:jsx-attr:onPress';
const EXPO_T = 'cg.marabou.fw:expo:call-arg:registerRootComponent#0';

/** A call layer as the serializer really builds one: all nodes Jelly's. */
const NODES = ['a', 'b', 'c', 'd'].map((id) => node(id, 'jelly', JELLY_T));
const EDGES = [
  edge('a', 'b', 'jelly', JELLY_T),
  edge('b', 'c', 'marabou', RN_T),
  edge('c', 'd', 'marabou', EXPO_T),
];

describe('selectVisible — origin filter', () => {
  it('keeps everything when nothing is filtered', () => {
    const r = selectVisible(NODES, EDGES, 'all', new Set());
    expect(r.nodes).toHaveLength(4);
    expect(r.edges).toHaveLength(3);
  });

  it('shows the Marabou edges AND their endpoints, though every node is Jelly’s', () => {
    // The first bug: filtering nodes by origin kept none, so no edge could be
    // drawn and a finding with 19 enrichments rendered an empty canvas.
    const r = selectVisible(NODES, EDGES, 'marabou', new Set());
    expect(r.edges.map((e) => e.id)).toEqual(['b->c', 'c->d']);
    expect(r.nodes.map((n) => n.id).sort()).toEqual(['b', 'c', 'd']);
  });

  it('keeps a node that is ITSELF the enrichment (a synthetic sink anchor)', () => {
    // The value layer's one case where a NODE, not an edge, is what Marabou added.
    const sink = node('s', 'marabou', 'sink.marabou.wrapper-alias');
    const r = selectVisible([...NODES, sink], EDGES, 'marabou', new Set());
    expect(r.nodes.map((n) => n.id)).toContain('s');
  });

  it('Jelly keeps the observed edges', () => {
    const r = selectVisible(NODES, EDGES, 'jelly', new Set());
    expect(r.edges.map((e) => e.id)).toEqual(['a->b']);
  });
});

describe('selectVisible — technique filter', () => {
  it('shows the edges a chip names, though no node carries that technique', () => {
    // The second bug: clicking the chip that NAMES an enrichment was the gesture
    // that hid it, because the predicate was applied to nodes.
    const r = selectVisible(NODES, EDGES, 'all', new Set([RN_T]));
    expect(r.edges.map((e) => e.id)).toEqual(['b->c']);
    expect(r.nodes.map((n) => n.id).sort()).toEqual(['b', 'c']);
  });

  it('combines with the origin filter', () => {
    const r = selectVisible(NODES, EDGES, 'marabou', new Set([EXPO_T]));
    expect(r.edges.map((e) => e.id)).toEqual(['c->d']);
  });

  it('is genuinely empty when the origin excludes the technique', () => {
    // Correct, and the reason `filterConflict` exists: this must not read as a bug.
    const r = selectVisible(NODES, EDGES, 'jelly', new Set([RN_T]));
    expect(r.nodes).toHaveLength(0);
    expect(r.edges).toHaveLength(0);
  });

  it('never draws an edge whose endpoint was dropped', () => {
    const orphan = edge('a', 'zz', 'marabou', RN_T); // `zz` is not a node
    const r = selectVisible(NODES, [...EDGES, orphan], 'marabou', new Set());
    expect(r.edges.some((e) => e.to === 'zz')).toBe(false);
    for (const e of r.edges) {
      expect(r.nodes.some((n) => n.id === e.from)).toBe(true);
      expect(r.nodes.some((n) => n.id === e.to)).toBe(true);
    }
  });
});

describe('filterConflict', () => {
  const techniques = {
    [JELLY_T]: { origin: 'jelly' },
    [RN_T]: { origin: 'marabou' },
  };

  it('names the technique that cannot coexist with the chosen origin', () => {
    expect(filterConflict('jelly', new Set([RN_T]), techniques)).toBe(RN_T);
    expect(filterConflict('marabou', new Set([JELLY_T]), techniques)).toBe(JELLY_T);
  });

  it('is silent when the combination is satisfiable', () => {
    expect(filterConflict('marabou', new Set([RN_T]), techniques)).toBeUndefined();
    expect(filterConflict('all', new Set([RN_T]), techniques)).toBeUndefined();
    expect(filterConflict('jelly', new Set(), techniques)).toBeUndefined();
  });

  it('is silent about a technique it does not know', () => {
    // Better to say nothing than to assert a conflict from missing data.
    expect(filterConflict('jelly', new Set(['who.knows']), techniques)).toBeUndefined();
  });
});

describe('techniquesInUse', () => {
  it('counts only Marabou techniques, most frequent first', () => {
    const many = [...EDGES, edge('a', 'c', 'marabou', RN_T)];
    expect(techniquesInUse(NODES, many)).toEqual([
      { id: RN_T, count: 2 },
      { id: EXPO_T, count: 1 },
    ]);
  });

  it('is empty when nothing was enriched — so no chips render', () => {
    expect(techniquesInUse(NODES, [EDGES[0]!])).toEqual([]);
  });
});

describe('primaryTechnique', () => {
  it('reports the Marabou technique of an enriched edge', () => {
    expect(primaryTechnique(EDGES[1]!)).toBe(RN_T);
  });

  it('reports none for an edge Jelly observed', () => {
    expect(primaryTechnique(EDGES[0]!)).toBeUndefined();
  });
});

describe('emptyLayerReason', () => {
  const g = (value?: Record<string, unknown>) =>
    ({ value, techniques: {}, stats: {} }) as unknown as EnrichedFlowGraph;

  it('explains the in-house backend rather than showing a blank canvas', () => {
    const r = emptyLayerReason(g({ omittedReason: 'backend-has-no-edge-provenance' }), 'value');
    expect(r).toMatch(/in-house/i);
  });

  it('distinguishes "no input reached a sink" from a failure', () => {
    expect(emptyLayerReason(g({ omittedReason: 'no-taint-run' }), 'value')).toMatch(/no user input/i);
  });

  it('explains an absent call layer', () => {
    expect(emptyLayerReason(g(), 'call')).toMatch(/no call path/i);
  });
});

describe('call labels — the call as written, then who makes it and where', () => {
  const fn = (name?: string, line = 14, extra: Partial<CallNodePayload> = {}): CallNodePayload => ({
    index: 1,
    identity: { package: '<app>', version: '0.0.0-local', file: 'src/App.tsx', functionName: '<anonymous>', line },
    key: 'k',
    inApp: true,
    ...(name ? { name } : {}),
    ...extra,
  });
  const edge = (over: Partial<FlowEdge> = {}): FlowEdge => ({
    id: 'e',
    from: 'c:0',
    to: 'c:1',
    layer: 'call',
    origin: 'jelly',
    provenance: [{ origin: 'jelly', technique: 'cg.jelly.fun2fun' }],
    ...over,
  });
  const caller = fn('fetchData', 10, { signature: 'fetchData(id)' });
  const callee = fn('loadWithOptions', 30, { signature: 'loadWithOptions(resourcePath, requestConfig)' });

  it('shows a node by its signature, else its name, else its location', () => {
    expect(callNodeSignature(callee)).toBe('loadWithOptions(resourcePath, requestConfig)');
    expect(callNodeSignature(fn('handleInput'))).toBe('handleInput()');
    expect(callNodeName(fn('<Button onPress>'))).toBe('<Button onPress>');
    expect(callNodeName(fn())).toBe('anonymous @ App.tsx:14');
    expect(callNodeName(fn(undefined, -1))).toBe('anonymous @ App.tsx:?');
  });

  it('quotes the call with its arguments, then the caller and the exact span', () => {
    const e = edge({
      sites: [{ startLine: 12, startCol: 5, endLine: 12, endCol: 43, text: 'loadWithOptions("abcd", requestConfig)' }],
      callLine: 12,
    });
    expect(callEdgeLabel(e, caller, callee)).toEqual({
      call: 'loadWithOptions("abcd", requestConfig)',
      where: 'in fetchData(id) · L12:C5-L12:C43',
    });
    expect(callEdgeLabel({ ...e, callSites: 3 }, caller, callee)!.where).toBe(
      'in fetchData(id) · L12:C5-L12:C43 (+2 sites)',
    );
  });

  it('shows a Marabou edge as the construct that asserts it, pointing at the callee', () => {
    const e = edge({
      origin: 'marabou',
      provenance: [{ origin: 'marabou', technique: 'cg.marabou.fw:react:jsx-attr:onChange@intrinsic' }],
      sites: [{ startLine: 26, startCol: 18, endLine: 26, endCol: 42, text: 'onChange={handleChange}' }],
    });
    expect(callEdgeLabel(e, caller, fn('handleChange'))!.call).toBe('onChange={handleChange} ⇒ handleChange()');
    // No site (an older graph): the technique stands in for the construct.
    expect(callEdgeLabel({ ...e, sites: undefined }, caller, fn('handleChange'))!.call).toBe(
      'onChange@intrinsic ⇒ handleChange()',
    );
  });

  it('falls back to the callee and the line on graphs built before sites existed', () => {
    expect(callEdgeLabel(edge({ callLine: 26 }), caller, fn('save'))).toEqual({
      call: 'save()',
      where: 'in fetchData(id) · L26',
    });
  });

  it('never abbreviates the call — the box wraps and can be enlarged instead', () => {
    const long = `load(${'x'.repeat(120)})`;
    const e = edge({ sites: [{ startLine: 1, startCol: 1, endLine: 1, endCol: 127, text: long }] });
    expect(callEdgeLabel(e, caller, callee)!.call).toBe(long);
  });

  it('labels an import with its text and span', () => {
    const e = edge({
      layer: 'dependency',
      sites: [{ startLine: 3, startCol: 29, endLine: 3, endCol: 49, text: "require('./src/app')" }],
    });
    expect(dependencyEdgeLabel(e)).toEqual({ call: "require('./src/app')", where: 'L3:C29-L3:C49' });
  });
});

describe('edge colour — origin decides, the path only adds weight', () => {
  const e = (origin: 'jelly' | 'marabou'): FlowEdge => ({
    id: 'e',
    from: 'a',
    to: 'b',
    layer: 'call',
    origin,
    provenance: [{ origin, technique: 't' }],
  });

  it('keeps every Marabou edge teal, ON the path too', () => {
    // The reported bug: a modelled edge on the path was drawn red.
    expect(edgeStroke(e('marabou'), true)).toBe(MARABOU);
    expect(edgeStroke(e('marabou'), false)).toBe(MARABOU);
  });

  it('marks an observed edge on the path red, and grey elsewhere', () => {
    expect(edgeStroke(e('jelly'), true)).toBe(ON_PATH);
    expect(edgeStroke(e('jelly'), false)).toBe(JELLY);
  });
});

describe('the path, projected onto the dependency layer', () => {
  const dep: DependencyFlowLayer = {
    kind: 'dependency',
    nodes: [],
    budget: {
      nodeCap: 150,
      edgeCap: 400,
      hops: 2,
      truncated: false,
      omitted: { capped: 0, unlocated: 0, danglingEdges: 0, cappedEdges: 0 },
    },
    edges: [
      { id: 'd:0->d:1', from: 'd:0', to: 'd:1', layer: 'dependency', origin: 'jelly', provenance: [], via: [{ from: 'c:10', to: 'c:11' }] },
      { id: 'd:1->d:3', from: 'd:1', to: 'd:3', layer: 'dependency', origin: 'jelly', provenance: [], via: [{ from: 'c:11', to: 'c:13' }] },
    ],
  };
  const path = new Set(['c:10', 'c:11', 'c:1']);

  it('lights exactly the imports the path crosses', () => {
    const h = dependencyHighlight(dep, path);
    expect([...h.edges]).toEqual(['d:0->d:1']);
    expect([...h.nodes].sort()).toEqual(['d:0', 'd:1']);
  });

  it('tells the call layer where the path leaves it through an import', () => {
    expect([...importContinuations(dep, path)]).toEqual([['c:10', 'd:1']]);
    expect(importContinuations(undefined, path).size).toBe(0);
  });

  it('explains a missing dependency layer as an older analysis', () => {
    const g = { stats: {} } as unknown as EnrichedFlowGraph;
    expect(emptyLayerReason(g, 'dependency')).toMatch(/re-run/);
  });
});

// ---------------------------------------------------------------------------
// Definition layer
// ---------------------------------------------------------------------------

const defNode = (
  id: string,
  p: Partial<DefinitionNodePayload> & Pick<DefinitionNodePayload, 'kind'>,
  onPath = false,
): FlowNode<DefinitionNodePayload> => ({
  id,
  layer: 'definition',
  origin: 'marabou',
  provenance: [{ origin: 'marabou', technique: 'vf.marabou.ast-definition' }],
  roles: onPath ? [{ kind: 'on-path' }] : [],
  expandable: false,
  payload: {
    version: 1,
    versions: 1,
    site: { file: 'src/a.ts', startLine: 1, startCol: 1, endLine: 1, endCol: 2 },
    ...p,
  },
});

const defEdge = (from: string, to: string, t: Partial<TransformEdgeData> & Pick<TransformEdgeData, 'op' | 'label'>): FlowEdge => ({
  id: `${from}=>${to}@${t.opId ?? 'op'}`,
  from,
  to,
  layer: 'definition',
  origin: 'marabou',
  provenance: [{ origin: 'marabou', technique: 'vf.marabou.ast-definition' }],
  ...(t.seq != null ? { onPath: true } : {}),
  transform: { opId: 'op', ...t },
});

describe('definition node labels', () => {
  it('shows the version only when the binding has several definitions', () => {
    const one = definitionNodeLabel({ kind: 'binding', name: 'y', version: 1, versions: 1, site: { file: 'src/a.ts', startLine: 3, startCol: 7, endLine: 3, endCol: 8, text: 'const y = x' } });
    expect(one).toBe('a.ts:3\ny\nconst y = x');
    const two = definitionNodeLabel({ kind: 'binding', name: 'y', version: 2, versions: 2, site: { file: 'src/a.ts', startLine: 4, startCol: 1, endLine: 4, endCol: 2, text: 'y = y + "a"' } });
    expect(two.split('\n')[1]).toBe('y#2');
  });

  it('a constant shows its value, a parameter and a sink argument say what they are', () => {
    expect(definitionNodeLabel({ kind: 'binding', name: 'k', version: 1, versions: 1, init: '"abc"', site: { file: 'a.ts', startLine: 2, startCol: 7, endLine: 2, endCol: 8 } })).toBe('a.ts:2\nk\n= "abc"');
    expect(definitionNodeLabel({ kind: 'param', name: 'p', version: 1, versions: 1, site: { file: 'a.ts', startLine: 3, startCol: 12, endLine: 3, endCol: 13 } })).toBe('a.ts:3\np\nparameter');
    expect(definitionNodeLabel({ kind: 'sink-arg', version: 1, versions: 1, site: { file: 'a.ts', startLine: 7, startCol: 6, endLine: 7, endCol: 7, text: 'sink(y)' } })).toBe('a.ts:7\nsink(y)\nsink argument');
    expect(definitionNodeLabel({ kind: 'sink-arg', name: 'y', version: 1, versions: 1, site: { file: 'a.ts', startLine: 7, startCol: 6, endLine: 7, endCol: 7, text: 'sink(y)' } })).toBe('a.ts:7\ny\nhanded to sink(y)');
  });

  it('an unlocated value is labelled by its repr, never by a fake position', () => {
    expect(definitionNodeLabel({ kind: 'unlocated', version: 1, versions: 1, repr: 'Return[f]', site: { file: '(unknown)', startLine: -1, startCol: -1, endLine: -1, endCol: -1 } })).toBe('(no location)\nReturn[f]');
  });
});

describe('definition node spans — the viewer marks the datum, not the statement', () => {
  const site = (startCol: number, endCol: number, text?: string) => ({ file: 'a.ts', startLine: 8, startCol, endLine: 8, endCol, ...(text ? { text } : {}) });

  it('a named node marks its identifier on the line, whatever its kind', () => {
    expect(definitionSpan({ kind: 'binding', name: 'y', version: 1, versions: 1, site: site(7, 8) })).toEqual({ line: 8, col: 7, name: 'y' });
    expect(definitionSpan({ kind: 'param', name: 'p', version: 1, versions: 1, site: site(12, 13) })).toEqual({ line: 8, col: 12, name: 'p' });
    // The value handed to a call: `requestConfig`, not `client.get(resourcePath, requestConfig)`.
    expect(definitionSpan({ kind: 'sink-arg', name: 'requestConfig', version: 1, versions: 1, site: site(37, 50, 'client.get(resourcePath, requestConfig)') })).toEqual({ line: 8, col: 37, name: 'requestConfig' });
  });

  it('an expression or call result marks its exact span', () => {
    expect(definitionSpan({ kind: 'expression', version: 1, versions: 1, site: site(8, 16) })).toEqual({ line: 8, col: 8, endLine: 8, endCol: 16 });
    expect(definitionSpan({ kind: 'sink-arg', version: 1, versions: 1, site: site(8, 16, 'sink(`${r}/q`)') })).toEqual({ line: 8, col: 8, endLine: 8, endCol: 16 });
  });

  it('an unlocated node marks nothing', () => {
    expect(definitionSpan({ kind: 'unlocated', version: 1, versions: 1, repr: 'Return[f]', site: { file: '(unknown)', startLine: -1, startCol: -1, endLine: -1, endCol: -1 } })).toBeUndefined();
  });
});

describe('applyHidden — the reader prunes the drawing, never the data', () => {
  const node = (id: string): FlowNode<unknown> => ({ id, layer: 'call', origin: 'jelly', provenance: [], roles: [], payload: {} });
  const edge = (id: string, from: string, to: string): FlowEdge => ({ id, from, to, origin: 'jelly', provenance: [], layer: 'call' });
  const nodes = [node('a'), node('b'), node('c')];
  const edges = [edge('ab', 'a', 'b'), edge('bc', 'b', 'c'), edge('ac', 'a', 'c')];

  it('a hidden node takes its edges; a hidden edge goes alone; an empty set is a no-op', () => {
    expect(applyHidden(nodes, edges, new Set())).toEqual({ nodes, edges });
    const r = applyHidden(nodes, edges, new Set(['b']));
    expect(r.nodes.map((n) => n.id)).toEqual(['a', 'c']);
    expect(r.edges.map((e) => e.id)).toEqual(['ac']);
    expect(applyHidden(nodes, edges, new Set(['ac'])).edges.map((e) => e.id)).toEqual(['ab', 'bc']);
  });

  it('names a hidden element by what it is', () => {
    const def: FlowNode<DefinitionNodePayload> = { id: 'd', layer: 'definition', origin: 'marabou', provenance: [], roles: [], payload: { kind: 'binding', name: 'y', version: 2, versions: 2, site: { file: 'a.ts', startLine: 4, startCol: 1, endLine: 4, endCol: 2 } } };
    const byId = new Map<string, FlowNode<unknown>>([['d', def], ['a', node('a')]]);
    expect(elementTitle(def, byId)).toBe('y#2');
    const e: FlowEdge = { id: 'e', from: 'a', to: 'd', origin: 'marabou', provenance: [], layer: 'definition', transform: { op: 'plus', label: '· + "a"', opId: 'o' } };
    expect(elementTitle(e, byId)).toBe('a → y#2 (· + "a")');
  });
});

describe('call node kinds — the colour of a call-graph box', () => {
  const call = (over: Partial<CallNodePayload>, roles: FlowNode<CallNodePayload>['roles'] = []): FlowNode<CallNodePayload> => ({
    id: 'c',
    layer: 'call',
    origin: 'jelly',
    provenance: [],
    roles,
    payload: { index: 0, key: 'k', inApp: true, identity: { package: '<app>', file: 'src/App.tsx', line: 12, functionKey: 'k' } as CallNodePayload['identity'], name: 'load', signature: 'load(cfg)', ...over },
  });

  it('target beats entry, both beat the app/dependency split, and the module top level is its own kind', () => {
    expect(callNodeKind(call({}, [{ kind: 'target' }, { kind: 'entry' }]))).toBe('target');
    expect(callNodeKind(call({}, [{ kind: 'entry' }]))).toBe('entry');
    expect(callNodeKind(call({}))).toBe('app');
    expect(callNodeKind(call({ inApp: false, identity: { package: 'axios', file: 'lib/core.js', line: 3, functionKey: 'x' } as CallNodePayload['identity'] }))).toBe('dependency');
    expect(callNodeKind(call({ name: '<module>' }))).toBe('module');
  });

  it('splits the box into where, the signature and a detail', () => {
    expect(callNodeParts(call({}))).toEqual({ where: 'App.tsx:12', title: 'load(cfg)', kind: 'app' });
    const dep = call({ inApp: false, identity: { package: 'axios', file: 'lib/core.js', line: 3, functionKey: 'x' } as CallNodePayload['identity'], span: { startLine: 3, startCol: 1, endLine: 9, endCol: 2 } });
    expect(callNodeParts(dep)).toEqual({ where: 'core.js:3', title: 'load(cfg)', detail: 'axios · L3:C1-L9:C2', kind: 'dependency' });
    expect(dependencyNodeParts({ index: 0, file: 'src/a.ts', package: '<app>', version: '', inApp: true, moduleNode: 'm' })).toEqual({ where: 'app', title: 'src/a.ts', kind: 'app' });
    expect(dependencyNodeParts({ index: 1, file: 'lib/x.js', package: 'axios', version: '1.2.3', inApp: false, moduleNode: 'm' })).toEqual({ where: 'axios@1.2.3', title: 'lib/x.js', kind: 'dependency' });
  });
});

describe('definition node parts — where, the datum, a detail, drawn apart', () => {
  it('splits the box into its parts and keeps the kind for the colour', () => {
    expect(definitionNodeParts({ kind: 'call-result', version: 1, versions: 1, site: { file: 'src/CommentTreeForm.jsx', startLine: 16, startCol: 5, endLine: 16, endCol: 27, text: 'setRaw(e.target.value)' } })).toEqual({
      where: 'CommentTreeForm.jsx:16',
      title: 'setRaw(e.target.value)',
      detail: 'call result',
      kind: 'call-result',
    });
    expect(definitionNodeParts({ kind: 'binding', name: 'y', version: 2, versions: 2, site: { file: 'a.ts', startLine: 4, startCol: 1, endLine: 4, endCol: 2 } })).toEqual({ where: 'a.ts:4', title: 'y#2', kind: 'binding' });
  });
});

describe('transformation edge spans — the operand, read at the operation', () => {
  const def = (kind: DefinitionNodePayload['kind'], name: string | undefined, line: number, startCol: number, endCol: number, file = 'a.js'): DefinitionNodePayload => ({
    kind,
    ...(name ? { name } : {}),
    version: 1,
    versions: 1,
    site: { file, startLine: line, startCol, endLine: line, endCol },
  });
  const edge = (site: { startLine: number; startCol: number; endLine: number; endCol: number; file?: string } | undefined): FlowEdge => ({
    from: 'a',
    to: 'b',
    origin: 'marabou',
    provenance: [],
    layer: 'definition',
    transform: { op: 'call', label: 'f(·)', opId: 'op', ...(site ? { site: { file: 'a.js', text: 'f(x)', ...site } } : {}) },
  });

  it('a named operand is looked up by name inside the operation, with its definition as the second mark', () => {
    // const parsed = JSON.parse(raw);  — raw declared on line 2
    const raw = def('binding', 'raw', 2, 9, 12);
    const parsed = def('binding', 'parsed', 5, 11, 17);
    expect(transformEdgeSpan(edge({ startLine: 5, startCol: 20, endLine: 5, endCol: 35 }), raw, parsed)).toEqual({
      line: 5,
      col: 20,
      endLine: 5,
      endCol: 35,
      name: 'raw',
      also: { line: 2, col: 9, name: 'raw' },
    });
  });

  it('skips the identifier the statement defines, so `y = y + "a"` marks the right-hand y', () => {
    const y1 = def('binding', 'y', 3, 5, 6);
    const y2 = def('binding', 'y', 4, 1, 2);
    const s = transformEdgeSpan(edge({ startLine: 4, startCol: 1, endLine: 4, endCol: 12 }), y1, y2)!;
    expect(s.name).toBe('y');
    expect(s.col).toBe(2); // after the defined `y`
    expect(s.also).toEqual({ line: 3, col: 5, name: 'y' });
  });

  it('an unnamed operand inside the operation marks its own span; otherwise the operation', () => {
    const callResult = def('call-result', undefined, 6, 21, 40);
    const out = transformEdgeSpan(edge({ startLine: 6, startCol: 11, endLine: 6, endCol: 41 }), callResult, def('binding', 'error', 6, 13, 18));
    expect(out).toEqual({ line: 6, col: 21, endLine: 6, endCol: 40 });
    const far = transformEdgeSpan(edge({ startLine: 6, startCol: 11, endLine: 6, endCol: 41 }), def('expression', undefined, 1, 1, 9), undefined);
    expect(far).toEqual({ line: 6, col: 11, endLine: 6, endCol: 41 });
  });

  it('an edge without a site marks nothing', () => {
    expect(transformEdgeSpan(edge(undefined), def('binding', 'x', 1, 1, 2), undefined)).toBeUndefined();
  });
});

describe('transformation edge labels', () => {
  it('leads with the step number and the operation as written', () => {
    const e = defEdge('a', 'b', { op: 'plus', label: '· + "a"', seq: 2, role: 'left', site: { file: 'a.ts', startLine: 3, startCol: 11, endLine: 3, endCol: 18 } });
    expect(transformEdgeLabel(e)).toEqual({ call: '#2 · + "a"', where: 'left · L3:C11' });
  });

  it('says when the edge is one of several reaching definitions', () => {
    const e = defEdge('a', 'b', { op: 'call', label: 'sink(·)', seq: 3, merged: true });
    expect(transformEdgeLabel(e)!.where).toContain('one of several reaching definitions');
  });

  it('has no label for an edge of another layer', () => {
    expect(transformEdgeLabel(edge('a', 'b', 'jelly', JELLY_T))).toBeUndefined();
  });
});

describe('ordered layout', () => {
  it('places each definition in the column of the step that defines it', () => {
    const nodes = [
      defNode('x', { kind: 'binding', name: 'x' }, true),
      defNode('y1', { kind: 'binding', name: 'y', version: 1, versions: 2 }, true),
      defNode('y2', { kind: 'binding', name: 'y', version: 2, versions: 2 }, true),
      defNode('s', { kind: 'sink-arg' }, true),
    ];
    const edges = [
      defEdge('x', 'y1', { op: 'assign', label: '=', seq: 1, opId: 'o1' }),
      defEdge('y1', 'y2', { op: 'plus', label: '· + "a"', seq: 2, opId: 'o2' }),
      defEdge('y2', 's', { op: 'call', label: 'sink(·)', seq: 3, opId: 'o3' }),
    ];
    const pos = orderedLayout(nodes, edges, 100, 10);
    expect([pos.get('x')!.x, pos.get('y1')!.x, pos.get('y2')!.x, pos.get('s')!.x]).toEqual([0, 100, 200, 300]);
  });

  it('puts a sibling operand beside the step it feeds, and history after what it reads', () => {
    const nodes = [
      defNode('x', { kind: 'binding', name: 'x' }, true),
      defNode('y', { kind: 'binding', name: 'y' }),
      defNode('z', { kind: 'binding', name: 'z' }, true),
      defNode('other', { kind: 'binding', name: 'other' }),
    ];
    const edges = [
      defEdge('x', 'z', { op: 'plus', label: '· + y', seq: 1, opId: 'o1', role: 'left' }),
      defEdge('y', 'z', { op: 'plus', label: 'x + ·', seq: 1, opId: 'o1', role: 'right' }),
      defEdge('z', 'other', { op: 'member', label: '·.length', opId: 'o2' }),
    ];
    const pos = orderedLayout(nodes, edges, 100, 10);
    expect(pos.get('y')!.x).toBe(pos.get('x')!.x); // same column as the other operand
    expect(pos.get('other')!.x).toBe(pos.get('z')!.x + 100); // after what it reads
    // Within a column, the on-path node comes first.
    expect(pos.get('x')!.y).toBeLessThan(pos.get('y')!.y);
  });
});

describe('focusTrace', () => {
  const nodes = [defNode('a', { kind: 'binding', name: 'a' }, true), defNode('b', { kind: 'binding', name: 'b' }, true), defNode('h', { kind: 'binding', name: 'h' })];
  const edges = [defEdge('a', 'b', { op: 'assign', label: '=', seq: 1 }), defEdge('b', 'h', { op: 'member', label: '·.x' })];

  it('keeps this finding’s nodes and the edges between them', () => {
    const r = focusTrace(nodes, edges, new Set(['a', 'b']), new Set([edges[0]!.id]));
    expect(r.nodes.map((n) => n.id)).toEqual(['a', 'b']);
    expect(r.edges.map((e) => e.id)).toEqual([edges[0]!.id]);
  });

  it('falls back to every trace in the run when the finding has no selection', () => {
    const r = focusTrace(nodes, edges, new Set(), new Set());
    expect(r.nodes.map((n) => n.id)).toEqual(['a', 'b']);
    expect(r.edges).toHaveLength(1);
  });
});

describe('emptyLayerReason — definition layer', () => {
  const base = { version: 1, idScope: { epoch: 'e' }, techniques: {}, stats: { jellyNodes: 0, jellyEdges: 0, marabouNodes: 0, marabouEdges: 0, byTechnique: {} } } as const;
  it('explains an analysis that predates the layer', () => {
    expect(emptyLayerReason({ ...base } as EnrichedFlowGraph, 'definition')).toMatch(/predates/);
  });
  it('distinguishes "no input reached a sink"', () => {
    const g = { ...base, definition: { kind: 'definition', nodes: [], edges: [], traces: [], budget: { nodeCap: 0, edgeCap: 0, hops: 0, truncated: false, omitted: { capped: 0, unlocated: 0, danglingEdges: 0, cappedEdges: 0 } }, omittedReason: 'no-taint-run' } } as unknown as EnrichedFlowGraph;
    expect(emptyLayerReason(g, 'definition')).toMatch(/No user input reached/);
  });
});

describe('applyTraceSteps — the displayed trace numbers the edges', () => {
  const edges = [
    defEdge('x', 'y', { op: 'assign', label: '=', opId: 'o1', seq: 7 }), // a stale in-place number
    defEdge('y', 'z', { op: 'plus', label: '· + "a"', opId: 'o2' }),
    defEdge('q', 'z', { op: 'plus', label: 'y + ·', opId: 'o2' }),
  ];
  it('projects the trace steps onto copies and strips numbers the trace does not give', () => {
    const out = applyTraceSteps(edges, { [edges[1]!.id]: 2, [edges[2]!.id]: 2 });
    expect(out.map((e) => e.transform!.seq)).toEqual([undefined, 2, 2]);
    expect(out[0]!.transform).not.toHaveProperty('seq');
    // Copies: the shared edge objects are never mutated.
    expect(edges[0]!.transform!.seq).toBe(7);
    expect(edges[1]!.transform!.seq).toBeUndefined();
    expect(out[1]).not.toBe(edges[1]);
    expect(out[1]!.id).toBe(edges[1]!.id);
  });
  it('without steps (a graph persisted before) returns the edges as they are', () => {
    expect(applyTraceSteps(edges)).toBe(edges);
    expect(applyTraceSteps(edges)[0]!.transform!.seq).toBe(7);
  });
  it('feeds the layout and the label through the same field', () => {
    const out = applyTraceSteps(edges, { [edges[0]!.id]: 1, [edges[1]!.id]: 2, [edges[2]!.id]: 2 });
    expect(transformEdgeLabel(out[1]!)!.call).toBe('#2 · + "a"');
    const nodes = ['x', 'y', 'z', 'q'].map((id) => defNode(id, { kind: 'binding', name: id }));
    const pos = orderedLayout(nodes, out);
    expect(pos.get('x')!.x).toBeLessThan(pos.get('y')!.x);
    expect(pos.get('y')!.x).toBeLessThan(pos.get('z')!.x);
  });
});
