/**
 * The VALUE layer of the enriched flow graph.
 *
 * A bounded subgraph of the solved value flow around the chains that actually
 * reached a vulnerable sink, in which every edge says whether Jelly's fixpoint
 * produced it (a `subset` constraint) or a Marabou bridge stands in for a
 * construct Jelly's native models do not propagate.
 *
 * SEEDS ARE THE REACHED CHAINS, not the BFS frontier and not the source hits.
 * The frontier is the entire forward closure of every source — tens of thousands
 * of variables on a real app. The source hits are mostly sources that reach
 * nothing. The chains are precisely the evidence the finding rests on, which is
 * what a reader came to inspect.
 *
 * PRESENTATION ONLY: this reads the graph after the taint BFS has finished and
 * writes nothing back.
 */
import { toReportPath } from '../../util/report-paths.js';
import type {
  FlowBudget,
  FlowEdge,
  FlowNode,
  FlowProvenance,
  NodeRole,
  TechniqueDescriptor,
  TechniqueId,
  ValueFlowLayer,
  ValueNodePayload,
} from '../../core/flow-graph.js';
import { originOf } from '../../core/flow-graph.js';
import { shortRepr, type FlowGraph } from './engine.js';
import { BRIDGE_FAMILY, type BridgeTechnique } from './types.js';

export const VF_JELLY_TECHNIQUE: TechniqueId = 'vf.jelly.subset';

export const VF_JELLY_DESCRIPTOR: TechniqueDescriptor = {
  id: VF_JELLY_TECHNIQUE,
  origin: 'jelly',
  epistemics: 'observed',
  label: 'Value flow solved by Jelly',
};

/**
 * What each bridge construct stands in for, in prose a reader can check against
 * the code. These are the "limitation" half of the explanation: what Jelly's
 * model does NOT do, and therefore why an edge had to be asserted.
 */
const BRIDGE_RATIONALE: Record<BridgeTechnique, string> = {
  'passthrough-chain':
    'Jelly does not model String/Array methods like trim/split/map, so the result of ' +
    'the call carries none of the receiver’s taint. The receiver chain is walked down ' +
    'to its base value and bridged to the outermost result.',
  'global-transparent':
    'A global builtin (decodeURIComponent/String/parseInt/atob/…) returns a fresh, ' +
    'unmodelled value in Jelly, so the argument’s taint is bridged to the call result.',
  'member-transparent':
    'JSON.parse/stringify and Object.values/entries/fromEntries return values Jelly does ' +
    'not relate to their input, so the argument is bridged to the result.',
  'string-concat-method':
    'String.prototype.concat is unmodelled, so the receiver and every argument are bridged ' +
    'to the result.',
  'searchparams-get':
    'URLSearchParams.get/getAll return values Jelly does not relate to the params object, ' +
    'so the receiver’s taint is bridged to the result.',
  'url-ctor':
    'new URL(x) / new URLSearchParams(x) parse their argument into an object Jelly models ' +
    'as unrelated, so the argument is bridged to the constructed object.',
  'dom-node-factory':
    'doc.createComment(x) / createTextNode(x) / createElement(x) build a DOM node from their ' +
    'argument; Jelly has no DOM model, so the argument is bridged to the created node (which ' +
    'appendChild/setAttribute then store into the document, see element-to-container).',
  'storage-key':
    'localStorage / sessionStorage hand back the string stored under a key. A setItem and a ' +
    'getItem with the same literal key in the same store are bridged, value to read; Jelly has ' +
    'no model of the store. Computed keys are not matched.',
  'dom-content-read':
    'childNodes/firstChild/innerHTML/textContent/… read off a tainted DOM node yield the ' +
    'content written into it, which Jelly’s model does not connect, so the read is bridged ' +
    'from the node.',
  'array-callback-result':
    'arr.map/flatMap/reduce(cb) build their result from what cb RETURNS, which Jelly does not ' +
    'model for an unmodelled method, so the callback’s return expressions are bridged into the ' +
    'call result.',
  destructure:
    'A destructuring declarator copies part of its initialiser into each binding; Jelly ' +
    'destructures only from array/object tokens, which a bridged value (a string method’s ' +
    'result) does not have, so the leaves are bridged from the initialiser.',
  'parse-result-member':
    'JSON.parse(s) returns a fresh object Jelly has no token for, so a property read or a ' +
    'destructured field of the parse result is bridged from the result: a parsed document is ' +
    'user data in every field.',
  'new-instance':
    'new X(x) stores its argument in the fields the constructor writes, which Jelly models as ' +
    'properties of the object, not as the instance variable a sink receives; the arguments are ' +
    'bridged to the constructed instance (coarse: the object is tainted whichever field holds it).',
  'for-of-element':
    'for (const x of xs) binds x to an element of xs through the iterator protocol, which yields ' +
    'nothing for a collection Jelly has no tokens for (a fetched array), so the iterated value is ' +
    'bridged to the loop variable.',
  'array-callback-element':
    'arr.map/forEach/filter/find/some/every/flatMap(cb) and reduce(cb) call cb with the ' +
    'array’s elements, which Jelly does not model, so the receiver’s taint is bridged to the ' +
    'callback’s element parameter.',
  'url-searchparams-prop':
    'Reading url.searchParams yields a query object Jelly does not relate to the URL it ' +
    'came from, so the URL’s taint is bridged to it.',
  'template-literal':
    'A template literal’s result has no constraint variable relating it to its ' +
    'interpolations, so each interpolated expression is bridged to the template result.',
  'plus-concat':
    'The result of `a + b` has no Jelly variable, so the operands are bridged to whatever ' +
    'consumes the concatenation (the binding or assignment target).',
  'plus-assign':
    'The right-hand operands of `x += a` are bridged to `x`, which Jelly does not relate ' +
    'to them.',
  spread:
    'Spread is bridged coarsely from the spread source to the container. Jelly models ARRAY ' +
    'spread at element level and object spread only under --obj-spread, so this edge is an ' +
    'over-approximation rather than a gap.',
  'element-to-container':
    'A tainted ELEMENT taints the array VARIABLE. Jelly models the element write as a property ' +
    'of the array object, so reading it back out works — but no edge joins the element to the ' +
    'VARIABLE, which is what a sink taking the whole array observes.',
  'property-to-object':
    'A tainted PROPERTY VALUE taints the object VARIABLE — the same gap as the array case, for ' +
    'the shape real code uses: a config object built by the caller and handed whole to an HTTP ' +
    'client (api.request(config)).',
  'property-assign-to-object':
    'An assignment INTO a property (o.p = x) taints the object variable. Jelly writes the value ' +
    'into an ObjectPropertyVar that no variable-to-variable edge reaches, so a config object ' +
    'built incrementally rather than as a literal stayed clean.',
  'computed-read':
    'A computed property read x[k] with a non-literal key inherits the object’s taint. Jelly ' +
    'cannot name the property being read, so it records no edge from the object to the result ' +
    'and the flow stops at the base — which is exactly the prototype-pollution gadget shape ' +
    '(for (const k in src) dst[k] = src[k]).',
  'param-mutation':
    'A function that writes into a parameter (function merge(target, source) { target[k] = ' +
    'source[k] }) mutates the caller’s object, but value flow only runs argument -> parameter, ' +
    'so the caller’s variable stayed clean even though at runtime it now holds attacker data.',
  'react-state':
    'A useState setter call setX(v) makes the state binding x hold v, which Jelly models ' +
    'through the hook’s internals rather than as a direct flow.',
  'react-state-init':
    'useState(v) — or a lazy initializer useState(() => v) — makes the state binding hold v ' +
    'from the first render; React stores and returns it, so no flow connects the two.',
  'react-prop':
    'A props object handed to createElement/jsx (compiled JSX, or a lazily loaded component) ' +
    'becomes the component’s parameter inside React, which is not analysed; each prop is ' +
    'bridged, by name, to where the component reads it.',
  'promise-resolve':
    'Jelly fulfils a promise with a non-promise value token-wise, recording the points-to ' +
    'set but NO subset edge, so the walk stops at the last variable before the promise. ' +
    'The value is bridged into the promise’s fulfilled values.',
  'promise-then-return':
    'A .then callback’s plain return value fulfils the promise .then itself allocates, ' +
    'again token-wise and with no subset edge, so the continuation is reconnected by bridge.',
  'promise-file-reader':
    'file.arrayBuffer()/.text() returns a promise whose fulfilled value IS the file content; ' +
    'Jelly does not carry the File receiver’s taint into that value, so it is bridged in.',
  'library-transform':
    'A spec\u2019d library\u2019s own transform (forge.util.decode64(x)) only re-encodes its argument, so the result carries the argument\u2019s taint on the way to that library\u2019s vulnerable sink.',
  'event-emitter':
    'emitter.emit(name, v) and emitter.on(name, p => \u2026) are connected only at runtime by the event name \u2014 there is no static call edge \u2014 so the emitted value is bridged to the matching listener parameter (by position, and by key for an object payload).',
};

export function bridgeDescriptor(t: BridgeTechnique): TechniqueDescriptor {
  return {
    id: `vf.marabou.${t}`,
    origin: 'marabou',
    epistemics: 'modeled',
    label: t.replace(/-/g, ' '),
    guarantee: BRIDGE_RATIONALE[t],
  };
}

export interface ValueLayerOptions {
  hops?: number;
  maxNodes?: number;
  maxEdges?: number;
  backend?: string;
  /** Sinks, so the reached endpoints can be labelled with what they are. */
  sinkVars?: { index: number; origin: string; label: string; meta?: Record<string, string> }[];
  /** Sources, likewise. */
  sourceVars?: { index: number; taxonomy: string; label: string }[];
}

/**
 * Build the value layer from the chains that reached a sink.
 *
 * `chains` are representative-variable indices, source-first, exactly as the
 * taint path was reconstructed.
 */
export function buildValueLayer(
  graph: FlowGraph,
  chains: number[][],
  projectPath: string,
  techniques: Record<TechniqueId, TechniqueDescriptor>,
  opts: ValueLayerOptions = {},
): ValueFlowLayer {
  const hops = opts.hops ?? 1;
  const maxNodes = opts.maxNodes ?? 120;
  const maxEdges = opts.maxEdges ?? 400;

  const pathNodes = new Set<number>();
  for (const chain of chains) for (const idx of chain) pathNodes.add(idx);

  // Nothing reached a sink: an empty layer WITH A REASON, so the page can say
  // why rather than render a blank canvas that looks like a failure.
  if (pathNodes.size === 0) return emptyLayer(hops, maxNodes, opts.backend);

  // Index every representative variable once, and build the reverse edge index
  // the neighbourhood expansion needs — `FlowGraph` only carries forward edges.
  const byIndex = new Map<number, any>();
  for (const v of graph.allVars) byIndex.set(graph.rep(v).index, graph.rep(v));
  const reverse = new Map<number, number[]>();
  for (const [from, tos] of graph.fwd) {
    for (const to of tos) {
      const list = reverse.get(to.index);
      if (list) list.push(from);
      else reverse.set(to.index, [from]);
    }
  }

  // --- bounded neighbourhood, PREFERRING located variables -------------------
  // Unlocated variables dominate any unbounded expansion (measured: 542 on one
  // fixture), and they are unopenable context. Taking them last keeps the budget
  // spent on nodes a reader can actually act on.
  const include = new Set<number>(pathNodes);
  let frontier = [...pathNodes];
  let unlocatedSkipped = 0;
  for (let h = 0; h < hops && include.size < maxNodes; h++) {
    const located: number[] = [];
    const unlocated: number[] = [];
    for (const n of frontier) {
      const outs = [...(graph.fwd.get(n) ?? [])].map((v: any) => v.index as number);
      for (const m of [...outs, ...(reverse.get(n) ?? [])]) {
        if (include.has(m) || located.includes(m) || unlocated.includes(m)) continue;
        (locOf(graph, byIndex.get(m)) ? located : unlocated).push(m);
      }
    }
    for (const m of located) {
      if (include.size >= maxNodes) break;
      include.add(m);
    }
    for (const m of unlocated) {
      if (include.size >= maxNodes) {
        unlocatedSkipped++;
        continue;
      }
      include.add(m);
    }
    frontier = [...located, ...unlocated].filter((m) => include.has(m));
  }

  const beforeCap = include.size;
  const kept = new Set([...include].slice(0, maxNodes));
  for (const p of pathNodes) kept.add(p); // evidence is never dropped

  const sinkByIndex = new Map((opts.sinkVars ?? []).map((s) => [s.index, s]));
  const sourceByIndex = new Map((opts.sourceVars ?? []).map((s) => [s.index, s]));

  techniques[VF_JELLY_TECHNIQUE] = VF_JELLY_DESCRIPTOR;

  const nodes: FlowNode<ValueNodePayload>[] = [];
  for (const idx of kept) {
    const v = byIndex.get(idx);
    const loc = locOf(graph, v);
    const roles: NodeRole[] = [];
    if (pathNodes.has(idx)) roles.push({ kind: 'on-path' });
    const src = sourceByIndex.get(idx);
    if (src) roles.push({ kind: 'source', taxonomy: src.taxonomy, label: src.label });
    const snk = sinkByIndex.get(idx);
    if (snk) {
      roles.push({
        kind: 'sink',
        origin: snk.origin,
        label: snk.label,
        ...(snk.meta ? { meta: snk.meta } : {}),
      });
      // A sink anchored by anything other than Jelly's own pattern match is a
      // node Marabou put in play — the one case where a NODE, not just an edge,
      // is the enrichment.
      if (snk.origin !== 'spec-match') {
        const id = `sink.marabou.${snk.origin}`;
        techniques[id] = {
          id,
          origin: 'marabou',
          epistemics: 'modeled',
          label: snk.origin.replace(/-/g, ' '),
        };
      }
    }
    const marabouSink = snk && snk.origin !== 'spec-match';
    const outs = [...(graph.fwd.get(idx) ?? [])].map((n: any) => n.index as number);
    nodes.push({
      id: `v:${idx}`,
      layer: 'value',
      origin: marabouSink ? 'marabou' : 'jelly',
      provenance: marabouSink
        ? [{ origin: 'marabou', technique: `sink.marabou.${snk!.origin}`, producer: 'taint/engine.ts' }]
        : [{ origin: 'jelly', technique: VF_JELLY_TECHNIQUE }],
      roles,
      payload: {
        index: idx,
        label: labelOf(graph, v, loc),
        ...(loc ? { loc: { file: rel(loc.file, projectPath), line: loc.line, col: loc.col } } : {}),
        ...(loc ? {} : { repr: reprOfVar(v) }),
        openable: !!loc,
      },
      expandable: [...outs, ...(reverse.get(idx) ?? [])].some((n) => !kept.has(n)),
    });
  }

  // --- edges ----------------------------------------------------------------
  const onPathEdges = new Set<string>();
  for (const chain of chains) {
    for (let i = 1; i < chain.length; i++) onPathEdges.add(`${chain[i - 1]}->${chain[i]}`);
  }

  const all: FlowEdge[] = [];
  let danglingEdges = 0;
  for (const from of kept) {
    for (const toVar of graph.fwd.get(from) ?? []) {
      const to = (toVar as any).index as number;
      if (!kept.has(to)) {
        danglingEdges++;
        continue;
      }
      const key = `${from}->${to}`;
      const claims = graph.bridgeKind.get(key) ?? [];
      const provenance: FlowProvenance[] = [];
      // Jelly solved this edge unless the only reason it exists is a bridge.
      const observed = claims.length === 0 || claims.some((c) => c.corroborated);
      if (observed) provenance.push({ origin: 'jelly', technique: VF_JELLY_TECHNIQUE });
      for (const c of claims) {
        const d = bridgeDescriptor(c.technique);
        techniques[d.id] = d;
        provenance.push({
          origin: 'marabou',
          technique: d.id,
          producer: 'taint/engine.ts#addBridgeEdge',
          ...(c.corroborated ? { corroborated: true } : {}),
        });
      }
      all.push({
        id: `v:${from}->v:${to}`,
        from: `v:${from}`,
        to: `v:${to}`,
        layer: 'value',
        origin: originOf(provenance),
        provenance,
        ...(onPathEdges.has(key) ? { onPath: true } : {}),
      });
    }
  }

  // Same priority as the call layer: the reached chain first, then the bridges
  // that explain it, then the rest of the observed flow.
  const rank = (e: FlowEdge): number => (e.onPath ? 0 : e.origin === 'marabou' ? 1 : 2);
  all.sort((a, b) => rank(a) - rank(b));
  const edges = all.slice(0, maxEdges);
  const cappedEdges = all.length - edges.length;

  const budget: FlowBudget = {
    nodeCap: maxNodes,
    edgeCap: maxEdges,
    hops,
    truncated: beforeCap > maxNodes || unlocatedSkipped > 0 || cappedEdges > 0,
    omitted: {
      capped: Math.max(0, beforeCap - kept.size),
      unlocated: unlocatedSkipped,
      danglingEdges,
      cappedEdges,
    },
  };

  return {
    kind: 'value',
    nodes,
    edges,
    budget,
    ...(opts.backend ? { backend: opts.backend } : {}),
  };
}

/**
 * Carry each path hop's rendered call (`setRawConfig(e.target.value)`) onto the
 * value node at the same location. A located variable's only other label is its
 * AST node type, and `CallExpression` on a box tells the reader nothing about
 * which call it is — the hops already resolved the text from source, so the
 * graph joins it rather than resolving it a second time. Keyed by file:line:col,
 * which is exactly how a hop and a node name the same variable.
 */
export function attachHopCalls(
  layer: ValueFlowLayer,
  hops: Iterable<{ file: string; line: number; col: number; call?: string; callLine?: number; callCol?: number }>,
): void {
  const byLoc = new Map<string, { call: string; callLine?: number; callCol?: number }>();
  for (const h of hops) {
    if (!h.call) continue;
    const key = `${h.file}:${h.line}:${h.col}`;
    if (!byLoc.has(key)) byLoc.set(key, { call: h.call, ...(h.callLine != null ? { callLine: h.callLine } : {}), ...(h.callCol != null ? { callCol: h.callCol } : {}) });
  }
  if (byLoc.size === 0) return;
  for (const n of layer.nodes) {
    const loc = n.payload.loc;
    if (!loc || n.payload.call) continue;
    const hit = byLoc.get(`${loc.file}:${loc.line}:${loc.col}`);
    if (hit) Object.assign(n.payload, hit);
  }
}

function emptyLayer(hops: number, maxNodes: number, backend?: string) {
  return {
    kind: 'value' as const,
    nodes: [],
    edges: [],
    budget: {
      nodeCap: maxNodes,
      edgeCap: 0,
      hops,
      truncated: false,
      omitted: { capped: 0, unlocated: 0, danglingEdges: 0, cappedEdges: 0 },
    },
    ...(backend ? { backend } : {}),
    omittedReason: 'no-taint-run' as const,
  };
}

// --- small helpers over the FlowGraph's opaque variables --------------------

function locOf(graph: FlowGraph, v: any): { file: string; line: number; col: number } | undefined {
  if (!v) return undefined;
  const l = graph.locCache.get(v);
  return l ? { file: l.file, line: l.line, col: l.col } : undefined;
}

function reprOfVar(v: any): string | undefined {
  const r = typeof v?.repr === 'string' ? v.repr : undefined;
  return r ? shortRepr(r) : undefined;
}

function labelOf(graph: FlowGraph, v: any, loc: ReturnType<typeof locOf>): string {
  const l = v ? graph.locCache.get(v) : undefined;
  if (l?.name) return `'${l.name}'`;
  if (l?.type) return l.type;
  return reprOfVar(v) ?? (loc ? 'value' : 'value');
}

function rel(abs: string, projectPath: string): string {
  return toReportPath(abs, projectPath);
}
