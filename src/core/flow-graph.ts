/**
 * Provenance vocabulary for the ENRICHED FLOW GRAPH.
 *
 * Marabou answers reachability over two graphs it does not fully own: Jelly
 * builds a call graph and a value-flow graph, and Marabou ADDS relations to both
 * — synthetic call edges for framework-mediated invocation (`framework/`), and
 * synthetic value-flow edges ("bridges") for constructs Jelly's native models do
 * not propagate (`taint/engine.ts`).
 *
 * Those additions decide verdicts and then disappear: the call-graph side is
 * collapsed to a `Set` of edge keys, and the value-flow side to a three-value
 * enum covering eleven distinct producers. This module is the vocabulary that
 * carries them intact instead, so a reader can ask of any relation: did Jelly
 * OBSERVE this in the JavaScript, or does a Marabou contract ASSERT it — and on
 * what stated grounds?
 *
 * LAYERING: this lives in `core/` because it rides on the report, which both the
 * CLI and the server consume. It therefore may not import from a stage — the
 * registry's `InvocationTrigger` is carried as its `kind` string rather than as
 * the union type itself.
 */

import type { FunctionIdentity } from './function-identity.js';

/**
 * Who put a graph element there.
 *
 * `jelly` — the analysis observed it (a `fun2fun` edge, a `subset` constraint).
 * `marabou` — a Marabou model asserts it; Jelly's graph does not contain it.
 *
 * On an element with several justifications this is DERIVED, not stored twice:
 * if any justification is `jelly`, the element is `jelly`. An edge Jelly saw for
 * itself is not a modelled edge, however many models also happen to justify it.
 */
export type FlowOrigin = 'jelly' | 'marabou';

/**
 * Stable, namespaced id for the technique responsible for a relation.
 *
 * Opaque to consumers. Derived from the code that produces the relation — never
 * invented, and never a display string (labels get reworded; keys must not).
 *
 *   cg.jelly.fun2fun                      the call graph Jelly solved
 *   cg.marabou.fw:<framework>:<trigger>…  one per `FrameworkInvocation`
 *   vf.jelly.subset                       the value flow Jelly solved
 *   vf.marabou.<construct>                one per bridge-emitting construct
 *   sink.spec.match                       a sink Jelly's pattern matcher found
 *   sink.marabou.<kind>                   a sink only a Marabou model anchors
 */
export type TechniqueId = string;

/**
 * Whether a technique reports something SEEN or something ASSERTED.
 *
 * This is the distinction the whole feature exists to make legible, and it is
 * not the same as `FlowOrigin`: origin says who added the element, epistemics
 * says what kind of claim it is. They agree today, and keeping them separate is
 * what lets a future Jelly-side model (approximate interpretation, say) be
 * `origin: 'jelly'` and `epistemics: 'modeled'` without redefining either.
 */
export type Epistemics = 'observed' | 'modeled';

/** How a Marabou element's endpoint was matched to the element Jelly already had. */
export type Correspondence =
  /** The span matched a Jelly function exactly — the strong case. */
  | { by: 'exact-span'; file: string }
  /** No exact hit; the smallest Jelly span CONTAINING this one was taken. */
  | { by: 'containment'; file: string; enclosingSpan: string }
  /**
   * Resolved by identifier name. `ambiguous` when the name was matched across a
   * file BASENAME (`findVarByName` keys on the basename, so two `index.ts` can
   * cross-resolve) — a pre-existing precision hazard this makes visible.
   */
  | { by: 'identifier-name'; name: string; file: string; ambiguous?: boolean }
  /**
   * Resolved to the nearest variable on the line. A non-zero `colDelta` is
   * exactly where a reviewer should be suspicious.
   */
  | { by: 'nearest-column'; file: string; line: number; colDelta: number }
  /** Matched on an allocation site's exact source span (the promise bridges). */
  | { by: 'allocation-span'; span: string };

/**
 * ONE justification for one graph element.
 *
 * An element carries an ARRAY of these, because a relation is routinely
 * justified more than once and today every justification after the first is
 * discarded silently:
 *
 *  - `addBridgeEdge` records its kind only inside `if (!bucket.has(dst))`, so a
 *    pair requested by both a template literal and a `+` concat keeps one;
 *  - the framework loop can resolve several registry models onto the same
 *    (caller, callee) — `entry-default-export` and a `registerComponent`
 *    `call-arg` both connect module scope to the root component.
 *
 * Discarding those makes "why does this edge exist?" answerable only in part,
 * which is the question this graph is for.
 */
export interface FlowProvenance {
  origin: FlowOrigin;
  technique: TechniqueId;
  /**
   * Where the responsible code ran, e.g. `analysis/callgraph.ts#ctor`. Exists so
   * a reviewer can find the producer without grepping a human label.
   */
  producer?: string;
  correspondence?: Correspondence;
  /**
   * The element ALSO exists with `origin: 'jelly'` — Marabou re-derived a
   * relation Jelly independently observed.
   *
   * This is not a curiosity. `CallGraphModel`'s constructor guards the `adj`
   * push with `!list.includes(to)` but adds to `syntheticEdges`
   * UNCONDITIONALLY, so an edge already present in `fun2fun` is reported by
   * `pathUsesFrameworkEdge` as framework-mediated — downgrading the evidence
   * prose for a path that was in fact traced end to end in JavaScript.
   * Recording corroboration is what lets that be told apart.
   */
  corroborated?: boolean;
}

/**
 * What a technique IS — the dictionary entry, held once per document rather than
 * inlined on every element (53 framework models across a graph would otherwise
 * repeat their prose on every edge).
 */
export interface TechniqueDescriptor {
  id: TechniqueId;
  origin: FlowOrigin;
  epistemics: Epistemics;
  /** Short human label. Prose — safe to reword, NEVER used as a key. */
  label: string;
  /**
   * The documented guarantee, VERBATIM.
   *
   * For a framework edge this is `FrameworkInvocation.guarantee`: a citation
   * with its documentation URL, required on every model by test. It is the most
   * valuable thing this feature surfaces, and the thing currently discarded at
   * the `FrameworkCallEdge` boundary. A reviewer checks the claim rather than
   * trusting it.
   */
  guarantee?: string;
  /** Framework that owns the guarantee (call-graph techniques). */
  framework?: string;
  /** `InvocationTrigger['kind']`, carried as a string — `core/` imports no stage. */
  trigger?: string;
}

/**
 * Fold several justifications into the element's origin.
 *
 * Any observation beats every assertion: an edge Jelly saw for itself is not a
 * modelled edge, however many models also justify it.
 */
export function originOf(provenance: readonly FlowProvenance[]): FlowOrigin {
  return provenance.some((p) => p.origin === 'jelly') ? 'jelly' : 'marabou';
}

// ---------------------------------------------------------------------------
// The graph itself
// ---------------------------------------------------------------------------

/**
 * Which of the two graphs an element belongs to.
 *
 * They are NOT merged, and that is Jelly's own position on its two artifacts: a
 * call edge relates a caller to a callee, a value-flow edge relates a variable
 * to a variable. A call induces value flow, but the relations are not
 * interchangeable. What links the layers for a reader is `file:line` — "open
 * this in the code viewer" — never graph identity.
 *
 * `definition` is the fourth: the value layer re-read from the program text,
 * one node per DEFINITION and one labelled edge per operation, in order. It is
 * derived from the AST along the taint traces and shares no ids with `value`.
 */
export type FlowLayerKind = 'call' | 'value' | 'dependency' | 'definition';

/**
 * A node id, namespaced by layer: `c:<functionIndex>`, `v:<variableIndex>`,
 * `d:<fileIndex>` or `def:<fileIndex>:<offset>#<version>`.
 *
 * A STRING deliberately. Both underlying spaces are small integers, so a numeric
 * id would let a function index and a constraint-var index join silently and
 * produce a plausible, wrong edge.
 */
export type FlowNodeId = string;

/** Call layer: a function. */
export interface CallNodePayload {
  /** Jelly function index — meaningful only within this document's `idScope`. */
  index: number;
  identity: FunctionIdentity;
  /** `functionKey(identity)` — the only key stable ACROSS runs. */
  key: string;
  /** App source rather than a dependency (`identity.package === '<app>'`). */
  inApp: boolean;
  /**
   * Readable name for the UI: the declared name, the binding/property holding
   * the function, or the construct passing it (`useEffect(…) callback`,
   * `<Button onPress>`); `<module>` for a file's top level. Absent when it
   * cannot be derived. PRESENTATION ONLY — never part of the identity (see
   * `analysis/function-names.ts`).
   */
  name?: string;
  /** Name + parameters without type annotations: `load(path, opts = {})`. */
  signature?: string;
  /**
   * The function's full extent in Jelly's coordinates (1-based lines AND
   * columns, end column one past the last character) — what the viewer marks.
   */
  span?: FlowSpan;
}

/** A source extent in Jelly's coordinates: 1-based lines and columns. */
export interface FlowSpan {
  startLine: number;
  startCol: number;
  endLine: number;
  endCol: number;
}

/** One place in the caller where an edge's call (or import) is written. */
export interface EdgeSite extends FlowSpan {
  /** The source text at that span — `load("a", cfg)`, `require('./x')`. */
  text?: string;
}

/**
 * Dependency layer: a FILE, the unit an import loads.
 *
 * Jelly records a module's top-level code as a function, and an import as a
 * call edge into it; this layer is where those edges are shown, so the call
 * layer is left with calls only.
 */
export interface DependencyNodePayload {
  /** Jelly file index — meaningful only within this document's `idScope`. */
  index: number;
  /** Path relative to the owning package root (the `FunctionIdentity.file` rule). */
  file: string;
  package: string;
  version: string;
  inApp: boolean;
  /** The call-layer id of this file's top-level function (`c:<index>`). */
  moduleNode: FlowNodeId;
}

/** Value layer: a constraint variable. */
export interface ValueNodePayload {
  /** Constraint-var index — meaningful only within this document's `idScope`. */
  index: number;
  label: string;
  /**
   * Absent when the variable has no source position at all — which is common
   * (measured: 542 such variables on one fixture). NEVER synthesised into a
   * `(unknown):-1` placeholder: the absence IS the signal.
   */
  loc?: { file: string; line: number; col: number };
  /** Jelly's own repr, compacted — the only distinguisher for unlocated vars. */
  repr?: string;
  /** Whether the code viewer can open this node. Persisted, not re-derived. */
  openable: boolean;
  /**
   * The enclosing call this value is submitted to, e.g. `handleUpload(caption)`,
   * and the line it sits on. Joined from the taint path's hops, which resolve
   * it from source (`attachEnclosingCalls`); absent on nodes off every path.
   */
  call?: string;
  callLine?: number;
  callCol?: number;
}

/**
 * Definition layer: ONE DEFINITION of a value — the point where it is bound.
 *
 * The value layer above is Jelly's view: one constraint variable per BINDING,
 * flow-insensitive, so `let y = x; y = y + "a"` is one box and the `+` is
 * nowhere. This layer is the program-text view a reader can follow: every
 * assignment is its own node (`y#1`, `y#2`, SSA-style), a parameter, a call's
 * result and a sink's argument are nodes too, and the EDGE between two of them
 * is the operation that turned one into the other (`TransformEdgeData`).
 *
 * Built from the AST along the taint traces by `taint/definition-graph.ts`.
 * PRESENTATION ONLY — it never feeds a verdict or the taint status.
 */
export interface DefinitionNodePayload {
  kind:
    | 'binding' // a declared variable, one node PER DEFINITION (declaration, each assignment)
    | 'param' // a function parameter
    | 'call-result' // the value a call/`new` evaluates to
    | 'expression' // an intermediate compound expression with no binding of its own
    | 'sink-arg' // the value as handed to the vulnerable call
    | 'unlocated'; // a Jelly variable with no source position (kept so a trace is never broken)
  /** Binding/parameter name; absent for expressions, call results and sink arguments. */
  name?: string;
  /** 1 = the declaration/parameter; 2.. = each later assignment, in source order. */
  version: number;
  /** How many definitions the binding has — the UI shows `y#2` only when > 1. */
  versions: number;
  /**
   * WHERE this definition is written: the target identifier's span (the
   * expression's own span for an expression). `text` is the defining construct
   * as written (`const y = x + "a"`), whitespace-collapsed and elided.
   */
  site: FlowSpan & { file: string; text?: string };
  /** Readable name of the enclosing function; absent at module level. */
  enclosingFunction?: string;
  /** A definition with no flowing operand: the constant as written (`"abc"`, `42`). */
  init?: string;
  /** Jelly's own repr, compacted — the only label an `unlocated` node has. */
  repr?: string;
  /** Jelly variable index this node was anchored on, when it was (valid within `idScope`). */
  varIndex?: number;
}

/** The operation a transformation edge stands for. */
export type TransformOp =
  | 'assign' // `y = x`, or a value handed to a call — a PASS-THROUGH: no transformation, the flow must still be drawn
  | 'plus' // `x + "a"`
  | 'plus-assign' // `y += x`
  | 'binary' // any other binary operator (`*`, `===`, …)
  | 'unary' // `-x`, `typeof x`, `!x`
  | 'template' // `` `${x}abc` ``
  | 'member' // `x.prop`
  | 'computed' // `x[k]`
  | 'call' // `f(x)` — x is an argument
  | 'method' // `x.trim()` — x is the receiver
  | 'new' // `new C(x)`
  | 'param' // PARAMETER BINDING: argument → parameter, across a call the analysis resolved
  | 'return' // `return x` → the call's result
  | 'await'
  | 'spread' // `{...x}` / `[...x]` / `f(...x)`
  | 'element' // `[a, x]`
  | 'property' // `{ url: x }` / `o.p = x`
  | 'destructure' // `const { a } = x`
  | 'conditional' // `c ? x : y`
  | 'logical' // `x || y`
  | 'bridge' // a Marabou bridge whose construct the AST could not re-derive
  | 'flow'; // a Jelly edge the AST cannot explain — the chain is never broken

/**
 * What an edge of the definition layer DOES to the value.
 *
 * `label` is the operation as written with the flowing operand replaced by `·`
 * (`· + "a"`, `decodeURIComponent(·)`, `{ url: · }`), so a reader sees the
 * operator, the callee and the literal operands without opening the code. A data
 * OPERATION that transforms nothing is named as such — `pass-through` (a copy, or
 * the value handed to a call; `role` says where) and `parameter binding`.
 */
export interface TransformEdgeData {
  op: TransformOp;
  label: string;
  /** Literal operands as written (`"a"`, `42`), when the operation has any. */
  literals?: string[];
  /** Which operand the source node is: `left`, `right`, `arg #0`, `receiver`, `key url`, … */
  role?: string;
  /**
   * Shared by every edge of ONE operation with several flowing inputs
   * (`z = x + y` gives two edges with the same `opId`), so the UI can draw the
   * label once. Also shared by the edges of a merge.
   */
  opId: string;
  /**
   * Position of this step along the DISPLAYED finding's source→sink trace,
   * 1-based; the edges of one operation share it. A VIEW field: an edge is
   * shared by every trace through it, so the builder never writes a number
   * here — each trace carries its own in {@link DefinitionTrace.steps} and the
   * web projects the displayed trace's onto copies of the edges
   * (`applyTraceSteps`). Absent on edges that are history only.
   */
  seq?: number;
  /** One of several definitions that may reach this read (a branch or loop). */
  merged?: boolean;
  /** The operation expression itself: span + text, in `file`. */
  site?: EdgeSite & { file: string };
}

/** One finding's trace through the definition layer, for the per-finding highlight. */
export interface DefinitionTrace {
  advisoryId: string;
  /** The reached sink, as the taint result names it (display path + line). */
  sink: { file: string; line: number };
  nodeIds: FlowNodeId[];
  edgeIds: string[];
  /**
   * Step number of each edge along THIS trace (edge id → 1-based position; the
   * edges of one operation, and its sibling operands in the history, share a
   * number). Kept per trace because several advisories over one sink share the
   * same edge objects. Absent on a graph persisted before numbering moved here.
   */
  steps?: Record<string, number>;
}

export interface DefinitionFlowLayer {
  kind: 'definition';
  nodes: FlowNode<DefinitionNodePayload>[];
  edges: FlowEdge[];
  traces: DefinitionTrace[];
  budget: FlowBudget;
  backend?: string;
  /** Why the layer is empty, when it is. */
  omittedReason?: 'no-taint-run' | 'budget';
}

/**
 * What a node IS in the question being asked — an annotation, not a node kind.
 *
 * Sources and sinks are ordinary Jelly variables that a Marabou model has made a
 * claim about; they are not separate nodes. Modelling them as roles is what
 * keeps "Marabou added a node" meaning something rare and real.
 */
export type NodeRole =
  | { kind: 'entry' }
  | { kind: 'target' }
  | { kind: 'on-path' }
  | { kind: 'source'; taxonomy: string; label: string }
  | {
      kind: 'sink';
      /** `SinkSite['origin']` — `spec-match` is Jelly's, the rest are models. */
      origin: string;
      label: string;
      meta?: Record<string, string>;
    };

export interface FlowNode<P> {
  id: FlowNodeId;
  layer: FlowLayerKind;
  origin: FlowOrigin;
  provenance: FlowProvenance[];
  roles: NodeRole[];
  payload: P;
  /** Neighbours exist that this bounded subgraph left out. */
  expandable: boolean;
}

export interface FlowEdge {
  id: string;
  from: FlowNodeId;
  to: FlowNodeId;
  layer: FlowLayerKind;
  /** Derived via {@link originOf} — any observation beats every assertion. */
  origin: FlowOrigin;
  provenance: FlowProvenance[];
  /** On the finding's evidence path / taint path. */
  onPath?: boolean;
  /** Call layer: where in `from` the call to `to` happens. */
  callLine?: number;
  /** Call layer: how many distinct sites, when more than one. */
  callSites?: number;
  /**
   * Call/dependency layers: the sites themselves, in source order, capped at
   * {@link MAX_EDGE_SITES} (`callSites` keeps the true count of lines).
   */
  sites?: EdgeSite[];
  /**
   * Dependency layer: the function-level import edges this file-level edge
   * stands for (`c:` ids), so a reader's evidence path — a list of `c:` ids —
   * can be projected onto this layer without joining on anything else.
   */
  via?: { from: FlowNodeId; to: FlowNodeId }[];
  /** Definition layer: the operation this edge stands for. */
  transform?: TransformEdgeData;
}

/** How many sites an edge carries; the rest are counted, not listed. */
export const MAX_EDGE_SITES = 5;

/**
 * What the subgraph left out, and why.
 *
 * Reported rather than implied, under the same "no silent caps" rule the rest of
 * the tool follows: a truncated graph that says nothing reads as a complete one.
 */
export interface FlowBudget {
  nodeCap: number;
  /**
   * Edge budget.
   *
   * Capping nodes alone is not enough: a call graph is DENSE, and a measured run
   * on `react_native_vuln` produced 2050 edges over 150 nodes — a ~500 KB
   * document, and a hairball no reader could follow. Edges are kept in priority
   * order (on-path first, then Marabou's, then the rest), so what survives the
   * cap is what the page exists to show.
   */
  edgeCap: number;
  hops: number;
  truncated: boolean;
  omitted: {
    /** Nodes dropped by the cap. */
    capped: number;
    /** Unlocated value nodes deprioritised out of the neighbourhood. */
    unlocated: number;
    /** Edges dropped because an endpoint was dropped. */
    danglingEdges: number;
    /** Edges dropped by `edgeCap` — never an on-path or enriched one. */
    cappedEdges: number;
  };
}

export interface CallFlowLayer {
  kind: 'call';
  nodes: FlowNode<CallNodePayload>[];
  edges: FlowEdge[];
  budget: FlowBudget;
  /**
   * Framework edges at three stages, which are THREE DIFFERENT NUMBERS.
   *
   * Conflating them produced a false alarm: `resolved` was counted inside the
   * bounded subgraph while `requested` counted the whole app, so an app whose
   * framework edges were all far from the vulnerable call chain reported
   * "0 of 26 resolved — this is a bug signal" while nothing was wrong at all.
   *
   * The REGRESSION CANARY is `resolved === 0 && requested > 0`, and only that.
   * Babel columns are 0-based and Jelly's are 1-based; get it wrong and every
   * edge silently resolves to nothing, which otherwise reads as "this app uses
   * no frameworks" rather than as a bug.
   */
  frameworkEdges: {
    /** Proposed by the Babel scan, over the whole app closure. */
    requested: number;
    /** Of those, accepted by the model — comparable to `requested`. */
    resolved: number;
    /**
     * Distinct (caller, callee) pairs the accepted proposals collapse to.
     *
     * Always <= `resolved`, often well below: nine JSX handlers in one component
     * resolve to the same enclosing-function pair. Reporting only this against
     * `requested` reads as "the difference failed", which is how a real app
     * looked like it had 8 broken edges when it had none.
     */
    edges: number;
    /** Of those, landing inside THIS bounded subgraph. Expected to be small. */
    inView: number;
  };
}

export interface DependencyFlowLayer {
  kind: 'dependency';
  nodes: FlowNode<DependencyNodePayload>[];
  edges: FlowEdge[];
  budget: FlowBudget;
}

export interface ValueFlowLayer {
  kind: 'value';
  nodes: FlowNode<ValueNodePayload>[];
  edges: FlowEdge[];
  budget: FlowBudget;
  /** Which engine built the value flow (`dataflow` | `jelly` | `fused` | `inhouse`). */
  backend?: string;
  /**
   * Why the layer is empty, when it is. An absent layer with no reason is
   * indistinguishable from a layer that found nothing.
   */
  omittedReason?: 'backend-has-no-edge-provenance' | 'no-taint-run' | 'budget';
}

export interface EnrichedFlowGraph {
  version: 1;
  /**
   * The scope every `payload.index` in this document is meaningful within.
   *
   * Function indices and variable indices are stable for ONE analysis and one
   * solve respectively. Any consumer joining an index across documents must
   * first assert these match — `findings.evidence_node_ids` already carries this
   * hazard with nothing recording it.
   */
  idScope: { epoch: string; backend?: string };
  /** Technique id → what it is. A dictionary, so prose is stored once. */
  techniques: Record<TechniqueId, TechniqueDescriptor>;
  call?: CallFlowLayer;
  value?: ValueFlowLayer;
  /** Imports between files — absent on documents built before it existed. */
  dependency?: DependencyFlowLayer;
  /** Definitions and transformations — absent on documents built before it existed. */
  definition?: DefinitionFlowLayer;
  /** Counts for the filter chips and the "what did Marabou add" summary. */
  stats: {
    jellyNodes: number;
    jellyEdges: number;
    marabouNodes: number;
    marabouEdges: number;
    byTechnique: Record<TechniqueId, number>;
  };
}
