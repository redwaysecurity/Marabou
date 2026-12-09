import type {
  CallNodePayload,
  CodeSpan,
  DefinitionNodePayload,
  DependencyFlowLayer,
  DependencyNodePayload,
  EnrichedFlowGraph,
  FlowSpan,
  FlowEdge,
  FlowNode,
  TechniqueDescriptor,
} from './types';

/**
 * Enriched-flow-graph presentation.
 *
 * The single question this page exists to answer is "which part of this path did
 * Jelly PROVE and which part did Marabou ASSERT?", so origin drives every visual
 * choice: solid grey for what was observed, dashed accent for what was modelled.
 * That is the same convention `TaintFlow` already uses for bridged hops, so a
 * reader who knows the finding view does not have to relearn it here.
 */

/** Jelly's colour: neutral. Observation is the baseline, not a highlight. */
export const JELLY = '#7A8290';
/** Marabou's colour: the brand teal, used here as "we added this". */
export const MARABOU = '#10b7a6';
/** On the evidence / taint path. */
export const ON_PATH = '#E5484D';

export const ORIGIN_META = {
  jelly: {
    label: 'Jelly',
    color: JELLY,
    blurb: 'Observed in the JavaScript by the static analysis.',
  },
  marabou: {
    label: 'Marabou',
    color: MARABOU,
    blurb: 'Asserted by a Marabou model — no JavaScript expresses this relation.',
  },
} as const;

/** The three filter cuts the page offers. */
export type OriginFilter = 'all' | 'jelly' | 'marabou';

/**
 * A short, human name for a technique.
 *
 * Prefers the descriptor's own `label` — the registry writes it and it is the
 * one place that knows what the contract is called. Falls back to the id's last
 * segment, so an unknown technique still reads as something rather than as a
 * dotted path.
 */
export function techniqueLabel(id: string, techniques: Record<string, TechniqueDescriptor>): string {
  const d = techniques[id];
  if (d?.label) return d.label;
  const tail = id.split(':').pop() ?? id;
  return tail.replace(/-/g, ' ');
}

/**
 * How a call-graph function reads on the page: its name as a call (`save()`),
 * a descriptive name as-is (`<Button onPress>`, `useEffect(…) callback`), and —
 * when no name could be derived, or the graph predates names — its location,
 * which is the only honest thing left to show.
 */
export function callNodeName(p: CallNodePayload): string {
  const n = p.name;
  if (!n) {
    const base = p.identity.file.split('/').pop() ?? p.identity.file;
    return `anonymous @ ${base}:${p.identity.line >= 0 ? p.identity.line : '?'}`;
  }
  return /^[\w$#.[\]]+$/.test(n) ? `${n}()` : n;
}

/** The function with its parameters (`load(path, opts)`), else its name. */
export function callNodeSignature(p: CallNodePayload): string {
  return p.signature ?? callNodeName(p);
}

/** `L3:C16-L10:C2` — Jelly's 1-based lines and columns, start to end. */
export function spanText(s: FlowSpan): string {
  return `L${s.startLine}:C${s.startCol}-L${s.endLine}:C${s.endCol}`;
}

function moreSites(e: FlowEdge): string {
  const extra = (e.callSites ?? e.sites?.length ?? 1) - 1;
  return extra > 0 ? ` (+${extra} site${extra === 1 ? '' : 's'})` : '';
}

/**
 * A call edge's label, as two lines:
 *   1. the call AS WRITTEN — `loadWithOptions("abcd", requestConfig)`;
 *   2. who makes it and exactly where — `in fetchData() · L12:5–L12:43`.
 *
 * A Marabou edge has no call in the JavaScript: its first line is the construct
 * that asserts one (`onChangeText={handleInput}`), pointing at the callee, so a
 * modelled call can never be read as a written one. Graphs built before sites
 * existed fall back to the callee's name and the calling line.
 */
export function callEdgeLabel(
  e: FlowEdge,
  caller: CallNodePayload | undefined,
  callee: CallNodePayload | undefined,
): { call: string; where: string } | undefined {
  const site = e.sites?.[0];
  const tech = e.origin === 'marabou' ? primaryTechnique(e)?.split(':').pop() : undefined;
  const calleeText = callee ? callNodeSignature(callee) : undefined;
  let call: string | undefined;
  if (e.origin === 'marabou') {
    const construct = site?.text ?? tech;
    call = construct && calleeText ? `${construct} ⇒ ${calleeText}` : (construct ?? calleeText);
  } else {
    call = site?.text ?? (callee ? callNodeName(callee) : undefined);
  }
  if (!call) return undefined;
  const who = caller ? `in ${callNodeSignature(caller)}` : '';
  const at = site && site.startCol > 0 ? spanText(site) : e.callLine != null ? `L${e.callLine}` : '';
  const where = [who, at].filter(Boolean).join(' · ') + moreSites(e);
  // Never abbreviated: the label box wraps, and can be enlarged, to fit it.
  return { call, where };
}

/** A dependency edge's label: the import as written, and where it is. */
export function dependencyEdgeLabel(e: FlowEdge): { call: string; where: string } {
  const site = e.sites?.[0];
  return {
    call: site?.text ?? 'import',
    where: (site ? spanText(site) : e.callLine != null ? `L${e.callLine}` : '') + moreSites(e),
  };
}

/**
 * An edge's colour. Origin decides it, ALWAYS: every Marabou edge is the same
 * teal, on the path or not. Being on the path is shown by weight and motion
 * instead — before, the path colour won and a modelled edge on the path turned
 * red, indistinguishable from an observed one.
 */
export function edgeStroke(e: FlowEdge, onPath: boolean): string {
  if (e.origin === 'marabou') return MARABOU;
  return onPath ? ON_PATH : JELLY;
}

/**
 * This finding's path, projected onto the dependency layer.
 *
 * The highlight is a list of CALL-layer ids (`c:`). A file-level import edge is
 * on the path when one of the function-level import edges it stands for
 * (`via`) joins two path nodes — exact, no join on anything but those ids.
 */
export function dependencyHighlight(
  dep: DependencyFlowLayer | undefined,
  highlight: ReadonlySet<string>,
): { edges: Set<string>; nodes: Set<string> } {
  const edges = new Set<string>();
  const nodes = new Set<string>();
  for (const e of dep?.edges ?? []) {
    if (!(e.via ?? []).some((v) => highlight.has(v.from) && highlight.has(v.to))) continue;
    edges.add(e.id);
    nodes.add(e.from);
    nodes.add(e.to);
  }
  return { edges, nodes };
}

/**
 * Where this finding's path leaves the call layer through an import: call node
 * id -> the dependency-layer file it continues into. The call layer shows calls
 * only, so without this the path would simply stop at that node.
 */
export function importContinuations(
  dep: DependencyFlowLayer | undefined,
  highlight: ReadonlySet<string>,
): Map<string, string> {
  const out = new Map<string, string>();
  for (const e of dep?.edges ?? []) {
    for (const v of e.via ?? []) {
      if (highlight.has(v.from) && highlight.has(v.to) && !out.has(v.from)) out.set(v.from, e.to);
    }
  }
  return out;
}

/** The technique a reader should be shown for an element: its first Marabou one. */
export function primaryTechnique(el: FlowEdge | FlowNode<unknown>): string | undefined {
  return el.provenance.find((p) => p.origin === 'marabou')?.technique;
}

/**
 * Whether an element is one of Marabou's additions.
 *
 * Note this is NOT "has a Marabou provenance": an edge Jelly observed for itself
 * can also be claimed by a model, and calling that an enrichment would overstate
 * how much of the graph is modelled. `origin` already folds that correctly.
 */
export const isEnriched = (el: FlowEdge | FlowNode<unknown>): boolean => el.origin === 'marabou';

/** Does this element survive the current origin filter? */
export function passesFilter(el: FlowEdge | FlowNode<unknown>, filter: OriginFilter): boolean {
  return filter === 'all' || el.origin === filter;
}

/**
 * Which techniques actually appear in a layer, with their counts — the material
 * for the legend and the per-technique chips.
 *
 * Read off the elements rather than from `stats.byTechnique`, because the page
 * shows ONE layer at a time and those counts span both.
 */
export function techniquesInUse(
  nodes: FlowNode<unknown>[],
  edges: FlowEdge[],
): { id: string; count: number }[] {
  const n: Record<string, number> = {};
  for (const el of [...nodes, ...edges]) {
    for (const p of el.provenance) {
      if (p.origin !== 'marabou') continue;
      n[p.technique] = (n[p.technique] ?? 0) + 1;
    }
  }
  return Object.entries(n)
    .map(([id, count]) => ({ id, count }))
    .sort((a, b) => b.count - a.count || a.id.localeCompare(b.id));
}

/**
 * Why a layer is empty, in words the reader can act on.
 *
 * An empty canvas with no explanation reads as a failure. Each of these is a
 * legitimate outcome, and saying which one it is costs nothing.
 */
export function emptyLayerReason(g: EnrichedFlowGraph, layer: 'call' | 'value' | 'dependency' | 'definition'): string {
  if (layer === 'definition') {
    if (!g.definition) {
      return 'This analysis predates the definition graph — re-run the deep analysis to build it.';
    }
    if (g.definition.omittedReason === 'no-taint-run') return 'No user input reached a vulnerable call in this analysis.';
    if (g.definition.omittedReason === 'budget') return 'The definition graph exceeded its budget and was dropped.';
    return 'No definition could be read from the source for the reached traces.';
  }
  if (layer === 'dependency') {
    return g.dependency
      ? 'No file in this region imports another one that the analysis resolved.'
      : 'This analysis predates the dependency graph — re-run the deep analysis to build it.';
  }
  if (layer === 'call') {
    return g.call
      ? 'No call sites for this analysis landed in the bounded subgraph.'
      : 'No vulnerable call site was reachable, so there is no call path to draw.';
  }
  const reason = g.value?.omittedReason;
  if (reason === 'no-taint-run') return 'No user input reached a vulnerable call in this analysis.';
  if (reason === 'budget') return 'The value-flow subgraph exceeded its budget and was dropped.';
  if (reason === 'backend-has-no-edge-provenance') {
    return (
      'This run used the in-house value-flow engine, which builds every edge itself — ' +
      'so there is no Jelly-vs-Marabou distinction to draw. Re-run with the default ' +
      'data-flow scope to get an attributable graph.'
    );
  }
  return 'The data-flow pass did not run for this analysis.';
}


/**
 * The subgraph a reader actually came for: this finding's path, everything
 * Marabou added, and the nodes those touch.
 *
 * Measured on a real app, the bounded call layer is 150 nodes and 400 edges —
 * sound as a payload, but a layered render of it is a wall of crossing lines in
 * which the 19 enrichments are invisible. The neighbourhood is CONTEXT; the path
 * and the enrichments are the SUBJECT, so the subject is what the page opens on.
 *
 * Nothing is discarded — `full` restores the neighbourhood, and the underlying
 * document is untouched either way.
 */
export function focusSubgraph(
  nodes: FlowNode<unknown>[],
  edges: FlowEdge[],
  highlight: Set<string>,
): { nodes: FlowNode<unknown>[]; edges: FlowEdge[] } {
  const keep = new Set<string>(highlight);
  for (const n of nodes) {
    if (n.origin === 'marabou' || n.roles.some((r) => r.kind === 'on-path')) keep.add(n.id);
  }
  for (const e of edges) {
    if (e.origin === 'marabou' || e.onPath) {
      keep.add(e.from);
      keep.add(e.to);
    }
  }
  // Nothing distinguished at all (no path, no enrichment) — showing an empty
  // canvas would be worse than showing the neighbourhood.
  if (keep.size === 0) return { nodes, edges };
  return {
    nodes: nodes.filter((n) => keep.has(n.id)),
    edges: edges.filter((e) => keep.has(e.from) && keep.has(e.to)),
  };
}

/**
 * Which nodes and edges survive the origin + technique filters.
 *
 * PURE, and extracted from the component on purpose: every filter bug this page
 * has had lived in this decision, and none was reachable by a test while it sat
 * inside a `useMemo`. Four in a row, all found by hand:
 *
 *  1. origin filtered NODES, so "Marabou" emptied the call layer — where every
 *     node is Jelly's and only the EDGE can be Marabou's;
 *  2. technique filtered NODES, so clicking the chip that NAMES an enrichment
 *     was the gesture that hid it;
 *  3. an empty result was reported as a fault even when the combination was
 *     empty by construction (see `filterConflict`);
 *  4. the counts beside it compared a subgraph against the whole app.
 *
 * The rule: BOTH filters are properties of a RELATION. Keep the edges that pass,
 * then the nodes they connect. A node also survives on its own merits, which
 * covers the one case where a node really is the enrichment — a synthetic sink
 * anchor in the value layer.
 */
export function selectVisible<N extends FlowNode<unknown>>(
  nodes: N[],
  edges: FlowEdge[],
  filter: OriginFilter,
  techniqueFilter: ReadonlySet<string>,
): { nodes: N[]; edges: FlowEdge[] } {
  const techOk = (el: FlowEdge | FlowNode<unknown>) =>
    techniqueFilter.size === 0 || el.provenance.some((p) => techniqueFilter.has(p.technique));
  const noFilters = filter === 'all' && techniqueFilter.size === 0;

  const keptEdges = edges.filter((e) => (filter === 'all' || e.origin === filter) && techOk(e));
  const endpoints = new Set(keptEdges.flatMap((e) => [e.from, e.to]));
  const passesOwn = (n: N) => (filter === 'all' || n.origin === filter) && techOk(n);

  const visible = nodes.filter((n) => noFilters || endpoints.has(n.id) || passesOwn(n));
  const ids = new Set(visible.map((n) => n.id));
  return { nodes: visible, edges: keptEdges.filter((e) => ids.has(e.from) && ids.has(e.to)) };
}

/**
 * The technique that cannot coexist with the chosen origin, if any.
 *
 * Asking for one origin AND a technique belonging to the other is the
 * intersection of two disjoint sets. That is a legitimate empty result, and an
 * empty canvas saying only "nothing matches" reads as a fault instead.
 */
export function filterConflict(
  filter: OriginFilter,
  techniqueFilter: ReadonlySet<string>,
  techniques: Record<string, { origin: string }> | undefined,
): string | undefined {
  if (filter === 'all') return undefined;
  for (const t of techniqueFilter) {
    const o = techniques?.[t]?.origin;
    if (o !== undefined && o !== filter) return t;
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// Definition layer: nodes are definitions, edges are labelled transformations
// ---------------------------------------------------------------------------

/** One colour scheme shape for every layer's boxes. */
export interface KindMeta {
  label: string;
  accent: string;
  tint: string;
  hint: string;
}

/**
 * What a CALL-graph box is, for its colour: the entry point the framework
 * starts from, the vulnerable function the spec matched, a function of the
 * app's own code, a function inside a dependency, or a file's top level.
 * Target beats entry (a vulnerable entry is first of all vulnerable), and both
 * beat the app/dependency split, which is the default distinction.
 */
export type CallNodeKind = 'entry' | 'target' | 'app' | 'dependency' | 'module';

export const CALL_KIND_META: Record<CallNodeKind, KindMeta> = {
  entry: { label: 'entry point', accent: '#16a34a', tint: '#e8f7ee', hint: 'where the framework starts the app' },
  target: { label: 'vulnerable function', accent: '#e5484d', tint: '#ffebec', hint: 'the function the spec matched — the vulnerable API is called here' },
  app: { label: 'app function', accent: '#3b82f6', tint: '#eaf2ff', hint: "a function in the app's own code" },
  dependency: { label: 'dependency', accent: '#d97706', tint: '#fff4e0', hint: 'a function inside a dependency package' },
  module: { label: 'module top level', accent: '#6b7280', tint: '#f1f3f6', hint: "a file's top-level code, run when it is imported" },
};

export function callNodeKind(n: FlowNode<CallNodePayload>): CallNodeKind {
  if (n.roles.some((r) => r.kind === 'target')) return 'target';
  if (n.roles.some((r) => r.kind === 'entry')) return 'entry';
  if (n.payload.name === '<module>') return 'module';
  return n.payload.inApp ? 'app' : 'dependency';
}

/**
 * A call box in parts: WHERE (`file:line`), the FUNCTION (its signature — what
 * the reader follows along a chain of calls), and a detail: the package for a
 * dependency, the exact extent otherwise.
 */
export function callNodeParts(n: FlowNode<CallNodePayload>): { where: string; title: string; detail?: string; kind: CallNodeKind } {
  const p = n.payload;
  const id = p.identity;
  const base = id.file.split('/').pop() ?? id.file;
  const where = `${base}:${id.line >= 0 ? id.line : '?'}`;
  const kind = callNodeKind(n);
  const title = p.name ? callNodeSignature(p) : callNodeName(p);
  const detail = kind === 'dependency' || kind === 'module' && !p.inApp ? `${id.package}${p.span ? ` · ${spanText(p.span)}` : ''}` : p.span ? spanText(p.span) : undefined;
  return { where, title, kind, ...(detail ? { detail } : {}) };
}

/** A dependency-graph box: the file, then whose it is (`app` or `pkg@version`). */
export function dependencyNodeParts(p: DependencyNodePayload): { where: string; title: string; detail?: string; kind: CallNodeKind } {
  return p.inApp
    ? { where: 'app', title: p.file, kind: 'app' }
    : { where: `${p.package}@${p.version}`, title: p.file, kind: 'dependency' };
}

/**
 * The reader's own HIDE set, applied last: a hidden node takes its edges with
 * it, a hidden edge goes alone. Presentation only — the analysis, the path and
 * the step numbers are untouched, and the set lives in the page, not the data.
 */
export function applyHidden<N extends FlowNode<unknown>>(
  nodes: N[],
  edges: FlowEdge[],
  hidden: ReadonlySet<string>,
): { nodes: N[]; edges: FlowEdge[] } {
  if (hidden.size === 0) return { nodes, edges };
  const keptNodes = nodes.filter((n) => !hidden.has(n.id));
  const keep = new Set(keptNodes.map((n) => n.id));
  return {
    nodes: keptNodes,
    edges: edges.filter((e) => !hidden.has(e.id) && keep.has(e.from) && keep.has(e.to)),
  };
}

/** A short name for an element in a list (the hidden list): the datum, the function, the file, or the operation. */
export function elementTitle(el: FlowNode<unknown> | FlowEdge, byId: ReadonlyMap<string, FlowNode<unknown>>): string {
  if ('from' in el) {
    const op = el.transform?.label ?? primaryTechnique(el)?.split(':').pop() ?? 'edge';
    const a = byId.get(el.from);
    const b = byId.get(el.to);
    return `${a ? elementTitle(a, byId) : el.from} → ${b ? elementTitle(b, byId) : el.to} (${op})`;
  }
  switch (el.layer) {
    case 'definition':
      return definitionNodeParts(el.payload as DefinitionNodePayload).title;
    case 'call':
      return (el.payload as CallNodePayload | undefined)?.identity ? callNodeParts(el as FlowNode<CallNodePayload>).title : el.id;
    case 'dependency':
      return (el.payload as DependencyNodePayload).file;
    default:
      return (el.payload as { label?: string }).label ?? el.id;
  }
}

/**
 * Each definition kind has its own colour, so a reader tells a parameter from
 * a reassigned binding or the value handed to the sink at a glance, before
 * reading any text. Tints are light enough for the box text to stay black;
 * the `accent` is the kind's saturated colour for the left bar and the legend.
 */
export const DEFINITION_KIND_META: Record<DefinitionNodePayload['kind'], KindMeta> = {
  binding: { label: 'binding', accent: '#3b82f6', tint: '#eaf2ff', hint: 'a variable receives a value (y#2 = its second definition)' },
  param: { label: 'parameter', accent: '#8b5cf6', tint: '#f1ecff', hint: 'a function parameter, bound at the call' },
  'call-result': { label: 'call result', accent: '#d97706', tint: '#fff4e0', hint: 'the value a call returns, used before it is bound' },
  expression: { label: 'expression', accent: '#6b7280', tint: '#f1f3f6', hint: 'an intermediate value with no name' },
  'sink-arg': { label: 'sink argument', accent: '#e5484d', tint: '#ffebec', hint: 'the value handed to the vulnerable call' },
  unlocated: { label: 'no location', accent: '#9ca3af', tint: '#f6f7f9', hint: 'a value the engine saw but the text does not show' },
};

/**
 * A definition box in three parts, drawn differently: WHERE (`file:line`, small
 * and muted), the DATUM (`y#2` when the binding has several definitions — the
 * version is the whole point — the plain name otherwise, or the expression's
 * text), and an optional detail (`= "abc"`, `parameter`, `handed to sink(…)`).
 */
export function definitionNodeParts(p: DefinitionNodePayload): { where: string; title: string; detail?: string; kind: DefinitionNodePayload['kind'] } {
  const base = p.site.file.split('/').pop() ?? p.site.file;
  const where = p.site.startLine > 0 ? `${base}:${p.site.startLine}` : '(no location)';
  const name = p.name ? (p.versions > 1 ? `${p.name}#${p.version}` : p.name) : undefined;
  const part = (title: string, detail?: string) => ({ where, title, kind: p.kind, ...(detail ? { detail } : {}) });
  switch (p.kind) {
    case 'binding':
      return part(name ?? '?', p.init ? `= ${p.init}` : p.site.text);
    case 'param':
      return part(name ?? '?', 'parameter');
    case 'call-result':
      return part(p.site.text ?? 'call', 'call result');
    case 'expression':
      return part(p.site.text ?? (name ?? 'expression'));
    case 'sink-arg':
      // The same datum as its definition, read at the vulnerable call.
      return name ? part(name, `handed to ${p.site.text ?? 'the sink'}`) : part(p.site.text ?? 'sink', 'sink argument');
    default:
      return { where: '(no location)', title: p.repr ?? name ?? 'value', kind: p.kind };
  }
}

/** The box as plain text (tooltips, tests): the three parts, one per line. */
export function definitionNodeLabel(p: DefinitionNodePayload): string {
  const { where, title, detail } = definitionNodeParts(p);
  return [where, title, detail].filter((x) => x != null).join('\n');
}

/**
 * The token a transformation edge points at in the code viewer: the OPERAND
 * that flows through it, read at the operation — `raw` inside
 * `JSON.parse(raw)`, `parsed` inside `validateCommentTree(parsed)` — never the
 * whole statement. A named source is looked up by name within the operation's
 * span (skipping the identifier the statement DEFINES, so `y = y + "a"` marks
 * the right-hand `y`); an unnamed source (a call result, an expression) marks
 * its own span when it sits inside the operation; otherwise the operation's
 * exact span. `also` points back at the operand's definition, when it is in the
 * same file, so the viewer shows both ends of the step.
 */
export function transformEdgeSpan(
  e: FlowEdge,
  from: DefinitionNodePayload | undefined,
  to: DefinitionNodePayload | undefined,
): CodeSpan | undefined {
  const site = e.transform?.site;
  if (!site || site.startLine < 1 || site.startCol < 1) return undefined;
  const inside = (p: DefinitionNodePayload | undefined): boolean =>
    !!p &&
    p.site.file === site.file &&
    p.site.startLine >= 1 &&
    (p.site.startLine > site.startLine || (p.site.startLine === site.startLine && p.site.startCol >= site.startCol)) &&
    (p.site.endLine < site.endLine || (p.site.endLine === site.endLine && p.site.endCol <= site.endCol));
  const range = { line: site.startLine, col: site.startCol, endLine: site.endLine, endCol: site.endCol };
  const also =
    from && from.site.file === site.file && from.site.startLine >= 1 && from.site.startCol >= 1 && from.site.startLine !== site.startLine
      ? { also: { line: from.site.startLine, col: from.site.startCol, ...(from.name ? { name: from.name } : {}) } }
      : {};
  if (from?.name) {
    // Start after the defined identifier when the statement defines one of the
    // same name on the operation's first line (`y = y + "a"`).
    const skipDefined = to?.kind === 'binding' && to.name === from.name && inside(to) && to.site.startLine === site.startLine;
    return { ...range, ...(skipDefined ? { col: to!.site.endCol } : {}), name: from.name, ...also };
  }
  if (inside(from)) {
    return { line: from!.site.startLine, col: from!.site.startCol, endLine: from!.site.endLine, endCol: from!.site.endCol };
  }
  return range;
}

/**
 * A transformation edge's label: the step number and the operation as written
 * with the flowing operand as `·`, then which operand it is and where.
 */
/**
 * The token a definition node points at in the code viewer: the DEFINED datum,
 * never the statement around it. A named node (`y`, a parameter, the
 * `requestConfig` handed to a call) marks that identifier on its line; an
 * expression or call result marks its exact span. A node without a usable
 * position marks nothing (the viewer then falls back to the line).
 */
export function definitionSpan(p: DefinitionNodePayload): CodeSpan | undefined {
  const s = p.site;
  if (s.startLine < 1 || s.startCol < 1) return undefined;
  if (p.name) return { line: s.startLine, col: s.startCol, name: p.name };
  return s.endLine >= s.startLine && s.endCol >= 1
    ? { line: s.startLine, col: s.startCol, endLine: s.endLine, endCol: s.endCol }
    : { line: s.startLine, col: s.startCol };
}

/**
 * Step numbers belong to a TRACE, not to an edge: an edge is shared by every
 * trace through it, so `DefinitionTrace.steps` (edge id → step) is what the
 * server sends for the displayed finding. This projects those numbers onto
 * `transform.seq` of COPIES of the edges — the field the label, the card and
 * `orderedLayout` read — and strips any number from an edge the trace does not
 * cover. Without `steps` (a graph persisted before numbering moved onto traces)
 * the edges are returned untouched, with whatever the builder wrote then.
 */
export function applyTraceSteps(edges: FlowEdge[], steps?: Record<string, number>): FlowEdge[] {
  if (!steps) return edges;
  return edges.map((e) => {
    if (!e.transform) return e;
    const n = steps[e.id];
    const { seq: _stale, ...rest } = e.transform;
    return { ...e, transform: n !== undefined ? { ...rest, seq: n } : rest };
  });
}

export function transformEdgeLabel(e: FlowEdge): { call: string; where: string } | undefined {
  const t = e.transform;
  if (!t) return undefined;
  const call = `${t.seq != null ? `#${t.seq} ` : ''}${t.label}`;
  const parts = [t.role, t.site ? `L${t.site.startLine}:C${t.site.startCol}` : ''].filter(Boolean);
  const where = parts.join(' · ') + (t.merged ? ' · one of several reaching definitions' : '');
  return { call, where };
}

/**
 * Columns follow the ORDER of the steps: a node's column is the step number of
 * the transformation that defines it, so reading left to right is reading the
 * trace. Nodes off the trace are placed relative to their ranked neighbours;
 * within a column, rows follow source position.
 */
export function orderedLayout(
  nodes: FlowNode<DefinitionNodePayload>[],
  edges: FlowEdge[],
  colWidth = 430,
  rowHeight = 110,
): Map<string, { x: number; y: number }> {
  const present = new Set(nodes.map((n) => n.id));
  const rank = new Map<string, number>();
  const seqEdges = edges
    .filter((e) => e.transform?.seq != null && present.has(e.from) && present.has(e.to))
    .sort((a, b) => a.transform!.seq! - b.transform!.seq!);
  for (const e of seqEdges) {
    const s = e.transform!.seq!;
    if (!rank.has(e.from)) rank.set(e.from, s - 1);
    rank.set(e.to, Math.max(rank.get(e.to) ?? -Infinity, s));
  }
  const preds = new Map<string, string[]>();
  const succs = new Map<string, string[]>();
  for (const e of edges) {
    if (!present.has(e.from) || !present.has(e.to)) continue;
    (preds.get(e.to) ?? preds.set(e.to, []).get(e.to)!).push(e.from);
    (succs.get(e.from) ?? succs.set(e.from, []).get(e.from)!).push(e.to);
  }
  // Pull unranked nodes next to what they feed or are fed by.
  for (let pass = 0; pass < nodes.length; pass++) {
    let changed = false;
    for (const n of nodes) {
      if (rank.has(n.id)) continue;
      const p = (preds.get(n.id) ?? []).map((x) => rank.get(x)).filter((r): r is number => r !== undefined);
      const s = (succs.get(n.id) ?? []).map((x) => rank.get(x)).filter((r): r is number => r !== undefined);
      if (p.length) rank.set(n.id, Math.max(...p) + 1);
      else if (s.length) rank.set(n.id, Math.min(...s) - 1);
      else continue;
      changed = true;
    }
    if (!changed) break;
  }
  const min = Math.min(0, ...[...rank.values()]);
  const col = (id: string) => (rank.get(id) ?? 0) - min;
  const byCol = new Map<number, FlowNode<DefinitionNodePayload>[]>();
  for (const n of nodes) (byCol.get(col(n.id)) ?? byCol.set(col(n.id), []).get(col(n.id))!).push(n);
  const pos = new Map<string, { x: number; y: number }>();
  for (const [c, list] of byCol) {
    list.sort((a, b) => {
      const ap = a.roles.some((r) => r.kind === 'on-path') ? 0 : 1;
      const bp = b.roles.some((r) => r.kind === 'on-path') ? 0 : 1;
      return ap - bp || a.payload.site.file.localeCompare(b.payload.site.file) || a.payload.site.startLine - b.payload.site.startLine || a.payload.site.startCol - b.payload.site.startCol;
    });
    list.forEach((n, i) => pos.set(n.id, { x: c * colWidth, y: i * rowHeight }));
  }
  return pos;
}

/**
 * This finding's own trace through the definition layer: its nodes, and the
 * edges between them. Every edge in that layer is Marabou's (it is read from
 * the text), so `focusSubgraph`'s "keep what Marabou added" rule would keep
 * everything; the subject here is the trace, and the history is the context.
 */
export function focusTrace<N extends FlowNode<unknown>>(
  nodes: N[],
  edges: FlowEdge[],
  nodeIds: ReadonlySet<string>,
  edgeIds: ReadonlySet<string>,
): { nodes: N[]; edges: FlowEdge[] } {
  if (nodeIds.size === 0) {
    // No per-finding selection (an older row): fall back to every trace in the run.
    const onPath = nodes.filter((n) => n.roles.some((r) => r.kind === 'on-path'));
    if (onPath.length === 0) return { nodes, edges };
    const ids = new Set(onPath.map((n) => n.id));
    return { nodes: onPath, edges: edges.filter((e) => e.onPath && ids.has(e.from) && ids.has(e.to)) };
  }
  return {
    nodes: nodes.filter((n) => nodeIds.has(n.id)),
    edges: edges.filter((e) => edgeIds.has(e.id) || (nodeIds.has(e.from) && nodeIds.has(e.to))),
  };
}
