/**
 * The CALL layer of the enriched flow graph.
 *
 * A bounded subgraph around a run's vulnerable call sites, in which every edge
 * says whether Jelly OBSERVED the call in the JavaScript or a framework contract
 * ASSERTS it — and, for the latter, which contract and on what documented
 * grounds.
 *
 * WHY IT IS NOT `serializeSubgraph`. That function builds its edge list from
 * `cg.fun2fun`, i.e. Jelly's raw output, while the graph the analysis actually
 * reasoned over is `this.adj`, which also holds every resolved framework edge.
 * The difference is not cosmetic: a function reached ONLY through a framework
 * edge appears in the serialized graph with no edge leading to it, so the one
 * thing the reader most needs to see is the one thing that was missing.
 *
 * PRESENTATION ONLY. This runs after every verdict is decided and writes nothing
 * back; the edges it adds are edges the reachability BFS had already walked.
 */
import { functionKey } from '../../core/function-identity.js';
import type {
  CallFlowLayer,
  DependencyFlowLayer,
  DependencyNodePayload,
  EdgeSite,
  FlowBudget,
  FlowEdge,
  FlowNode,
  CallNodePayload,
  FlowProvenance,
  NodeRole,
  TechniqueDescriptor,
  TechniqueId,
} from '../../core/flow-graph.js';
import { MAX_EDGE_SITES, originOf } from '../../core/flow-graph.js';
import { frameworkTechnique } from '../framework/registry.js';
import type { CallGraphModel } from './callgraph.js';
import { FunctionNamer } from './function-names.js';

/** The technique id for an edge Jelly solved for itself. */
export const CG_JELLY_TECHNIQUE: TechniqueId = 'cg.jelly.fun2fun';

const CG_JELLY_DESCRIPTOR: TechniqueDescriptor = {
  id: CG_JELLY_TECHNIQUE,
  origin: 'jelly',
  epistemics: 'observed',
  label: 'Call observed by Jelly',
};

/** The technique id for an import/require Jelly resolved to a file. */
export const DEP_JELLY_TECHNIQUE: TechniqueId = 'dep.jelly.require';

const DEP_JELLY_DESCRIPTOR: TechniqueDescriptor = {
  id: DEP_JELLY_TECHNIQUE,
  origin: 'jelly',
  epistemics: 'observed',
  label: 'Import observed by Jelly',
};

export interface CallLayerOptions {
  /** Neighbourhood radius around the path nodes. */
  hops?: number;
  /** Node budget. Path nodes are never dropped, so the result may exceed it. */
  maxNodes?: number;
  /** Edge budget — a call graph is dense, so nodes alone do not bound the size. */
  maxEdges?: number;
  /** How many framework edges the scan produced, for the regression canary. */
  frameworkEdgesRequested?: number;
  /** Shared source index, so the two layers parse each file once between them. */
  namer?: FunctionNamer;
}

/**
 * The evidence paths and the bounded neighbourhood around them, over the SOLVED
 * graph (imports included — they are how one file's code reaches another's).
 * Both layers are cut from this one set, so they describe the same region.
 */
function neighbourhood(
  model: CallGraphModel,
  targets: number[],
  parent: Map<number, number>,
  hops: number,
  maxNodes: number,
): { pathNodes: Set<number>; kept: Set<number>; beforeCap: number } {
  const pathNodes = new Set<number>();
  for (const t of targets) {
    for (const idx of model.pathIndicesTo(t, parent)) pathNodes.add(idx);
    pathNodes.add(t);
  }

  const include = new Set<number>(pathNodes);
  let frontier = [...pathNodes];
  for (let h = 0; h < hops && include.size < maxNodes; h++) {
    const next: number[] = [];
    for (const n of frontier) {
      for (const m of [...model.calleesOf(n), ...model.callersOf(n)]) {
        if (!include.has(m)) {
          include.add(m);
          next.push(m);
        }
      }
    }
    frontier = next;
  }

  const kept = new Set([...include].slice(0, maxNodes));
  // The evidence must stay intact, so path nodes are restored after the cap —
  // which means the result CAN exceed `maxNodes`. The budget reports the real
  // count rather than the requested one.
  for (const p of pathNodes) kept.add(p);
  return { pathNodes, kept, beforeCap: include.size };
}

/** Where `from` reaches `to`, with the source text of each site (capped). */
function edgeSites(
  model: CallGraphModel,
  namer: FunctionNamer,
  from: number,
  to: number,
): EdgeSite[] {
  const file = model.sourceSpanOf(from)?.absFile;
  return model
    .callSiteSpansBetween(from, to)
    .slice(0, MAX_EDGE_SITES)
    .map((sp) => {
      const text = file ? namer.textAt(file, sp) : undefined;
      return { ...sp, ...(text ? { text } : {}) };
    });
}

/**
 * Build the call layer around `targets`, following the evidence paths in
 * `parent` and expanding a bounded neighbourhood around them.
 */
export function buildCallLayer(
  model: CallGraphModel,
  targets: number[],
  parent: Map<number, number>,
  entryFns: number[],
  techniques: Record<TechniqueId, TechniqueDescriptor>,
  opts: CallLayerOptions = {},
): CallFlowLayer {
  const hops = opts.hops ?? 2;
  const maxNodes = opts.maxNodes ?? 150;
  const maxEdges = opts.maxEdges ?? 400;

  const { pathNodes, kept, beforeCap } = neighbourhood(model, targets, parent, hops, maxNodes);
  const namer = opts.namer ?? new FunctionNamer();

  const entrySet = new Set(entryFns);
  const targetSet = new Set(targets);

  // An import is an edge INTO a module's top-level function. Those belong to the
  // dependency layer; here they only decide whether a module node stays.
  const isImport = (to: number): boolean => model.isModuleFunction(to);
  // Every edge INTO a module is an import, so a module's call edges are its own
  // outgoing calls — the top-level code calling a function.
  const callsSomething = (i: number): boolean =>
    model.calleesOf(i).some((t) => kept.has(t) && !isImport(t));

  const nodes: FlowNode<CallNodePayload>[] = [];
  for (const i of kept) {
    if (!model.hasFunction(i)) continue;
    // A module is shown when its top-level code CALLS something in view; one
    // that is only ever imported is a file, and lives in the dependency layer.
    if (isImport(i) && !callsSomething(i)) continue;
    const identity = model.identityOf(i);
    const src = model.sourceSpanOf(i);
    const name = src ? namer.nameAt(src.absFile, src.loc) : undefined;
    const signature = src ? namer.signatureAt(src.absFile, src.loc) : undefined;
    const l = src?.loc;
    const span =
      l && l.startLine != null && l.startCol != null && l.endLine != null && l.endCol != null
        ? { startLine: l.startLine, startCol: l.startCol, endLine: l.endLine, endCol: l.endCol }
        : undefined;
    const roles: NodeRole[] = [];
    if (entrySet.has(i)) roles.push({ kind: 'entry' });
    if (targetSet.has(i)) roles.push({ kind: 'target' });
    if (pathNodes.has(i)) roles.push({ kind: 'on-path' });
    const neighbours = [...model.calleesOf(i), ...model.callersOf(i)].filter((n) => !isImport(n));
    nodes.push({
      id: `c:${i}`,
      layer: 'call',
      // A function is Jelly's; only the EDGE to it can be Marabou's.
      origin: 'jelly',
      provenance: [{ origin: 'jelly', technique: CG_JELLY_TECHNIQUE }],
      roles,
      payload: {
        index: i,
        identity,
        key: functionKey(identity),
        inApp: identity.package === '<app>',
        ...(name ? { name } : {}),
        ...(signature ? { signature } : {}),
        ...(span ? { span } : {}),
      },
      expandable: neighbours.some((n) => !kept.has(n)),
    });
  }
  const shown = new Set(nodes.map((n) => n.payload.index));

  // --- edges, from the SOLVED graph, each carrying its provenance ------------
  techniques[CG_JELLY_TECHNIQUE] = CG_JELLY_DESCRIPTOR;
  const all: FlowEdge[] = [];
  let danglingEdges = 0;
  let resolvedFrameworkEdges = 0; // edges landing in THIS subgraph

  for (const from of shown) {
    for (const to of model.calleesOf(from)) {
      if (isImport(to)) continue; // the dependency layer's
      if (!shown.has(to)) {
        danglingEdges++;
        continue;
      }
      const claims = model.frameworkClaimsFor(from, to) ?? [];
      if (claims.length > 0) resolvedFrameworkEdges++;

      const provenance: FlowProvenance[] = [];
      // Jelly observed it unless the ONLY reason the edge exists is a model.
      // `corroborated` on a claim means exactly "Jelly had this already".
      const observed = claims.length === 0 || claims.some((c) => c.corroborated);
      if (observed) provenance.push({ origin: 'jelly', technique: CG_JELLY_TECHNIQUE });
      for (const c of claims) {
        const descriptor = frameworkTechnique(c.model);
        techniques[descriptor.id] = descriptor;
        provenance.push({
          origin: 'marabou',
          technique: descriptor.id,
          producer: 'analysis/callgraph.ts#ctor',
          ...(c.corroborated ? { corroborated: true } : {}),
        });
      }

      const site = model.callSiteBetween(from, to);
      const sites = edgeSites(model, namer, from, to);
      all.push({
        // Built from the namespaced node ids so the id is readable next to
        // `from`/`to` and cannot be confused with a raw index pair.
        id: `c:${from}->c:${to}`,
        from: `c:${from}`,
        to: `c:${to}`,
        layer: 'call',
        origin: originOf(provenance),
        provenance,
        ...(pathNodes.has(from) && pathNodes.has(to) ? { onPath: true } : {}),
        ...(site ? { callLine: site.line } : {}),
        ...(site && site.count > 1 ? { callSites: site.count } : {}),
        ...(sites.length > 0 ? { sites } : {}),
      });
    }
  }

  // Priority: the evidence path first, then everything Marabou contributed (the
  // reason this page exists), then ordinary observed calls. Dropping in the other
  // order would spend a dense graph's whole budget on edges nobody came to see.
  const rank = (e: FlowEdge): number => (e.onPath ? 0 : e.origin === 'marabou' ? 1 : 2);
  all.sort((a, b) => rank(a) - rank(b));
  const edges = all.slice(0, maxEdges);
  const cappedEdges = all.length - edges.length;

  const budget: FlowBudget = {
    nodeCap: maxNodes,
    edgeCap: maxEdges,
    hops,
    truncated: beforeCap > maxNodes || cappedEdges > 0,
    omitted: {
      capped: Math.max(0, beforeCap - kept.size),
      unlocated: 0, // a call node always has a declaration site
      danglingEdges,
      cappedEdges,
    },
  };

  return {
    kind: 'call',
    nodes,
    edges,
    budget,
    frameworkEdges: {
      requested: opts.frameworkEdgesRequested ?? model.frameworkEdgeCount,
      // Comparable to `requested`: how many PROPOSALS the model accepted. Using
      // distinct edges here reads as "the rest failed" when several constructs
      // legitimately share one edge.
      resolved: model.frameworkClaimCount,
      /** Distinct (caller, callee) pairs those proposals collapse to. */
      edges: model.frameworkEdgeCount,
      inView: resolvedFrameworkEdges,
    },
  };
}

/**
 * The DEPENDENCY layer: which file imports which, around the same region the
 * call layer shows.
 *
 * Jelly records `import`/`require` as a call edge from the importing function
 * (usually a module's top level; a lazy `require` inside a function counts for
 * that function's file) to the imported module's top-level function. Those
 * edges are lifted here to FILE granularity — one node per file, one edge per
 * importing/imported pair — and each edge keeps the function-level pairs it
 * stands for (`via`) so a finding's evidence path can be projected onto it.
 *
 * PRESENTATION ONLY, like the call layer: the reachability BFS walked these
 * edges as calls and still does.
 */
export function buildDependencyLayer(
  model: CallGraphModel,
  targets: number[],
  parent: Map<number, number>,
  entryFns: number[],
  techniques: Record<TechniqueId, TechniqueDescriptor>,
  opts: CallLayerOptions = {},
): DependencyFlowLayer {
  const hops = opts.hops ?? 2;
  const maxNodes = opts.maxNodes ?? 150;
  const maxEdges = opts.maxEdges ?? 400;
  const { pathNodes, kept } = neighbourhood(model, targets, parent, hops, maxNodes);
  const namer = opts.namer ?? new FunctionNamer();

  const fileOf = (fn: number): number | undefined => {
    const m = model.isModuleFunction(fn) ? fn : model.moduleOfFunction(fn);
    return m === undefined ? undefined : model.moduleFileOf(m);
  };

  // Importers: every function in view, plus the top level of every file in
  // view — a file's imports sit in its top level, which the call neighbourhood
  // reaches only when that top level itself calls something nearby. Imported
  // files need not be in view: an import's target is a leaf worth showing.
  const importers = new Set<number>(kept);
  for (const i of kept) {
    const m = model.moduleOfFunction(i);
    if (m !== undefined) importers.add(m);
  }
  const moduleOfFile = new Map<number, number>();
  const byKey = new Map<string, FlowEdge>();
  for (const from of importers) {
    for (const to of model.calleesOf(from)) {
      if (!model.isModuleFunction(to)) continue;
      const a = fileOf(from);
      const b = model.moduleFileOf(to);
      if (a === undefined || b === undefined || a === b) continue;
      moduleOfFile.set(b, to);
      const am = model.isModuleFunction(from) ? from : model.moduleOfFunction(from);
      if (am !== undefined) moduleOfFile.set(a, am);
      const key = `d:${a}->d:${b}`;
      let e = byKey.get(key);
      if (!e) {
        e = {
          id: key,
          from: `d:${a}`,
          to: `d:${b}`,
          layer: 'dependency',
          origin: 'jelly',
          provenance: [{ origin: 'jelly', technique: DEP_JELLY_TECHNIQUE }],
          via: [],
          sites: [],
        };
        byKey.set(key, e);
      }
      e.via!.push({ from: `c:${from}`, to: `c:${to}` });
      if (pathNodes.has(from) && pathNodes.has(to)) e.onPath = true;
      for (const site of edgeSites(model, namer, from, to)) {
        if (e.sites!.length < MAX_EDGE_SITES) e.sites!.push(site);
      }
    }
  }
  techniques[DEP_JELLY_TECHNIQUE] = DEP_JELLY_DESCRIPTOR;

  const all = [...byKey.values()];
  for (const e of all) {
    if (e.sites!.length > 0) e.callLine = e.sites![0]!.startLine;
    else delete e.sites;
  }
  all.sort((x, y) => (x.onPath ? 0 : 1) - (y.onPath ? 0 : 1));
  const edges = all.slice(0, maxEdges);
  const cappedEdges = all.length - edges.length;

  // Nodes: every file an edge in view touches, plus the files of the path.
  const files = new Set<number>();
  for (const e of edges) {
    files.add(Number(e.from.slice(2)));
    files.add(Number(e.to.slice(2)));
  }
  const pathFiles = new Set<number>();
  for (const e of edges) {
    if (!e.onPath) continue;
    pathFiles.add(Number(e.from.slice(2)));
    pathFiles.add(Number(e.to.slice(2)));
  }
  const entryFiles = new Set(entryFns.map(fileOf).filter((f): f is number => f !== undefined));
  const shownKeys = new Set(edges.map((e) => e.id));
  const neighbourFiles = new Map<number, number>(); // file -> edges NOT in view
  for (const [key, e] of byKey) {
    if (shownKeys.has(key)) continue;
    for (const f of [e.from, e.to]) {
      const n = Number(f.slice(2));
      neighbourFiles.set(n, (neighbourFiles.get(n) ?? 0) + 1);
    }
  }

  const nodes: FlowNode<DependencyNodePayload>[] = [];
  for (const f of files) {
    const moduleFn = moduleOfFile.get(f);
    if (moduleFn === undefined) continue;
    const identity = model.identityOf(moduleFn);
    const roles: NodeRole[] = [];
    if (entryFiles.has(f)) roles.push({ kind: 'entry' });
    if (pathFiles.has(f)) roles.push({ kind: 'on-path' });
    nodes.push({
      id: `d:${f}`,
      layer: 'dependency',
      origin: 'jelly',
      provenance: [{ origin: 'jelly', technique: DEP_JELLY_TECHNIQUE }],
      roles,
      payload: {
        index: f,
        file: identity.file,
        package: identity.package,
        version: identity.version,
        inApp: identity.package === '<app>',
        moduleNode: `c:${moduleFn}`,
      },
      expandable: (neighbourFiles.get(f) ?? 0) > 0,
    });
  }

  return {
    kind: 'dependency',
    nodes,
    edges,
    budget: {
      nodeCap: maxNodes,
      edgeCap: maxEdges,
      hops,
      truncated: cappedEdges > 0,
      omitted: { capped: 0, unlocated: 0, danglingEdges: 0, cappedEdges },
    },
  };
}
