import { toReportPath } from '../../util/report-paths.js';
import path from 'node:path';
import {
  ANONYMOUS_FUNCTION,
  APP_PACKAGE_SENTINEL,
  APP_VERSION_SENTINEL,
  type EvidenceStep,
  type FunctionIdentity,
} from '../../core/index.js';
import type { JellyCallGraph } from '../jelly/types.js';
import { frameworkTechnique, type FrameworkInvocation } from '../framework/registry.js';

/** A parsed location: file token + optional span. */
export interface ParsedLoc {
  /** Raw file token: a numeric index (call-graph) or a path (matches). */
  fileToken: string;
  startLine: number | null;
  startCol: number | null;
  endLine: number | null;
  endCol: number | null;
}

const LOC_RE = /^(.*):(\d+|\?):(\d+|\?):(\d+|\?):(\d+|\?)$/;

export function parseLoc(loc: string): ParsedLoc | undefined {
  const m = LOC_RE.exec(loc);
  if (!m) return undefined;
  const num = (s: string): number | null => (s === '?' ? null : Number(s));
  return {
    fileToken: m[1]!,
    startLine: num(m[2]!),
    startCol: num(m[3]!),
    endLine: num(m[4]!),
    endCol: num(m[5]!),
  };
}

/** Split a path at the LAST `node_modules/` and extract the package + inner path. */
export function packageForPath(
  relOrAbsPath: string,
): { pkg: string; fileInPackage: string } | undefined {
  const norm = relOrAbsPath.replace(/\\/g, '/');
  const idx = norm.lastIndexOf('node_modules/');
  if (idx === -1) return undefined;
  const after = norm.slice(idx + 'node_modules/'.length);
  const parts = after.split('/');
  if (parts.length === 0) return undefined;
  let pkg: string;
  let rest: string[];
  if (parts[0]!.startsWith('@')) {
    if (parts.length < 2) return undefined;
    pkg = `${parts[0]}/${parts[1]}`;
    rest = parts.slice(2);
  } else {
    pkg = parts[0]!;
    rest = parts.slice(1);
  }
  return { pkg, fileInPackage: rest.join('/') };
}

/**
 * A call edge a framework performs but JavaScript never expresses — a React
 * Native handler invoked across the JSI boundary, a registered root component
 * rendered by the runtime. Produced by `framework/invocations.ts` from the
 * declarative models in `framework/registry.ts`.
 */
export interface FrameworkCallEdge {
  caller: { file: string; startLine: number; startCol: number; endLine: number; endCol: number };
  callee: { file: string; startLine: number; startCol: number; endLine: number; endCol: number };
  /** The construct asserting the call (JSX attribute, registration call) — where to look. */
  site?: { file: string; startLine: number; startCol: number; endLine: number; endCol: number };
  /**
   * The registry entry that justified this edge — its framework, its label, and
   * the DOCUMENTED GUARANTEE it cites.
   *
   * REQUIRED, deliberately. `FrameworkEdge` (the producer type in
   * `framework/invocations.ts`) has always carried this, and this interface has
   * always omitted it — so the model arrived at the constructor and was thrown
   * away, and TypeScript's width subtyping made the loss invisible. An OPTIONAL
   * field would preserve exactly that invisibility.
   */
  model: FrameworkInvocation;
}

/** One framework model's claim over a resolved (caller, callee) edge. */
export interface FrameworkEdgeClaim {
  model: FrameworkInvocation;
  /**
   * Jelly's own call graph ALREADY contained this edge — the model corroborates
   * an observed call rather than asserting an unobserved one.
   *
   * Worth distinguishing because the constructor guards the `adj` push with
   * `!list.includes(to)` but recorded the synthetic marker unconditionally, so a
   * fully-traced-in-JavaScript path could be reported as framework-mediated and
   * have its evidence prose downgraded for no reason.
   */
  corroborated: boolean;
}

/** A call site's full span, in Jelly's coordinates (1-based lines and columns). */
export interface CallSpan {
  startLine: number;
  startCol: number;
  endLine: number;
  endCol: number;
}

function callSpanKey(s: CallSpan): string {
  return `${s.startLine}:${s.startCol}:${s.endLine}:${s.endCol}`;
}

/** A framework edge endpoint → the ParsedLoc shape `enclosingFunction` expects. */
function toParsedLoc(s: FrameworkCallEdge['caller']): ParsedLoc {
  return {
    fileToken: s.file,
    startLine: s.startLine,
    startCol: s.startCol,
    endLine: s.endLine,
    endCol: s.endCol,
  };
}

interface FnRecord {
  index: number;
  /** Resolved absolute path of the file containing the function. */
  absFile: string;
  loc: ParsedLoc;
}

/** A node in a serialized (UI-navigable) call-graph subgraph. */
export interface SerializedCallGraphNode {
  /** The Jelly function index (stable within one analysis). */
  id: number;
  identity: FunctionIdentity;
  /** True if the node lies on a traced entry→call-site evidence path. */
  onEvidencePath: boolean;
  /** True if the function belongs to the app's own source (not a dependency). */
  inApp: boolean;
  /** True if the node has neighbors omitted from this bounded subgraph. */
  expandable: boolean;
}

/** A bounded, focused call-graph subgraph for the finding-detail UI. */
export interface SerializedCallGraph {
  nodes: SerializedCallGraphNode[];
  edges: { from: number; to: number }[];
}

/**
 * A queryable model over a Jelly call graph, rooted at configurable entry
 * functions, exposing reachability, enclosing-function lookup, FunctionIdentity
 * mapping, and ambiguity (unresolved-call) signals.
 */
export class CallGraphModel {
  private readonly fns = new Map<number, FnRecord>();
  /** absFile -> its functions, in insertion order — scopes enclosingFunction's
   *  containment scan to one file instead of ALL functions (O(F) → O(F/files)). */
  private readonly fnsByFile = new Map<string, FnRecord[]>();
  /** `absFile\0span` -> first function index with that exact span — O(1) exact
   *  enclosing-fn lookup (the common case: Jelly matches give the fn loc). */
  private readonly fnExact = new Map<string, number>();
  /** functionIndex -> callee functionIndices. */
  private readonly adj = new Map<number, number[]>();
  /** Files by index, resolved to absolute paths. */
  private readonly absFiles: string[];

  /**
   * `from\0to` -> every framework model that justifies that edge.
   *
   * A Map, not a Set: the same (caller, callee) can be justified by several
   * models at once — `entry-default-export` and a `registerComponent`
   * `call-arg` both connect an entry module's scope to the root component — and
   * collapsing them to a boolean answers "was a framework involved?" while
   * losing "which contract, and on what documented grounds?", which is the
   * question worth answering.
   */
  private readonly syntheticEdges = new Map<string, FrameworkEdgeClaim[]>();

  /** `caller\0callee` -> caller spans holding that call. Lazy (see `edgeCallSites`). */
  private callSitesByEdge?: Map<string, CallSpan[]>;
  /** Framework-edge call spans, recorded eagerly — Jelly never saw these calls,
   *  so they cannot come from `call2fun`; the construct's own span is the site. */
  private readonly frameworkCallSpans = new Map<string, CallSpan>();
  /** Lazy: function index -> file index, for every module ("top level") function. */
  private moduleFns?: Map<number, number>;
  /** Lazy: absFile -> its module function index. */
  private moduleByFile?: Map<string, number>;

  constructor(
    private readonly cg: JellyCallGraph,
    private readonly projectPath: string,
    /** packageName -> resolved version (from reachable.json + lockfile). */
    private readonly versions: Map<string, string>,
    /**
     * Framework-mediated call edges (see `framework/registry.ts`). A React Native
     * handler is invoked by the runtime across the JSI boundary, so Jelly's call
     * graph has no edge to it and the BFS stops — these restore the ones the
     * framework's own contract guarantees. Locations are resolved to function
     * indices here, after the span indices are built.
     *
     * Edges only ADD reachability, so they can never produce a false
     * `not-reachable`; an unresolvable endpoint is skipped rather than guessed.
     */
    frameworkEdges: FrameworkCallEdge[] = [],
  ) {
    this.absFiles = cg.files.map((f) => path.resolve(projectPath, f));

    for (const [idxStr, loc] of Object.entries(cg.functions)) {
      const parsed = parseLoc(loc);
      if (!parsed) continue;
      const fileIdx = Number(parsed.fileToken);
      const absFile = this.absFiles[fileIdx];
      if (absFile === undefined) continue;
      const rec: FnRecord = { index: Number(idxStr), absFile, loc: parsed };
      this.fns.set(rec.index, rec);
      let byFile = this.fnsByFile.get(absFile);
      if (!byFile) this.fnsByFile.set(absFile, (byFile = []));
      byFile.push(rec);
      const exactKey = `${absFile}\0${spanKey(parsed)}`;
      if (!this.fnExact.has(exactKey)) this.fnExact.set(exactKey, rec.index); // first wins
    }
    for (const [a, b] of cg.fun2fun) {
      let list = this.adj.get(a);
      if (!list) this.adj.set(a, (list = []));
      list.push(b);
    }

    // What Jelly itself observed, captured BEFORE any framework edge is added —
    // this is what `corroborated` is measured against.
    const jellyEdges = new Set(cg.fun2fun.map(([a, b]) => `${a}\0${b}`));

    // Framework edges last: the span indices above are what resolve their
    // endpoints. An endpoint Jelly never saw (a file outside the analysis scope,
    // a function it did not record) simply yields no edge.
    for (const edge of frameworkEdges) {
      const from = this.enclosingFunction(edge.caller.file, toParsedLoc(edge.caller));
      const to = this.enclosingFunction(edge.callee.file, toParsedLoc(edge.callee));
      if (from === undefined || to === undefined || from === to) continue;
      let list = this.adj.get(from);
      if (!list) this.adj.set(from, (list = []));
      // Corroboration is about JELLY having observed the call, so it is read
      // from the ORIGINAL `fun2fun` set — not from `adj`, which by this point
      // may already carry an edge an EARLIER framework model just added. Testing
      // `adj` would make the second model to claim a pair look like it was
      // confirming an observation when it was only agreeing with another model.
      const key = `${from}\0${to}`;
      const corroborated = jellyEdges.has(key);
      if (!list.includes(to)) list.push(to);
      const claims = this.syntheticEdges.get(key);
      if (claims) claims.push({ model: edge.model, corroborated });
      else this.syntheticEdges.set(key, [{ model: edge.model, corroborated }]);
      // The invoking CONSTRUCT's line (the JSX attribute, the call argument) is
      // this edge's call site — there is no `call2fun` entry to recover it from,
      // because the runtime, not the JavaScript, performs the call.
      // Without a construct span (an older producer), only the enclosing
      // function's first line is known — recorded with no columns, so nothing
      // pretends to quote the construct.
      const site = edge.site ?? {
        startLine: edge.caller.startLine,
        startCol: 0,
        endLine: edge.caller.startLine,
        endCol: 0,
      };
      if (site.startLine > 0) {
        this.frameworkCallSpans.set(`${from}\0${to}`, {
          startLine: site.startLine,
          startCol: site.startCol,
          endLine: site.endLine,
          endCol: site.endCol,
        });
      }
    }
  }

  /**
   * `caller\0callee` -> the lines in the caller holding that call, ascending.
   *
   * Built from `call2fun` (call site -> callee) joined with `calls` (call site ->
   * location) — data the model already parses but used only for the ambiguity
   * gate. Without it a path hop can only report the enclosing function's
   * DECLARATION line, which for module-level code is line 1: the license header,
   * not the call. Lazy, because a run that never renders a path should not pay
   * the per-call enclosing-function lookup.
   */
  private edgeCallSites(): Map<string, CallSpan[]> {
    if (this.callSitesByEdge) return this.callSitesByEdge;
    const idx = new Map<string, CallSpan[]>();
    const push = (key: string, site: CallSpan): void => {
      let sites = idx.get(key);
      if (!sites) idx.set(key, (sites = []));
      if (!sites.some((s) => callSpanKey(s) === callSpanKey(site))) sites.push(site);
    };
    for (const [callIdx, callee] of this.cg.call2fun) {
      const locString = this.cg.calls[String(callIdx)];
      if (locString === undefined) continue;
      const parsed = parseLoc(locString);
      if (!parsed || parsed.startLine == null) continue;
      const absFile = this.absFiles[Number(parsed.fileToken)];
      if (absFile === undefined) continue;
      const caller = this.enclosingFunction(absFile, parsed);
      if (caller === undefined) continue;
      push(`${caller}\0${callee}`, {
        startLine: parsed.startLine,
        startCol: parsed.startCol ?? 0,
        endLine: parsed.endLine ?? parsed.startLine,
        endCol: parsed.endCol ?? 0,
      });
    }
    for (const [key, site] of this.frameworkCallSpans) push(key, site);
    for (const sites of idx.values()) sites.sort((a, b) => a.startLine - b.startLine || a.startCol - b.startCol);
    this.callSitesByEdge = idx;
    return idx;
  }

  /**
   * Every site in `caller` that calls `callee`, as full spans (Jelly's 1-based
   * lines and columns), in source order. Empty when none is known.
   */
  callSiteSpansBetween(caller: number, callee: number): readonly CallSpan[] {
    return this.edgeCallSites().get(`${caller}\0${callee}`) ?? [];
  }

  /**
   * Whether `idx` is a module's top-level "function" — the node Jelly uses both
   * for a file's top-level code and as the TARGET of every import/require of it.
   *
   * Exact, not heuristic: both of Jelly's serializers (`saveCallGraph`,
   * `callGraphToJSON`) emit `functions` as `[...functionInfos, ...modules]` and
   * `files` in that same module order, so file `i`'s module is function
   * `nFunctions - files.length + i`. The span check (the module contains every
   * other function in its file) is a guard against a graph not produced by
   * those serializers — a hand-built one simply has no module functions.
   */
  isModuleFunction(idx: number): boolean {
    return this.moduleFileIndices().has(idx);
  }

  /** The file index of module function `idx`, or undefined if it is not one. */
  moduleFileOf(idx: number): number | undefined {
    return this.moduleFileIndices().get(idx);
  }

  /** The module function of the file holding function `idx` (itself, for a module). */
  moduleOfFunction(idx: number): number | undefined {
    const fn = this.fns.get(idx);
    if (!fn) return undefined;
    this.moduleFileIndices();
    return this.moduleByFile!.get(fn.absFile);
  }

  /** Absolute path of file `fileIdx`. */
  absFileAt(fileIdx: number): string | undefined {
    return this.absFiles[fileIdx];
  }

  private moduleFileIndices(): Map<number, number> {
    if (this.moduleFns) return this.moduleFns;
    const out = new Map<number, number>();
    const byFile = new Map<string, number>();
    const n = Object.keys(this.cg.functions).length;
    const first = n - this.cg.files.length;
    for (let fileIdx = 0; first >= 0 && fileIdx < this.cg.files.length; fileIdx++) {
      const rec = this.fns.get(first + fileIdx);
      if (!rec || rec.absFile !== this.absFiles[fileIdx]) continue;
      const siblings = this.fnsByFile.get(rec.absFile) ?? [];
      if (siblings.every((f) => spanContains(rec.loc, f.loc))) {
        out.set(rec.index, fileIdx);
        byFile.set(rec.absFile, rec.index);
      }
    }
    this.moduleFns = out;
    this.moduleByFile = byFile;
    return out;
  }

  /**
   * Where `caller` calls `callee`: the first such line, and how many distinct
   * sites there are. A count above 1 is real ambiguity — the BFS proves the edge
   * exists, not which site carried it — so it is surfaced rather than reduced to
   * the first line silently.
   */
  callSiteBetween(caller: number, callee: number): { line: number; count: number } | undefined {
    const sites = this.edgeCallSites().get(`${caller}\0${callee}`);
    const first = sites?.[0];
    if (first === undefined) return undefined;
    // Distinct LINES, as before: the evidence path reports lines, and two calls
    // on one line are one place to look.
    return { line: first.startLine, count: new Set(sites!.map((s) => s.startLine)).size };
  }

  /**
   * Whether a traced path crosses a framework-mediated edge — i.e. part of it is
   * asserted by a framework model rather than observed by Jelly. Surfaced in the
   * verdict reason so the evidence never overstates what was proven.
   */
  pathUsesFrameworkEdge(indices: number[]): boolean {
    for (let i = 1; i < indices.length; i++) {
      if (this.syntheticEdges.has(`${indices[i - 1]}\0${indices[i]}`)) return true;
    }
    return false;
  }

  /**
   * DISTINCT (caller, callee) pairs a framework model justified.
   *
   * Not the number of proposals: several constructs routinely land on one edge —
   * nine JSX handlers in one component all resolve to the same enclosing
   * function pair, so nine proposals become one edge. Comparing this against the
   * scan's proposal count reads as "8 failed to resolve" when nothing failed.
   * `frameworkClaimCount` is the other half.
   */
  get frameworkEdgeCount(): number {
    return this.syntheticEdges.size;
  }

  /** Total model CLAIMS across all edges — comparable to the scan's proposals. */
  get frameworkClaimCount(): number {
    let n = 0;
    for (const claims of this.syntheticEdges.values()) n += claims.length;
    return n;
  }

  /**
   * Every framework model justifying the edge `caller -> callee`, or undefined
   * when no model does.
   *
   * This is the provenance `pathUsesFrameworkEdge` reduces to a boolean: the
   * framework, its label, and the documentation it cites. NOTE that a claim may
   * be `corroborated`, meaning Jelly observed the same call independently — such
   * an edge is NOT evidence of framework mediation, however many models justify
   * it.
   */
  frameworkClaimsFor(caller: number, callee: number): FrameworkEdgeClaim[] | undefined {
    return this.syntheticEdges.get(`${caller}\0${callee}`);
  }

  /**
   * Entry functions = the module-scope function of each entry file (the widest
   * span in that file). Rooting BFS here captures everything the module executes
   * on load plus what it transitively calls; Jelly's external-callback edges
   * connect framework-invoked component lifecycle handlers.
   */
  entryFunctionIndices(entryAbsFiles: string[]): number[] {
    const entrySet = new Set(entryAbsFiles.map((f) => path.resolve(f)));
    const widestPerFile = new Map<string, FnRecord>();
    for (const fn of this.fns.values()) {
      if (!entrySet.has(fn.absFile)) continue;
      const cur = widestPerFile.get(fn.absFile);
      if (!cur || spanWider(fn.loc, cur.loc)) widestPerFile.set(fn.absFile, fn);
    }
    return [...widestPerFile.values()].map((f) => f.index);
  }

  /** BFS reachable set + parent map from the given roots. */
  computeReachable(roots: number[]): { reachable: Set<number>; parent: Map<number, number> } {
    const reachable = new Set<number>();
    const parent = new Map<number, number>();
    const queue = [...roots];
    for (const r of roots) reachable.add(r);
    // Index cursor instead of shift() — same FIFO order, O(1) dequeue (shift is
    // O(n) → O(F²) BFS on a large call graph).
    let head = 0;
    while (head < queue.length) {
      const n = queue[head++]!;
      for (const next of this.adj.get(n) ?? []) {
        if (reachable.has(next)) continue;
        reachable.add(next);
        parent.set(next, n);
        queue.push(next);
      }
    }
    return { reachable, parent };
  }

  /**
   * Find the function that encloses an absolute-path location: prefer an exact
   * span match (Jelly's matches give the enclosing function location directly),
   * otherwise the smallest-span function in the same file that contains it.
   */
  enclosingFunction(absFile: string, loc: ParsedLoc): number | undefined {
    const target = path.resolve(absFile);
    // Exact enclosing-fn match (the common case) — O(1) via the span index.
    const exact = this.fnExact.get(`${target}\0${spanKey(loc)}`);
    if (exact !== undefined) return exact;
    // Else the smallest-span function in the same file that contains it — scan
    // only that file's functions, in insertion order (same tie-break as before).
    let best: FnRecord | undefined;
    for (const fn of this.fnsByFile.get(target) ?? []) {
      if (spanContains(fn.loc, loc) && (!best || spanWider(best.loc, fn.loc))) best = fn;
    }
    return best?.index;
  }

  /** Resolve a matches.json location string to its enclosing function index. */
  enclosingFunctionForLocString(locString: string): number | undefined {
    const parsed = parseLoc(locString);
    if (!parsed) return undefined;
    // In matches.json the fileToken is an absolute path.
    return this.enclosingFunction(parsed.fileToken, parsed);
  }

  /** FunctionIdentity for a function index. */
  identityOf(index: number): FunctionIdentity {
    const fn = this.fns.get(index);
    if (!fn) {
      return {
        package: APP_PACKAGE_SENTINEL,
        version: APP_VERSION_SENTINEL,
        file: '<unknown>',
        functionName: ANONYMOUS_FUNCTION,
        line: -1,
      };
    }
    const pkgInfo = packageForPath(fn.absFile);
    if (pkgInfo) {
      return {
        package: pkgInfo.pkg,
        version: this.versions.get(pkgInfo.pkg) ?? 'unknown',
        file: pkgInfo.fileInPackage,
        functionName: ANONYMOUS_FUNCTION,
        line: fn.loc.startLine ?? -1,
      };
    }
    return {
      package: APP_PACKAGE_SENTINEL,
      version: APP_VERSION_SENTINEL,
      file: toReportPath(fn.absFile, this.projectPath),
      functionName: ANONYMOUS_FUNCTION,
      line: fn.loc.startLine ?? -1,
    };
  }

  /** Reconstruct an entry→target path as function indices using the parent map. */
  pathIndicesTo(target: number, parent: Map<number, number>): number[] {
    const chain: number[] = [];
    let cur: number | undefined = target;
    const seen = new Set<number>();
    while (cur !== undefined && !seen.has(cur)) {
      seen.add(cur);
      chain.push(cur);
      cur = parent.get(cur);
    }
    chain.reverse();
    return chain;
  }

  /**
   * Reconstruct an entry→target path using the parent map. Each hop carries its
   * function identity AND the line where it calls the next hop, so a reader lands
   * on the call rather than on the enclosing function's declaration. The terminal
   * hop has no next call; its real position is the finding's `callSite`.
   */
  pathTo(target: number, parent: Map<number, number>): EvidenceStep[] {
    const indices = this.pathIndicesTo(target, parent);
    return indices.map((idx, i) => {
      const step: EvidenceStep = this.identityOf(idx);
      const next = indices[i + 1];
      if (next === undefined) return step;
      const site = this.callSiteBetween(idx, next);
      // A framework-mediated hop is worth naming even when the call site could
      // not be resolved, so `via` is computed independently of `site`. Only
      // claims that are NOT corroborated count: an edge Jelly observed for
      // itself was traced, not modelled.
      const via = (this.frameworkClaimsFor(idx, next) ?? [])
        .filter((c) => !c.corroborated)
        .map((c) => frameworkTechnique(c.model));
      if (!site) return via.length > 0 ? { ...step, via } : step;
      return {
        ...step,
        callLine: site.line,
        ...(site.count > 1 ? { callSites: site.count } : {}),
        ...(via.length > 0 ? { via } : {}),
      };
    });
  }

  /** Reverse adjacency (callee → callers), built lazily from fun2fun. */
  private reverseAdj(): Map<number, number[]> {
    const radj = new Map<number, number[]>();
    for (const [a, b] of this.cg.fun2fun) {
      let list = radj.get(b);
      if (!list) radj.set(b, (list = []));
      list.push(a);
    }
    return radj;
  }

  /**
   * Build a bounded, focused subgraph for the UI: the entry→target evidence
   * path(s) plus a `hops`-deep neighborhood (callers + callees), capped at
   * `maxNodes`. Node ids are the Jelly function indices. Nodes with neighbors
   * left out are flagged `expandable`.
   */
  serializeSubgraph(
    targets: number[],
    parent: Map<number, number>,
    hops = 2,
    maxNodes = 150,
  ): SerializedCallGraph {
    const pathNodes = new Set<number>();
    for (const t of targets) for (const idx of this.pathIndicesTo(t, parent)) pathNodes.add(idx);
    for (const t of targets) pathNodes.add(t);

    const radj = this.reverseAdj();
    const include = new Set<number>(pathNodes);
    let frontier = [...pathNodes];
    for (let h = 0; h < hops && include.size < maxNodes; h++) {
      const next: number[] = [];
      for (const n of frontier) {
        for (const m of [...(this.adj.get(n) ?? []), ...(radj.get(n) ?? [])]) {
          if (!include.has(m)) {
            include.add(m);
            next.push(m);
          }
        }
      }
      frontier = next;
    }

    // Cap, but never drop path nodes (the evidence must stay intact).
    const capped = new Set([...include].slice(0, maxNodes));
    for (const p of pathNodes) capped.add(p);

    const nodes: SerializedCallGraphNode[] = [];
    for (const i of capped) {
      if (!this.fns.has(i)) continue;
      const identity = this.identityOf(i);
      const neighbors = [...(this.adj.get(i) ?? []), ...(radj.get(i) ?? [])];
      nodes.push({
        id: i,
        identity,
        onEvidencePath: pathNodes.has(i),
        inApp: identity.package === APP_PACKAGE_SENTINEL,
        expandable: neighbors.some((n) => !capped.has(n)),
      });
    }

    const nodeSet = new Set(nodes.map((n) => n.id));
    const edges: { from: number; to: number }[] = [];
    for (const [a, b] of this.cg.fun2fun) if (nodeSet.has(a) && nodeSet.has(b)) edges.push({ from: a, to: b });
    return { nodes, edges };
  }

  /**
   * Outgoing edges of `idx` as they exist in the SOLVED graph — Jelly's own plus
   * every framework edge resolved into it.
   *
   * `serializeSubgraph` reads `cg.fun2fun` instead, which is why the graph the UI
   * receives has always been missing exactly the edges Marabou contributes: a
   * node placed on the evidence path BY a framework edge arrives disconnected.
   */
  calleesOf(idx: number): readonly number[] {
    return this.adj.get(idx) ?? [];
  }

  /** Callers of `idx` in the solved graph (framework edges included). */
  callersOf(idx: number): readonly number[] {
    return this.reverseAdj().get(idx) ?? [];
  }

  /** Every function index the model knows, for bounded expansion. */
  hasFunction(idx: number): boolean {
    return this.fns.has(idx);
  }

  /** Where function `idx` is declared: absolute file + Jelly's (1-based) span. */
  sourceSpanOf(idx: number): { absFile: string; loc: ParsedLoc } | undefined {
    const fn = this.fns.get(idx);
    return fn ? { absFile: fn.absFile, loc: fn.loc } : undefined;
  }

  /** Enclosing function indices for a spec's match locations. */
  matchFunctionIndices(matchLocs: string[]): number[] {
    const set = new Set<number>();
    for (const loc of matchLocs) {
      const fn = this.enclosingFunctionForLocString(loc);
      if (fn !== undefined) set.add(fn);
    }
    return [...set];
  }

  /**
   * Count call sites that are reachable from the entries but have ZERO resolved
   * callees — i.e. dynamic dispatch / dynamic require the analysis could not
   * resolve. This is the over-approximation ambiguity signal: when > 0, a
   * "not-reachable" candidate must be downgraded to "unknown".
   */
  reachableUnresolvedCallCount(reachable: Set<number>): number {
    const resolvedCalls = new Set<number>();
    for (const [callIdx] of this.cg.call2fun) resolvedCalls.add(callIdx);

    let count = 0;
    for (const [idxStr, locString] of Object.entries(this.cg.calls)) {
      const callIdx = Number(idxStr);
      if (resolvedCalls.has(callIdx)) continue; // has at least one callee
      const parsed = parseLoc(locString);
      if (!parsed) continue;
      const fileIdx = Number(parsed.fileToken);
      const absFile = this.absFiles[fileIdx];
      if (absFile === undefined) continue;
      const enclosing = this.enclosingFunction(absFile, parsed);
      if (enclosing !== undefined && reachable.has(enclosing)) count++;
    }
    return count;
  }

  /** True if any analyzed file belongs to the given package. */
  packageAppearsInFiles(pkg: string): boolean {
    for (const absFile of this.absFiles) {
      const info = packageForPath(absFile);
      if (info?.pkg === pkg) return true;
    }
    return false;
  }
}

// --- span helpers ----------------------------------------------------------

/** Stable key for the exact-span index — matches spanEquals's four fields. */
function spanKey(loc: ParsedLoc): string {
  return `${loc.startLine}:${loc.startCol}:${loc.endLine}:${loc.endCol}`;
}

function spanEquals(a: ParsedLoc, b: ParsedLoc): boolean {
  return (
    a.startLine === b.startLine &&
    a.startCol === b.startCol &&
    a.endLine === b.endLine &&
    a.endCol === b.endCol
  );
}

/** True if `outer` strictly or equally contains `inner`. */
function spanContains(outer: ParsedLoc, inner: ParsedLoc): boolean {
  if (outer.startLine === null || inner.startLine === null) return false;
  const startOk =
    outer.startLine < inner.startLine ||
    (outer.startLine === inner.startLine && (outer.startCol ?? 0) <= (inner.startCol ?? 0));
  if (!startOk) return false;
  if (outer.endLine === null || inner.endLine === null) return outer.endLine === null;
  const endOk =
    outer.endLine > inner.endLine ||
    (outer.endLine === inner.endLine && (outer.endCol ?? Infinity) >= (inner.endCol ?? Infinity));
  return endOk;
}

/** True if span `a` is wider than span `b`. */
function spanWider(a: ParsedLoc, b: ParsedLoc): boolean {
  const sizeA = spanSize(a);
  const sizeB = spanSize(b);
  return sizeA > sizeB;
}

function spanSize(l: ParsedLoc): number {
  if (l.startLine === null || l.endLine === null) return 0;
  return (l.endLine - l.startLine) * 10000 + ((l.endCol ?? 0) - (l.startCol ?? 0));
}
