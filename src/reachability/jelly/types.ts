/**
 * TypeScript mirrors of the Jelly JSON outputs that Marabou consumes. These
 * follow Jelly 0.13's `lib/typings/callgraph` and the `--matches-file` /
 * `--reachable-file` shapes, verified empirically against the installed Jelly.
 */

/**
 * A source location string.
 *  - In the call graph: `"<fileIndex>:<startLine>:<startCol>:<endLine>:<endCol>"`
 *    where `<fileIndex>` indexes into `JellyCallGraph.files`. Line/col may be `?`.
 *  - In `matches.json`: an ABSOLUTE `"<file>:<sl>:<sc>:<el>:<ec>"`.
 */
export type LocationJSON = string;

export interface JellyCallGraph {
  /** Entry files passed to Jelly (relative to basedir). */
  entries?: string[];
  /** All analyzed files, relative to basedir; indexed by call-graph locations. */
  files: string[];
  /** functionIndex -> location. */
  functions: Record<string, LocationJSON>;
  /** callIndex -> location. */
  calls: Record<string, LocationJSON>;
  /** Edges between functions: [callerFunctionIndex, calleeFunctionIndex]. */
  fun2fun: Array<[number, number]>;
  /** Edges from a call site to a callee function: [callIndex, functionIndex]. */
  call2fun: Array<[number, number]>;
  /** Locations Jelly ignored (unresolved/excluded). */
  ignore?: LocationJSON[];
}

/** `matches.json`: Jelly vulnerability id -> absolute location strings. */
export type JellyMatches = Record<string, LocationJSON[]>;

/** `reachable.json`: packages and modules reached during analysis. */
export interface JellyReachable {
  packages: Array<{ name: string; version: string }>;
  modules: Array<{ moduleName: string; package: { name: string; version: string } }>;
}

/** Aggregated result of one Jelly run. */
export interface JellyRunResult {
  callGraph: JellyCallGraph;
  matches: JellyMatches;
  reachable: JellyReachable;
  /** Jelly's captured stderr/stdout log (for diagnostics surfacing). */
  log: string;
  /** Analysis error/warning counts parsed from the log, when available. */
  analysisErrors: number;
  analysisWarnings: number;
  /**
   * Locations (`file:line:col`) of unresolved DYNAMIC module loads
   * (`Unhandled 'require'`/`'import'`) parsed from the log. Unlike the aggregate
   * `analysisWarnings` (dominated by dynamic property/method access, which cannot
   * load a package), these are the only warnings that could hide a package load —
   * so they, not the total, drive the over-approximation gate.
   */
  dynamicLoadSites: LocationJSON[];
  /** True if the analysis was cut short (timeout), so the call graph is partial. */
  truncated: boolean;
  /**
   * True if `--approx` was requested but had to be dropped: approx concretely
   * interprets library code and can hard-crash Jelly's Node process (e.g.
   * `react-csv`'s `new Blob(...)` aborts Node 22 with a native assertion). Since
   * approx only ADDS call-graph edges (over-approximation-safe), Marabou falls
   * back to a plain static run rather than failing the analysis — recall on
   * dynamic code is slightly reduced, but no path is hidden and no verdict is
   * downgraded. Surfaced (never silent) so the reduced recall is visible.
   */
  approxDropped: boolean;
  /**
   * WHY approx was dropped, when it was. `approxDropped` alone says that recall
   * on dynamic code is reduced but not what to do about it, and the remedies are
   * opposite: `timeout` wants a bigger `--approx-timeout`, `os-oom` wants a
   * SMALLER footprint (never a bigger cap), `heap-cap` wants a bigger one, and
   * `native-abort` is not a memory problem at all. Undefined when approx was not
   * dropped. Mirrors `JellyFailureKind`, kept as a string union so the report
   * shape stays serializable.
   */
  approxDroppedReason?: 'timeout' | 'heap-pressure' | 'heap-cap' | 'os-oom' | 'native-abort' | 'silent-exit' | 'unknown';
  /**
   * Path to the value-flow artifact Jelly serialized (`--dataflow-json`), when it
   * was requested AND the run actually produced it. Absent means "no artifact" —
   * a caller must fall back to solving the value flow itself rather than assume
   * the file is there (an approx crash, a timeout or an older Jelly all yield
   * nothing here).
   */
  dataflowArtifact?: string;
}
