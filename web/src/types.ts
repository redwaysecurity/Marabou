// Types mirrored from the server's typed JSON. The server is the source of truth.

export type Verdict = 'reachable' | 'used-in-app' | 'unknown' | 'not-reachable';

/** Machine-readable cause of an `unknown` verdict — mirrors `UnknownCause` in
 *  `src/core/verdict.ts`. Lets the UI badge, group and filter unknowns. */
export type UnknownCause =
  | 'no-entry-points'
  | 'called-in-dependency'
  | 'dynamic-load-possible'
  | 'loaded-no-match'
  | 'reduced-scope'
  | 'framework-internal';

/** Structured cause + next action for an `unknown` (mirrors `UnknownReason`). */
export interface UnknownReason {
  cause: UnknownCause;
  nextStep: string;
}
export type VexStatus = 'under_investigation' | 'affected' | 'not_affected' | 'fixed';

export interface Vulnerability {
  osvId: string;
  aliases: string[];
  summary: string;
}

export interface Dependency {
  name: string;
  version: string;
  isDirect: boolean;
  scope: 'prod' | 'dev';
  vulnerabilities: Vulnerability[];
}

export interface InventoryReport {
  project: string;
  lockfileType: string;
  dependencyCount: number;
  vulnerableCount: number;
  dependencies: Dependency[];
}

export interface Project {
  id: string;
  name: string;
  rootPath: string;
  /** Packages that ARE the app (a micro-frontend's private packages), not deps. */
  appPackages: string[];
  /** package.json scripts analysed as app runtime (a custom production server). */
  runtimeScripts: string[];
  servedDirs?: string[];
  /** Declared deployment; null = self-hosted (the conservative default). */
  deployment: 'self-hosted' | 'managed' | null;
  hostOs: 'windows' | 'linux' | 'macos' | null;
  /** `analyze` = also run a Jelly pass per npm script that loads a vulnerable package. */
  scriptAnalysis: 'analyze' | null;
  /** The stored taint tier (localStorage / sessionStorage reads; review level). Default true. */
  storageSources?: boolean;
  /** Per-project approx budget in seconds; null = the server's default (300). */
  approxTimeoutSec: number | null;
  /**
   * Per-module watchdog inside the approx pass, in seconds. null = Jelly's own
   * default (120); **0 = watchdog off**. Bounds ONE wedged file; the budget above
   * bounds the whole pass and cannot substitute for it.
   */
  approxModuleTimeoutSec: number | null;
  /**
   * Per-project bound on Jelly's points-to fixpoint. null = the server's default
   * (3); **0 = unbounded**. Lower = less memory, less recall.
   */
  maxIndirections: number | null;
  /** Per-project cap on a package's analysis scope (prod path + dependents). null = the server's default (6); **0 = no cap**. */
  maxScopePackages: number | null;
  createdAt: string;
}

export interface ProjectWithCounts extends Project {
  statusCounts: Record<VexStatus, number>;
  /** Confirmed-exploitable findings from the deep analysis. */
  confirmedCount: number;
  /** Latest finding per (package, advisory) partitioned by verdict tier — each
   *  counted once. `exploitable` === `confirmedCount`. For the dashboard card. */
  verdictCounts: { exploitable: number; reachable: number; unknown: number; notReachable: number };
  /** When the project was most recently scanned (null if never). */
  lastScannedAt: string | null;
  /** The newest package analysis: when it started, and `running` while any
   *  analysis of the project is queued or running. Null when none ever ran;
   *  absent from a server not yet restarted after this field was added. */
  lastAnalysis?: { at: string; status: 'done' | 'running' | 'failed' } | null;
}

/** A vulnerability's exploitability state within one scan (for scan diffs). */
export interface ScanDiffState {
  verdict: Verdict;
  taintStatus: TaintStatus | null;
  confirmed: boolean;
}

/** One vulnerability's presence/state across two compared scans. */
export interface ScanDiffEntry {
  package: string;
  advisoryId: string;
  aliases: string[];
  vulnerableSymbol: string | null;
  base: ScanDiffState | null;
  head: ScanDiffState | null;
}

/** Diff of two scan sessions. */
export interface ScanDiff {
  base: Scan;
  head: Scan;
  added: ScanDiffEntry[];
  removed: ScanDiffEntry[];
  changed: ScanDiffEntry[];
  unchangedCount: number;
}

/** One scan session in a project's history. */
export interface Scan {
  id: string;
  createdAt: string;
  lockfileType: string;
  dependencyCount: number;
  vulnerableCount: number;
  /** Code-version correlation (best-effort; null when unavailable). */
  gitCommit: string | null;
  gitBranch: string | null;
  gitDirty: boolean | null;
  lockfileHash: string | null;
}

/**
 * One scan as a point on the history chart — mirrors `ScanTrendPoint` in
 * `src/server/repo.ts`. The finding counts are deduplicated by
 * (package, advisory) within the scan, the same rule the triage list applies,
 * so the chart and the table agree for any given scan.
 *
 * `analyzed: false` means no deep analysis ran against this scan. Its zeros are
 * NOT findings — the chart must draw a gap there, because a dip to zero reads
 * as good news.
 */
export interface ScanTrendPoint extends Scan {
  analyzed: boolean;
  confirmedCount: number;
  reachableCount: number;
  unknownCount: number;
  notReachableCount: number;
}

/**
 * The workspace's vulnerability state right after one scan event — mirrors
 * `WorkspaceTrendPoint` in `src/server/workspace-trend.ts`: every project's
 * LATEST scan at that moment, summed. `analyzed: false` means no project's
 * latest scan had a deep analysis; the chart draws a gap there, never a zero.
 */
export interface WorkspaceTrendPoint {
  at: string;
  scanId: string;
  projectId: string;
  projectName: string;
  projectsScanned: number;
  projectsAnalyzed: number;
  dependencyCount: number;
  vulnerableCount: number;
  analyzed: boolean;
  findingCount: number;
  confirmedCount: number;
  reachableCount: number;
  unknownCount: number;
  notReachableCount: number;
}

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'unknown';

export interface CandidateAdvisory {
  advisoryId: string;
  aliases: string[];
  summary: string;
  /** Qualitative severity, for prioritization (colors the advisory pill). */
  severity: Severity;
}

export type AnalysisPrecision = 'function' | 'package';

/** One spec the user can pick to drive a package's deep analysis. */
export interface CandidateSpec {
  advisoryId: string;
  aliases: string[];
  precision: AnalysisPrecision;
  source: 'curated' | 'synthesized';
}

export interface Candidate {
  package: string;
  installedVersions: string[];
  advisories: CandidateAdvisory[];
  /** Specs the user can choose from for this package's deep analysis. */
  specs: CandidateSpec[];
  scope: 'prod' | 'dev';
  hasCuratedSpec: boolean;
  precision: AnalysisPrecision;
  analyzable: boolean;
  /** Confirmed-exploitable findings for this package from the latest deep analysis. */
  confirmedCount: number;
  /** Reachable findings (verdict reachable/used-in-app) — the scan's determination. */
  reachableCount: number;
  /** Undetermined findings (verdict `unknown`) — reachability couldn't be decided. */
  unknownCount: number;
}

export interface ScanSummary {
  /** Id + timestamp of the scan session this overview reflects. */
  id: string;
  createdAt: string;
  lockfileType: string;
  dependencyCount: number;
  vulnerableCount: number;
  scannedAt: string;
  /** Code-version correlation (best-effort; null when unavailable). */
  gitCommit: string | null;
  gitBranch: string | null;
  gitDirty: boolean | null;
  lockfileHash: string | null;
}

/** Why an OSV advisory has no usable spec. Mirrors `core/vulnerability.ts`. */
export type SpecGapReason = 'no-spec' | 'version-mismatch';

/** One OSV advisory no spec can answer — it appears in NO reachability report. */
export interface SpecGap {
  package: string;
  versions: string[];
  advisoryId: string;
  aliases: string[];
  cve?: string;
  summary: string;
  severity: Severity;
  scope: 'prod' | 'dev';
  isDirect: boolean;
  reason: SpecGapReason;
  /** For `version-mismatch`, the ranges of the specs that DID name the advisory. */
  specVersionRanges?: string[];
}

/**
 * How much of the OSV result the spec library can answer. Recomputed on every
 * overview read from the CURRENT effective specs — writing a spec closes a gap
 * without re-scanning.
 */
export interface SpecCoverage {
  total: number;
  covered: number;
  gaps: SpecGap[];
}

/** A declared dependency the lockfile parser could not resolve at scan time. */
export interface UnresolvedDescriptor {
  name: string;
  range: string;
  lockfileType: 'npm' | 'yarn' | 'pnpm';
}

export interface Overview {
  scan: ScanSummary | null;
  candidates: Candidate[];
  analyzedPackages: string[];
  /** null before the project's first scan. */
  specCoverage: SpecCoverage | null;
  /**
   * Declared dependencies MISSING from this scan's inventory. A fact about the
   * lockfile when the scan ran — a re-scan is the only thing that changes it.
   */
  unresolvedDescriptors: UnresolvedDescriptor[];
}

export type SpecSource = 'generated' | 'uploaded' | 'edited';

export interface VulnerableFunctionSpec {
  advisoryId: string;
  aliases: string[];
  package: string;
  versionRange: string;
  apiPattern: string | string[];
  vulnerableSymbol?: string;
  notes?: string;
}

export interface ProjectSpecRow {
  id: string;
  advisoryId: string;
  package: string;
  source: SpecSource;
  /** When the spec was first added (upload/seed/generate). */
  createdAt: string;
  /** When the spec was last edited. */
  updatedAt: string;
  spec: VulnerableFunctionSpec;
  /** Global library only: disabled specs are not used by deep analysis. */
  enabled?: boolean;
}

export interface VulnerabilityRow {
  triageId: string;
  findingId: string;
  package: string;
  advisoryId: string;
  aliases: string[];
  verdict: Verdict;
  reason: string;
  vexStatus: VexStatus;
  versionRange: string | null;
  vulnerableSymbol: string | null;
  updatedAt: string;
  analyzedAt: string;
  /** First/last time this vuln was seen across all scans. */
  firstSeenAt: string;
  lastSeenAt: string;
  /** Taint (data-flow) status of the latest finding, if a taint pass ran. */
  taintStatus?: TaintStatus | null;
  /** Confirmed-exploitable: verdict `reachable` AND taint `reaches`. */
  confirmed?: boolean;
  /** Review level: reached only from stored data (localStorage / sessionStorage) — never confirmed. */
  review?: boolean;
  /** How many further sinks of this finding only stored data reaches (additive, review level). */
  reviewSinks?: number;
  /** Package-level/informational detection (import/read/component presence, no
   *  taint-traceable call sink) — reachability-classified, never taint-confirmed. */
  informational?: boolean;
  /** Framework feature the finding is gated on (spec `requiresFeature`). */
  requiresFeature?: string | null;
  /** NOT APPLICABLE: the gated feature is confidently absent from the project. */
  notApplicable?: boolean;
  /** For an `unknown` verdict, the machine-readable cause (for grouping/filtering);
   *  null/undefined for any other verdict. */
  unknownCause?: UnknownCause | null;
  /** Framework exposure outcome; null/undefined when the advisory's spec declares none. */
  exposure?: ExposureOutcome | null;
  /** npm scripts in which this advisory is not proven unreachable (`script:build:css`). */
  scriptExposure?: string[];
}

export interface JellyStats {
  approx?: boolean;
  /**
   * `--approx` was requested but had to be dropped (it crashed or blew its time
   * budget) and the analysis fell back to a plain static run. Shown explicitly:
   * `approx: false` alone cannot distinguish "not requested" from "requested and
   * failed", and the difference matters — the fallback is sound but has lower
   * recall on dynamic code.
   */
  approxDropped?: boolean;
  /**
   * WHY it was dropped. Carried rather than inferred because the remedies are
   * opposite: `os-oom` means the HOST ran out of RAM and the heap cap must NOT
   * be raised, while `heap-cap` means exactly the reverse. Absent on analyses
   * recorded before this field existed.
   */
  approxDroppedReason?: 'timeout' | 'heap-pressure' | 'heap-cap' | 'os-oom' | 'native-abort' | 'silent-exit' | 'unknown';
  reachablePackages?: number;
  analysisWarnings?: number;
  truncated?: boolean;
}

export interface CodeSnippet {
  file: string;
  focusLine: number;
  startLine: number;
  lines: string[];
  /**
   * True when `lines` was beautified from a minified bundle. Line numbers are then
   * relative to the pretty-printed fragment, not the on-disk file — so this snippet
   * is shown INLINE (not opened in the file viewer, whose fetch would 404 the line).
   */
  beautified?: boolean;
}

export interface SearchMatch {
  file: string;
  line: number;
  preview: string;
}

export interface SearchResult {
  query: string;
  matches: SearchMatch[];
  truncated: boolean;
}

export interface FunctionIdentity {
  package: string;
  version: string;
  file: string;
  functionName: string;
  line: number;
}

/**
 * One hop of a trace: the enclosing function, plus where inside it the call to
 * the NEXT hop happens. `line` stays the function's DECLARATION line (line 1 for
 * module-level code — a license header, not the call), so `callLine` is what a
 * reader should be sent to. Mirrors `EvidenceStep` in `src/core/verdict.ts`.
 */
export interface EvidenceStep extends FunctionIdentity {
  /** 1-based line where this frame calls the next. Absent on the terminal hop
   *  (use `callSite`) and when the edge's site could not be resolved. */
  callLine?: number;
  /** Distinct sites in this frame calling the next hop, when more than one. */
  callSites?: number;
}

/** Taint (data-flow) conclusion — "does user input reach the vulnerable argument?" */
export type TaintStatus = 'reaches' | 'no-path' | 'unknown';

export interface TaintPathNode {
  label: string;
  file: string;
  line: number;
  col: number;
  /** The call this value is submitted to, from source (e.g. `handleAvatarRequest(avatarUrl)`). */
  call?: string;
  /**
   * Line of `call` — where the value is USED. `line` is where its variable is
   * DECLARED (Jelly anchors one variable per binding there). Absent on findings
   * persisted before it existed.
   */
  callLine?: number;
  callCol?: number;
  /** Synthetic (modeled) edge into this node. */
  bridge?: 'string-method' | 'react-state' | 'promise';
  /** A modelled hop's own sentence (the storage key and both sites), when its technique carries one. */
  note?: string;
}

/** One vulnerable call site reached by user input, with its data-flow path. */
export interface TaintSinkHit {
  file: string;
  line: number;
  label: string;
  path: TaintPathNode[];
  /** Source snippet at this sink's call site. */
  code?: CodeSnippet;
  /** Execution runtime of the sink (web meta-frameworks): `client` | `server`. */
  runtime?: 'client' | 'server' | 'unknown';
}

/** Per-sink human verdict. */
export type SinkStatus = 'undetermined' | 'vulnerable' | 'not_vulnerable';

export interface SinkTriage {
  sinkKey: string;
  status: SinkStatus;
}

/** One comment in a sink's incremental thread. */
export interface SinkComment {
  id: string;
  sinkKey: string;
  body: string;
  createdAt: string;
}

/** Stable id of a taint sink — its call site (must match the server's). */
export function sinkKeyOf(sink: { file: string; line: number; label: string }): string {
  return `${sink.file}:${sink.line}:${sink.label}`;
}

export interface TaintFinding {
  status: TaintStatus;
  sources: string[];
  /** Every vulnerable call site reached by user input (some may be guarded). */
  sinks?: TaintSinkHit[];
  /** Representative path (first sink), kept for compact display. */
  path?: TaintPathNode[];
  reason: string;
  /** `stored`: reached only from stored data (localStorage / sessionStorage) — review level, never confirmed. */
  trust?: 'stored';
  /** Additive, review level: further sinks only stored data reaches. Never in `sinks`, never confirmed. */
  reviewSinks?: TaintSinkHit[];
  reviewSources?: string[];
}

/** A script context as an analysis saw it, with this analysis's verdict counts (`GET /api/analyses/:id/contexts`). */
export interface AnalysisContextRow {
  name: string;
  command: string;
  kind: 'node-script' | 'bin' | 'opaque';
  entry?: string;
  binPackage?: string;
  configNamed?: string[];
  via?: string[];
  serverLike?: string;
  closure?: { bounded: boolean; files: number; packages: number };
  counts: { reachable: number; unknown: number; notReachable: number };
}

export interface AnalysisContexts {
  analysisId: string;
  projectId: string;
  package: string;
  contexts: AnalysisContextRow[];
}

export type ExposureOutcome = 'exposed' | 'not-exposed' | 'unknown';
export interface FindingExposure {
  outcome: ExposureOutcome;
  features: { id: string; outcome: ExposureOutcome; evidence: { file?: string; line?: number; key?: string; note: string }[] }[];
  hostConditions?: string[];
  reason: string;
}

/** One npm-script context's verdict for a finding (phase A: static load closure, no call graph). */
export interface FindingContext {
  context: string;
  command: string;
  kind: 'node-script' | 'bin' | 'opaque';
  verdict: 'reachable' | 'not-reachable' | 'unknown';
  reason: string;
  unknownReason?: UnknownReason;
  provedBy?: string;
  phase?: 'A' | 'B';
  notAnalysed?: string;
  evidencePath?: { file: string; line?: number; name?: string }[];
  taint?: { status: string; sourceKinds?: string[]; trust?: string[] };
}

export interface FindingDetail {
  id: string;
  analysisId: string;
  projectId: string;
  package: string;
  advisoryId: string;
  verdict: Verdict;
  reason: string;
  aliases: string[];
  versionRange: string | null;
  vulnerableSymbol: string | null;
  /** Rich CVE/advisory prose from the spec, for the analyst to read on the card. */
  description?: string | null;
  /** The advisory's apiPattern(s) — rendered as chips instead of inline in `reason`. */
  apiPatterns?: string[] | null;
  targets: FunctionIdentity[] | null;
  evidencePath: EvidenceStep[] | null;
  /** Real vulnerable-call location (narrowest match span) — the trace terminal's
   *  precise line, vs the enclosing-function line the evidencePath node carries. */
  callSite?: { file: string; line: number } | null;
  codeContext: CodeSnippet[] | null;
  evidenceNodeIds: number[] | null;
  /** Data-flow result, when the taint pass ran. */
  taint?: TaintFinding | null;
  /** Package-level detection (import/read/component presence, no call sink): the
   *  match is the IMPORT, so there is no call site and no call path to trace. */
  informational?: boolean | null;
  /** For an `unknown` verdict: the structured cause + concise next action. */
  unknownReason?: UnknownReason | null;
  /** The static proof behind a `not-reachable` verdict; null otherwise. */
  provedBy?: 'static-load' | 'api-absence' | 'binding-absence' | null;
  /** Is the framework feature this advisory needs enabled in the project? Additive; never changes the verdict. */
  exposure?: FindingExposure | null;
  /** The advisory's verdict per npm script — separate from the app-runtime verdict above. */
  contexts?: FindingContext[] | null;
  callGraph: SerializedCallGraph | null;
  jellyStats: JellyStats | null;
  /** Analysis-level taint metadata — `scope` tells how deep the data-flow pass
   *  looked, so an app-only "no path" is distinguishable from a deep one. */
  taintMeta?: TaintMeta | null;
}

/** Analysis-level taint metadata (`report.taint`). */
export interface TaintMeta {
  enabled: true;
  scope: 'auto' | 'app-only' | 'include-packages' | 'full';
  sourcesDetected: number;
  reaches: number;
  truncated?: boolean;
  error?: string;
}

export interface CallGraphNode {
  id: number;
  identity: FunctionIdentity;
  onEvidencePath: boolean;
  inApp: boolean;
  expandable: boolean;
}
export interface SerializedCallGraph {
  nodes: CallGraphNode[];
  edges: { from: number; to: number }[];
}

export interface TriageEvent {
  vexStatus: VexStatus;
  note: string | null;
  createdAt: string;
}

export interface ActivityItem {
  kind: 'status' | 'comment';
  vexStatus?: VexStatus;
  body: string | null;
  createdAt: string;
}

/** SSE event shapes emitted by GET /api/analyze/:jobId/events. */
export type JobEvent =
  | { type: 'phase'; label: string }
  | { type: 'progress'; current: number; total: number }
  | { type: 'result' }
  | { type: 'error'; message: string; hint?: string }
  | { type: 'done' };

// --- enriched flow graph -----------------------------------------------------
// Mirrors `src/core/flow-graph.ts`. Kept by hand, like the rest of this file —
// update both together.

/** Who put a graph element there. Derived on an edge: any observation wins. */
export type FlowOrigin = 'jelly' | 'marabou';

/** Whether a technique reports something SEEN or something ASSERTED. */
export type Epistemics = 'observed' | 'modeled';

export interface FlowProvenance {
  origin: FlowOrigin;
  technique: string;
  producer?: string;
  /** The element also exists in Jelly's own graph — corroboration, not modelling. */
  corroborated?: boolean;
}

export interface TechniqueDescriptor {
  id: string;
  origin: FlowOrigin;
  epistemics: Epistemics;
  label: string;
  /** The documented guarantee, verbatim — a citation the reader can check. */
  guarantee?: string;
  framework?: string;
  trigger?: string;
}

export type NodeRole =
  | { kind: 'entry' }
  | { kind: 'target' }
  | { kind: 'on-path' }
  | { kind: 'source'; taxonomy: string; label: string }
  | { kind: 'sink'; origin: string; label: string; meta?: Record<string, string> };

export interface CallNodePayload {
  index: number;
  identity: FunctionIdentity;
  key: string;
  inApp: boolean;
  /** Readable function name (absent on graphs built before it existed). */
  name?: string;
  /** Name + parameters, no type annotations: `load(path, opts = {})`. */
  signature?: string;
  /** The function's full extent — Jelly's 1-based lines and columns. */
  span?: FlowSpan;
  /** Legacy (never shipped in a release): superseded by `span`. */
  endLine?: number;
}

export type FlowLayerKind = 'call' | 'value' | 'dependency' | 'definition';

/** A source extent in Jelly's coordinates: 1-based lines and columns. */
export interface FlowSpan {
  startLine: number;
  startCol: number;
  endLine: number;
  endCol: number;
}

/** One place where an edge's call (or import) is written, with its text. */
export interface EdgeSite extends FlowSpan {
  text?: string;
}

/** Dependency layer: a file. */
export interface DependencyNodePayload {
  index: number;
  file: string;
  package: string;
  version: string;
  inApp: boolean;
  /** The call-layer id of this file's top-level function. */
  moduleNode: string;
}

export interface DependencyFlowLayer {
  kind: 'dependency';
  nodes: FlowNode<DependencyNodePayload>[];
  edges: FlowEdge[];
  budget: FlowBudget;
}

export interface ValueNodePayload {
  index: number;
  label: string;
  /** Absent when the variable has no source position — never faked. */
  loc?: { file: string; line: number; col: number };
  repr?: string;
  openable: boolean;
  /** The call this value is submitted to, joined from the taint path's hop. */
  call?: string;
  callLine?: number;
  callCol?: number;
}

/**
 * The exact token a navigation points at, for the viewer to mark. 1-based `col`.
 * `also` is a second, softer mark: a variable's DECLARATION when the primary
 * span is one of its uses, so a box that reads `:5 → :11` has both numbers on
 * the page.
 */
export interface CodeSpan {
  line: number;
  col: number;
  name?: string;
  /**
   * The exact end of the token (1-based, exclusive column), when the caller
   * knows it — a definition node's own span. With no `name` and no end, the
   * viewer looks for a call expression starting at `col`.
   */
  endLine?: number;
  endCol?: number;
  also?: { line: number; col: number; name?: string };
}

export interface FlowNode<P> {
  id: string;
  layer: FlowLayerKind;
  origin: FlowOrigin;
  provenance: FlowProvenance[];
  roles: NodeRole[];
  payload: P;
  expandable: boolean;
}

export interface FlowEdge {
  id: string;
  from: string;
  to: string;
  layer: FlowLayerKind;
  origin: FlowOrigin;
  provenance: FlowProvenance[];
  onPath?: boolean;
  callLine?: number;
  callSites?: number;
  /** The sites themselves, in source order (capped; `callSites` is the true count). */
  sites?: EdgeSite[];
  /** Dependency layer: the function-level import edges (`c:` ids) this edge stands for. */
  via?: { from: string; to: string }[];
  /** Definition layer: the operation this edge stands for. */
  transform?: TransformEdgeData;
}

/** Definition layer: ONE definition of a value (a declaration, each assignment, a param, …). */
export interface DefinitionNodePayload {
  kind: 'binding' | 'param' | 'call-result' | 'expression' | 'sink-arg' | 'unlocated';
  name?: string;
  /** 1 = the declaration/parameter; 2.. = each later assignment, in source order. */
  version: number;
  /** How many definitions the binding has — show `y#2` only when > 1. */
  versions: number;
  /** Where the definition is written; `text` is the defining construct as written. */
  site: FlowSpan & { file: string; text?: string };
  enclosingFunction?: string;
  /** A definition with no flowing operand: the constant as written. */
  init?: string;
  /** Jelly's repr, for an `unlocated` node. */
  repr?: string;
  varIndex?: number;
}

export type TransformOp =
  | 'assign' | 'plus' | 'plus-assign' | 'binary' | 'unary' | 'template' | 'member' | 'computed'
  | 'call' | 'method' | 'new' | 'param' | 'return' | 'await' | 'spread' | 'element' | 'property'
  | 'destructure' | 'conditional' | 'logical' | 'bridge' | 'flow';

/** What an edge of the definition layer DOES to the value. */
export interface TransformEdgeData {
  op: TransformOp;
  /** The operation as written, the flowing operand replaced by `·` (`· + "a"`). */
  label: string;
  literals?: string[];
  /** Which operand the source node is (`left`, `arg #0`, `receiver`, `key url`, …). */
  role?: string;
  /** Shared by the edges of one multi-input operation (and of one merge). */
  opId: string;
  /**
   * Step number along the DISPLAYED finding's trace; shared by one operation.
   * A view field: the server sends the numbers per trace (`DefinitionTrace.steps`,
   * `highlight.definition.steps`) and `applyTraceSteps` projects them here.
   */
  seq?: number;
  /** One of several definitions that may reach this read (branch / loop). */
  merged?: boolean;
  site?: EdgeSite & { file: string };
}

export interface DefinitionTrace {
  advisoryId: string;
  sink: { file: string; line: number };
  nodeIds: string[];
  edgeIds: string[];
  /** Edge id → step number along THIS trace. Absent on graphs persisted before. */
  steps?: Record<string, number>;
}

export interface DefinitionFlowLayer {
  kind: 'definition';
  nodes: FlowNode<DefinitionNodePayload>[];
  edges: FlowEdge[];
  traces: DefinitionTrace[];
  budget: FlowBudget;
  backend?: string;
  omittedReason?: 'no-taint-run' | 'budget';
}

export interface FlowBudget {
  nodeCap: number;
  /** Edge budget. A call graph is dense — nodes alone do not bound the size. */
  edgeCap: number;
  hops: number;
  truncated: boolean;
  omitted: { capped: number; unlocated: number; danglingEdges: number; cappedEdges: number };
}

export interface CallFlowLayer {
  kind: 'call';
  nodes: FlowNode<CallNodePayload>[];
  edges: FlowEdge[];
  budget: FlowBudget;
  /**
   * Three stages, three numbers. `resolved: 0` against a non-zero `requested`
   * is the span-contract canary; `inView` is merely how many landed in this
   * bounded subgraph and is expected to be small or zero.
   */
  frameworkEdges: { requested: number; resolved: number; edges: number; inView: number };
}

export interface ValueFlowLayer {
  kind: 'value';
  nodes: FlowNode<ValueNodePayload>[];
  edges: FlowEdge[];
  budget: FlowBudget;
  backend?: string;
  omittedReason?: 'backend-has-no-edge-provenance' | 'no-taint-run' | 'budget';
}

export interface EnrichedFlowGraph {
  version: 1;
  /** Node indices are meaningful ONLY within this scope. Never join across it. */
  idScope: { epoch: string; backend?: string };
  techniques: Record<string, TechniqueDescriptor>;
  call?: CallFlowLayer;
  value?: ValueFlowLayer;
  /** Absent on graphs built before the dependency layer existed. */
  dependency?: DependencyFlowLayer;
  /** Absent on graphs built before the definition layer existed. */
  definition?: DefinitionFlowLayer;
  stats: {
    jellyNodes: number;
    jellyEdges: number;
    marabouNodes: number;
    marabouEdges: number;
    byTechnique: Record<string, number>;
  };
}

/** `GET /api/findings/:id/flow`. `graph` is null when the run produced none. */
export interface FindingFlowGraph {
  graph: EnrichedFlowGraph | null;
  highlight: {
    nodeIds: string[];
    /** This finding's own steps through the definition layer, when the graph has one. */
    definition?: { nodeIds: string[]; edgeIds: string[]; steps?: Record<string, number> };
  };
}

// ---------------------------------------------------------------------------
// Scan debug log (mirrors src/util/scan-log*.ts and routes/logs.ts)
// ---------------------------------------------------------------------------

export type ScanLogLevel = 'step' | 'info' | 'warn' | 'error' | 'debug';

export interface ScanLogDigestEntry {
  key: string;
  level: ScanLogLevel;
  actor: string;
  how?: string;
  step?: string;
  /** Normalized form — the grouping key, not what to display. */
  message: string;
  /** RAW text of the first occurrence; this is what the UI shows. */
  sample: string;
  detail?: Record<string, unknown>;
  count: number;
  firstSeq: number;
  firstTs: string;
  durationMs?: number;
}

export interface ScanLogDigest {
  entries: ScanLogDigestEntry[];
  total: number;
  distinct: number;
  byLevel: Record<ScanLogLevel, number>;
  actors: string[];
  malformed: number;
}

/**
 * A log can legitimately be absent — the analysis short-circuited before a worker
 * ran, predates logging, or its file has been pruned. That is reported as data,
 * with the reason, rather than as an error.
 */
export type AnalysisLog =
  | {
      available: true;
      analysisId: string;
      projectId: string;
      package: string;
      status: string;
      digest: ScanLogDigest;
    }
  | {
      available: false;
      analysisId: string;
      projectId: string;
      package: string;
      status: string;
      reason: string;
    };
