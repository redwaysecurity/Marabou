import { and, count, desc, eq, inArray, max, min, sql, type SQL } from 'drizzle-orm';
import { analysisContextRows, type AnalysisContextRow } from './script-contexts.js';
import type { FindingExposure } from '../reachability/analysis/next-exposure.js';
import type {
  EnrichedFlowGraph,
  InventoryReport,
  UnknownCause,
  UnknownReason,
} from '../core/index.js';
import type { ReachabilityReport, VulnerableFunctionSpec } from '../reachability/index.js';
import { specPatterns } from '../reachability/spec/schema.js';
import type { CodeVersion } from './code-version.js';
import type { Database } from './db/index.js';
import {
  analyses,
  findings,
  globalSpecs,
  projects,
  projectSpecs,
  scans,
  sinkComments,
  triage,
  triageComments,
  triageEvents,
  triageSinks,
} from './db/schema.js';
import {
  deriveVex,
  sinksOfTaint,
  type SinkComment,
  type SinkMark,
  type SinkStatus,
} from './sink-triage.js';
import { buildWorkspaceTrend, type WorkspaceTrendPoint } from './workspace-trend.js';

export type VexStatus = 'under_investigation' | 'affected' | 'not_affected' | 'fixed';

export interface Project {
  id: string;
  name: string;
  rootPath: string;
  /**
   * Packages that ARE this application (a micro-frontend's private packages), not
   * third-party deps: the app closure descends into them so their code is analyzed
   * and their taint sources/sinks are visible. Empty for a normal app.
   */
  appPackages: string[];
  /** Approx budget in seconds for this project; null = the built-in default. */
  approxTimeoutSec: number | null;
  /**
   * Per-module watchdog (seconds) inside the approx pass; null = Jelly's own
   * default (120s), **0 = watchdog off**. Bounds ONE wedged file, which the
   * budget above structurally cannot.
   */
  approxModuleTimeoutSec: number | null;
  /**
   * Bound on Jelly's points-to fixpoint for this project. null = the built-in
   * default; **0 = unbounded**. Lower bounds less memory and less recall.
   */
  maxIndirections: number | null;
  /**
   * Cap on a package's analysis scope (prod path + dependents, in packages).
   * null = the built-in default; **0 = no cap**. A capped package is reduced.
   */
  maxScopePackages: number | null;
  /** package.json scripts analysed as app runtime (`runtime_scripts`); empty for a normal app. */
  runtimeScripts: string[];
  /** Directories a backend serves beyond the build output (`served_dirs`); empty by default. */
  servedDirs: string[];
  /** Declared deployment kind; null = self-hosted (the conservative default). */
  deployment: 'self-hosted' | 'managed' | null;
  /** `analyze` = run a Jelly pass per npm script that loads a vulnerable package; null = contexts only. */
  scriptAnalysis: 'analyze' | null;
  /** The stored taint tier (localStorage / sessionStorage, review level). Default true. */
  storageSources: boolean;
  /** Declared production host OS; null = not declared. */
  hostOs: 'windows' | 'linux' | 'macos' | null;
  createdAt: string;
}

export interface ProjectWithCounts extends Project {
  /** Vulnerability counts by VEX status (for the dashboard). */
  statusCounts: Record<VexStatus, number>;
  /** Confirmed-exploitable findings (deep analysis: reachable/used-in-app + taint reaches). */
  confirmedCount: number;
  /**
   * Latest finding per (package, advisory) PARTITIONED by verdict tier — every one
   * counted exactly once, so the four sum to the analysed total. `exploitable`
   * equals `confirmedCount`; `reachable` is verdict reachable/used-in-app that is
   * NOT confirmed; the other two are their verdicts. For the dashboard card.
   */
  verdictCounts: { exploitable: number; reachable: number; unknown: number; notReachable: number };
  /** When the project was most recently scanned (null if never). */
  lastScannedAt: string | null;
  /**
   * The project's most recent package analysis, for the home page's collapsed row
   * (null when none was ever started). `at` is when the newest one was created.
   * `status` is `running` while ANY analysis of the project is queued or running —
   * one deep-analyze is many package analyses, and the newest row alone would read
   * `done` while its siblings still run — otherwise the newest one's outcome.
   */
  lastAnalysis: { at: string; status: LastAnalysisStatus } | null;
}

export type LastAnalysisStatus = 'done' | 'running' | 'failed';

/** What deleting one project removed (see {@link Repo.deleteProjects}). */
export interface DeletedProject {
  id: string;
  name: string;
  rootPath: string;
  analyses: number;
  findings: number;
  logNames: string[];
}

/** Fold a project's analyses, as (status, newest createdAt) groups, into {@link ProjectWithCounts.lastAnalysis}. PURE. */
export function foldLastAnalysis(
  groups: ReadonlyArray<{ status: string; newest: string | null }>,
): ProjectWithCounts['lastAnalysis'] {
  let at: string | null = null;
  let latestStatus = '';
  let active = false;
  for (const g of groups) {
    if (!g.newest) continue;
    if (g.status === 'queued' || g.status === 'running') active = true;
    if (at === null || g.newest > at) {
      at = g.newest;
      latestStatus = g.status;
    }
  }
  if (at === null) return null;
  return { at, status: active ? 'running' : latestStatus === 'error' ? 'failed' : 'done' };
}

/** A vulnerability's exploitability state in one scan (for scan-to-scan diffs). */
export interface ScanDiffState {
  verdict: string;
  taintStatus: 'reaches' | 'no-path' | 'unknown' | null;
  confirmed: boolean;
}

/** One vulnerability's presence/state across the two compared scans. */
export interface ScanDiffEntry {
  package: string;
  advisoryId: string;
  aliases: string[];
  vulnerableSymbol: string | null;
  /** State in the base (older) scan; null when the vuln is new. */
  base: ScanDiffState | null;
  /** State in the head (newer) scan; null when the vuln was resolved. */
  head: ScanDiffState | null;
}

/** Diff of two scan sessions: what appeared, was resolved, or changed. */
export interface ScanDiff {
  base: ScanMeta;
  head: ScanMeta;
  /** In head, not in base. */
  added: ScanDiffEntry[];
  /** In base, not in head (resolved — only meaningful for full analyze-all runs). */
  removed: ScanDiffEntry[];
  /** In both, but verdict / taint / confirmed changed. */
  changed: ScanDiffEntry[];
  /** In both, identical exploitability state. */
  unchangedCount: number;
}

/** One scan session in a project's history (metadata, no inventory blob). */
export interface ScanMeta {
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
 * One scan of a project as a point on the history chart.
 *
 * Extends `ScanMeta` (the inventory side — dependencies, advisories) with the
 * ANALYSIS side, which the scan row does not carry: how many of that scan's
 * findings were confirmed-exploitable, merely reachable, or undetermined.
 *
 * The finding counts are deduplicated by (package, advisory) WITHIN the scan,
 * taking the latest — the identical rule `listVulnerabilities` and `diffScans`
 * apply. A chart whose totals disagreed with the triage list it sits above would
 * be worse than no chart: the reader has no way to tell which one is lying.
 *
 * A scan with no deep analysis yet reports zeros with `analyzed: false`, which
 * is NOT the same claim as "analysed and found nothing" — the chart draws a gap
 * rather than a zero, because a dip to zero reads as good news.
 */
export interface ScanTrendPoint extends ScanMeta {
  /** Whether any finding at all was recorded against this scan. */
  analyzed: boolean;
  /** Findings whose user input reaches a vulnerable call in shipped app code. */
  confirmedCount: number;
  /** Findings at `reachable` or `used-in-app`, confirmed or not. */
  reachableCount: number;
  /** Findings at `unknown` — reachability could not be decided. */
  unknownCount: number;
  /** Findings at `not-reachable`. */
  notReachableCount: number;
}

/** One row in a project's vulnerability list: latest finding × triage status. */
export interface VulnerabilityRow {
  triageId: string;
  findingId: string;
  package: string;
  advisoryId: string;
  aliases: string[];
  verdict: string;
  reason: string;
  vexStatus: VexStatus;
  versionRange: string | null;
  vulnerableSymbol: string | null;
  updatedAt: string;
  /** When the latest analysis for this vuln ran (for most-recent-first order). */
  analyzedAt: string;
  /** First/last time this (package, advisory) was seen across all scans. */
  firstSeenAt: string;
  lastSeenAt: string;
  /** Taint (data-flow) status of the latest finding, if a taint pass ran. */
  taintStatus: 'reaches' | 'no-path' | 'unknown' | null;
  /** Confirmed-exploitable: verdict `reachable` AND taint `reaches`. */
  confirmed: boolean;
  /** Review level: reached only from stored data (localStorage / sessionStorage) — never confirmed. */
  review: boolean;
  /** How many further sinks of this finding only stored data reaches (additive, review level). 0 for most. */
  reviewSinks: number;
  /** Package-level/informational detection (import/read/component presence, no
   *  taint-traceable call sink) — reachability-classified but never taint-confirmed. */
  informational: boolean;
  /** Framework feature the finding is gated on, and whether it's not-applicable
   *  (the feature is confidently absent from the project). */
  requiresFeature: string | null;
  notApplicable: boolean;
  /** For an `unknown` verdict, the machine-readable cause (for grouping/filtering);
   *  null for any other verdict. The full next-step prose is on the finding detail. */
  unknownCause: UnknownCause | null;
  /**
   * The npm scripts in which this advisory is NOT proven unreachable
   * (`script:build:css`, …): the build/dev exposure the app-runtime verdict
   * deliberately does not cover. Empty when none.
   */
  scriptExposure: string[];
  /** Framework exposure outcome (`exposed` | `not-exposed` | `unknown`); null when the spec declares none. */
  exposure: 'exposed' | 'not-exposed' | 'unknown' | null;
}

/**
 * The enriched flow graph for a finding's analysis, with this finding's highlight.
 *
 * `graph` is null when the analysis predates the column, or when the run
 * short-circuited before producing one (a dev-only package, or the static
 * load-closure proof) — a legitimate state the page explains rather than an error.
 */
export interface FindingFlowGraph {
  graph: EnrichedFlowGraph | null;
  highlight: {
    /** Call-layer ids (`c:`) on this finding's evidence path. */
    nodeIds: string[];
    /**
     * This finding's traces through the DEFINITION layer, when the graph has
     * one: the layer is serialized once per analysis over every finding's
     * traces, and each trace names its advisory and sink, so the finding's own
     * steps are selected here rather than re-derived on the client.
     */
    definition?: {
      nodeIds: string[];
      edgeIds: string[];
      /**
       * Edge id → step number along this finding's trace (`DefinitionTrace.steps`).
       * A finding with several sinks has several traces; a shared edge keeps the
       * first trace's number. Absent for a graph persisted before numbering
       * moved onto traces (its edges then carry the builder's old in-place `seq`).
       */
      steps?: Record<string, number>;
    };
  };
}

/** `GET /api/analyses/:id/contexts`. */
export interface AnalysisContexts {
  analysisId: string;
  projectId: string;
  package: string;
  contexts: AnalysisContextRow[];
}

/** One npm-script context's verdict for a finding (`reachability/scripts/contexts.ts#FindingContext`). */
export interface FindingContextRow {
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
  verdict: string;
  reason: string;
  aliases: string[];
  versionRange: string | null;
  vulnerableSymbol: string | null;
  /**
   * Rich CVE/advisory prose for the analyst, joined LIVE from the effective spec
   * (`description`) at read time — not snapshotted on the finding — so refining
   * the spec text updates every finding without a re-scan. Null when the
   * matching spec has no description (e.g. a synthesized package-level pattern).
   */
  description: string | null;
  /** The spec's `apiPattern`(s) (Jelly access-path DSL) for THIS advisory, joined
   *  from the effective spec — lets the UI render them as formatted chips instead
   *  of the raw inline list baked into `reason`. Null when no spec matched. */
  apiPatterns: string[] | null;
  targets: unknown;
  evidencePath: unknown;
  /** Real vulnerable-call location (narrowest match span): { file, line }. */
  callSite: unknown;
  codeContext: unknown;
  evidenceNodeIds: unknown;
  /** Taint (data-flow) result: { status, sources, path?, reason }. */
  taint: unknown;
  /** Package-level detection (presence, no call sink): no call site, no path. */
  informational: boolean;
  /** Framework feature this finding is gated on, and whether it's not-applicable. */
  requiresFeature: string | null;
  notApplicable: boolean;
  /** Structured cause + next action for an `unknown` verdict ({ cause, nextStep }),
   *  null for any other verdict. Snapshotted from the analysis. */
  unknownReason: UnknownReason | null;
  /** The static proof behind a `not-reachable` — the same field the CLI report carries. Null otherwise. */
  provedBy: 'static-load' | 'api-absence' | 'binding-absence' | null;
  /** npm-script contexts (item 4): the advisory's verdict per script, additive to the app-runtime verdict. */
  contexts: FindingContextRow[] | null;
  /** Framework exposure (Next.js): outcome, per-feature evidence, host conditions, reason. */
  exposure: FindingExposure | null;
  callGraph: unknown;
  jellyStats: unknown;
  /**
   * The ANALYSIS-level taint metadata (`report.taint`), notably its `scope`.
   * Provenance: an app-only `no-path` says nothing about a sink inside a
   * dependency, while a deep-scope one does — the UI needs the distinction to
   * label the result and to avoid offering a deep re-run that already happened.
   */
  taintMeta: unknown;
}

export interface TriageEvent {
  vexStatus: VexStatus;
  note: string | null;
  createdAt: string;
}

/** A merged activity item: either a status change or a free-form comment. */
export interface ActivityItem {
  kind: 'status' | 'comment';
  vexStatus?: VexStatus;
  body: string | null;
  createdAt: string;
}

export type SpecSource = 'generated' | 'uploaded' | 'edited';

/** A project-owned vulnerable-function spec (row). */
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
  /** GLOBAL library only: a disabled spec is kept but excluded from analysis
   * and from the deep-analyze spec picker. Absent on project specs. */
  enabled?: boolean;
}

/**
 * Persistence boundary for the platform. Routes depend on this interface, so
 * tests can inject a fake (no Postgres) and production uses the Drizzle impl.
 */
export interface Repo {
  upsertProject(name: string, rootPath: string): Promise<Project>;
  getProject(id: string): Promise<Project | undefined>;
  listProjects(): Promise<ProjectWithCounts[]>;
  deleteProject(id: string): Promise<void>;
  /**
   * Delete several projects in ONE transaction — all of them or none. Returns one
   * entry per project that existed (an unknown id is simply absent), with what
   * went with it and the names of its analyses' debug-log files, which are files
   * and so are the caller's to remove.
   */
  deleteProjects(ids: readonly string[]): Promise<DeletedProject[]>;
  /** Set the packages that are part of the app itself (see `Project.appPackages`). */
  setAppPackages(projectId: string, appPackages: string[]): Promise<void>;
  /** Set this project's approx budget in seconds; null restores the default. */
  setApproxTimeoutSec(projectId: string, seconds: number | null): Promise<void>;
  /**
   * Set this project's per-module approx watchdog; null restores Jelly's default,
   * 0 turns the watchdog off. See `Project.approxModuleTimeoutSec`.
   */
  setApproxModuleTimeoutSec(projectId: string, seconds: number | null): Promise<void>;
  /**
   * Set this project's points-to fixpoint bound; null restores the default, 0 is
   * unbounded. See `Project.maxIndirections`.
   */
  setMaxIndirections(projectId: string, maxIndirections: number | null): Promise<void>;
  /** Per-project scope cap; null = default, **0 = no cap**. See `Project.maxScopePackages`. */
  setMaxScopePackages(projectId: string, maxScopePackages: number | null): Promise<void>;
  /** package.json scripts whose entries are app-runtime entries. See `Project.runtimeScripts`. */
  setRuntimeScripts(projectId: string, runtimeScripts: string[]): Promise<void>;
  /** Directories a backend serves beyond the build output. See `Project.servedDirs`. */
  setServedDirs(projectId: string, servedDirs: string[]): Promise<void>;
  /** Deployment kind and host OS for the exposure checks; null clears to the default. */
  setDeployment(projectId: string, deployment: 'self-hosted' | 'managed' | null): Promise<void>;
  setHostOs(projectId: string, hostOs: 'windows' | 'linux' | 'macos' | null): Promise<void>;
  /** Opt in/out of script analysis (phase B). */
  setScriptAnalysis(projectId: string, mode: 'analyze' | null): Promise<void>;
  /** Turn the stored taint tier on/off for the project's analyses. */
  setStorageSources(projectId: string, on: boolean): Promise<void>;
  /** Persist an inventory snapshot as a new scan session; returns its id. */
  saveScan(projectId: string, inventory: InventoryReport, codeVersion?: CodeVersion): Promise<string>;
  getLatestScan(projectId: string): Promise<InventoryReport | undefined>;
  /** Metadata of the most recent scan (id + timestamps + code version). */
  getLatestScanMeta(projectId: string): Promise<ScanMeta | undefined>;
  /** Scan history for a project, newest first. */
  listScans(projectId: string): Promise<ScanMeta[]>;
  /**
   * Scan history with each scan's finding counts joined on — the history chart.
   * OLDEST FIRST, because that is the order it is plotted in, and sorting for
   * display is the kind of thing that gets done twice and inconsistently.
   */
  scanTrend(projectId: string): Promise<ScanTrendPoint[]>;
  /** The whole workspace's vulnerability history — every project's latest scan
   *  summed at each scan event, oldest first (`workspace-trend.ts`). */
  workspaceTrend(): Promise<WorkspaceTrendPoint[]>;
  /** One scan session: metadata + its inventory snapshot. */
  getScan(scanId: string): Promise<{ meta: ScanMeta; inventory: InventoryReport } | undefined>;
  /** Diff two scans of a project (added / removed / changed vulnerabilities). */
  diffScans(projectId: string, baseScanId: string, headScanId: string): Promise<ScanDiff | undefined>;
  /**
   * What deleting a scan would remove, WITHOUT removing it — so the caller can
   * state the cost before asking the user to confirm.
   */
  previewScanDeletion(
    projectId: string,
    scanId: string,
  ): Promise<{ analyses: number; findings: number } | undefined>;
  /**
   * Delete one scan of a project, with the analyses and findings recorded against
   * it. Returns what was removed, or undefined when the scan does not exist or
   * belongs to another project. Human triage is NOT touched — it is keyed on
   * (project, package, advisory) and outlives any scan.
   */
  deleteScan(
    projectId: string,
    scanId: string,
  ): Promise<{ analyses: number; findings: number; logNames: string[] } | undefined>;
  /**
   * `logPath` is the BASENAME of this analysis's debug log file (see
   * `server/scan-logs.ts`). Written at CREATE time, before the analysis can fail:
   * the run worth reading is the one that dies, and a name recorded only on
   * success would be missing exactly then.
   */
  createAnalysis(
    projectId: string,
    pkg: string,
    scanId?: string,
    logPath?: string,
  ): Promise<string>;
  /** Enough to serve an analysis's debug log: its stored name and its owner. */
  /** The npm-script contexts an analysis saw, with per-context verdict counts over ITS findings. */
  getAnalysisContexts(analysisId: string): Promise<AnalysisContexts | undefined>;
  getAnalysisLogRef(
    analysisId: string,
  ): Promise<
    { analysisId: string; projectId: string; package: string; status: string; logPath: string | null } | undefined
  >;
  completeAnalysis(analysisId: string, report: ReachabilityReport): Promise<void>;
  failAnalysis(analysisId: string, error: string): Promise<void>;
  /** Latest finding × triage per (package, advisory); scope to a scan with `scanId`. */
  listVulnerabilities(projectId: string, opts?: { scanId?: string }): Promise<VulnerabilityRow[]>;
  getFinding(findingId: string): Promise<FindingDetail | undefined>;
  /** The finding's analysis flow graph + the node ids this finding highlights. */
  getFindingFlowGraph(findingId: string): Promise<FindingFlowGraph | undefined>;
  setTriage(triageId: string, vexStatus: VexStatus, note: string | null): Promise<void>;
  getTriageHistory(triageId: string): Promise<TriageEvent[]>;
  addComment(triageId: string, body: string): Promise<void>;
  getActivity(triageId: string): Promise<ActivityItem[]>;
  // --- per-sink triage (marks drive the advisory VEX) + comment threads ---
  getSinkTriage(triageId: string): Promise<SinkMark[]>;
  setSinkTriage(triageId: string, sinkKey: string, status: SinkStatus): Promise<void>;
  getSinkComments(triageId: string): Promise<SinkComment[]>;
  addSinkComment(triageId: string, sinkKey: string, body: string): Promise<SinkComment>;
  deleteSinkComment(commentId: string): Promise<void>;
  // --- per-project specs ---
  listSpecs(projectId: string): Promise<ProjectSpecRow[]>;
  getProjectSpecs(projectId: string): Promise<VulnerableFunctionSpec[]>;
  upsertSpecs(projectId: string, specs: VulnerableFunctionSpec[], source: SpecSource): Promise<number>;
  updateSpec(projectId: string, specId: string, spec: VulnerableFunctionSpec): Promise<void>;
  deleteSpec(projectId: string, specId: string): Promise<void>;
  deleteAllSpecs(projectId: string): Promise<number>;
  // --- global specs (the shared "internal repository", available to all projects) ---
  listGlobalSpecs(): Promise<ProjectSpecRow[]>;
  /** The ENABLED global specs — the library's contribution to analysis. */
  getGlobalSpecs(): Promise<VulnerableFunctionSpec[]>;
  upsertGlobalSpecs(specs: VulnerableFunctionSpec[], source: SpecSource): Promise<number>;
  updateGlobalSpec(specId: string, spec: VulnerableFunctionSpec): Promise<void>;
  /** Enable/disable one global spec. Returns false when no such spec exists. */
  setGlobalSpecEnabled(specId: string, enabled: boolean): Promise<boolean>;
  deleteGlobalSpec(specId: string): Promise<void>;
  deleteAllGlobalSpecs(): Promise<number>;
  /** ENABLED global specs overlaid by a project's own specs (project wins on
   * collision). A disabled global spec is absent, so a project spec of the same
   * key still applies. */
  getEffectiveSpecs(projectId: string): Promise<VulnerableFunctionSpec[]>;
}

/** Overlay project specs on the global library — project wins on (package, advisoryId). */
export function mergeEffectiveSpecs(
  global: VulnerableFunctionSpec[],
  project: VulnerableFunctionSpec[],
): VulnerableFunctionSpec[] {
  const byKey = new Map<string, VulnerableFunctionSpec>();
  for (const s of global) byKey.set(`${s.package}::${s.advisoryId}`, s);
  for (const s of project) byKey.set(`${s.package}::${s.advisoryId}`, s);
  return [...byKey.values()];
}

const EMPTY_COUNTS = (): Record<VexStatus, number> => ({
  under_investigation: 0,
  affected: 0,
  not_affected: 0,
  fixed: 0,
});

/**
 * Confirmed-exploitable: user input reaches a vulnerable call that ships in the
 * app (`reachable`/`used-in-app` + taint `reaches`). Same rule the CLI/web use.
 */
export function isConfirmedFinding(verdict: string, taint: unknown): boolean {
  return (
    (verdict === 'reachable' || verdict === 'used-in-app') &&
    (taint as { status?: string } | null)?.status === 'reaches' &&
    (taint as { trust?: string } | null)?.trust !== 'stored'
  );
}

/**
 * REVIEW level: reached only from stored data (`taint.trust === 'stored'`).
 * Shown and filterable, never confirmed. Same rule as `confirmed.ts#isStoredReview`.
 */
export function isStoredReviewFinding(verdict: string, taint: unknown): boolean {
  return (
    (verdict === 'reachable' || verdict === 'used-in-app') &&
    (taint as { status?: string } | null)?.status === 'reaches' &&
    (taint as { trust?: string } | null)?.trust === 'stored'
  );
}

/** Minimal finding shape a scan diff needs (both DB rows and the fake satisfy it). */
export interface DiffFinding {
  package: string;
  advisoryId: string;
  aliases: unknown;
  vulnerableSymbol: string | null;
  verdict: string;
  taint: unknown;
}

const diffStateOf = (f: DiffFinding): ScanDiffState => ({
  verdict: f.verdict,
  taintStatus: (f.taint as { status?: 'reaches' | 'no-path' | 'unknown' } | null)?.status ?? null,
  confirmed: isConfirmedFinding(f.verdict, f.taint),
});

/**
 * Compare two scans' vulnerability sets (each a Map keyed by `"pkg advisory"` →
 * the latest finding in that scan). Classifies each vuln as added (head-only),
 * removed (base-only), changed (both, but verdict/taint/confirmed differs), or
 * unchanged. Shared by DrizzleRepo and the test FakeRepo.
 */
export function buildScanDiff(
  base: ScanMeta,
  head: ScanMeta,
  baseMap: Map<string, DiffFinding>,
  headMap: Map<string, DiffFinding>,
): ScanDiff {
  const added: ScanDiffEntry[] = [];
  const removed: ScanDiffEntry[] = [];
  const changed: ScanDiffEntry[] = [];
  let unchangedCount = 0;
  for (const key of new Set([...baseMap.keys(), ...headMap.keys()])) {
    const b = baseMap.get(key);
    const h = headMap.get(key);
    const ref = h ?? b!;
    const entry: ScanDiffEntry = {
      package: ref.package,
      advisoryId: ref.advisoryId,
      aliases: (ref.aliases as string[]) ?? [],
      vulnerableSymbol: ref.vulnerableSymbol,
      base: b ? diffStateOf(b) : null,
      head: h ? diffStateOf(h) : null,
    };
    if (h && !b) added.push(entry);
    else if (b && !h) removed.push(entry);
    else if (
      entry.base!.verdict !== entry.head!.verdict ||
      entry.base!.taintStatus !== entry.head!.taintStatus ||
      entry.base!.confirmed !== entry.head!.confirmed
    ) {
      changed.push(entry);
    } else {
      unchangedCount++;
    }
  }
  const byKey = (a: ScanDiffEntry, b: ScanDiffEntry) =>
    `${a.package} ${a.advisoryId}`.localeCompare(`${b.package} ${b.advisoryId}`);
  added.sort(byKey);
  removed.sort(byKey);
  changed.sort(byKey);
  return { base, head, added, removed, changed, unchangedCount };
}

/** Map a scans row to the API-facing ScanMeta (drops the inventory blob). */
interface TrendFindingRow {
  scanId: string | null;
  package: string;
  advisoryId: string;
  verdict: string;
  taintStatus: string | null;
  taintTrust?: string | null;
}

/**
 * Join each scan with the counts of its findings: latest finding per (package,
 * advisory) WITHIN the scan — the rule `listVulnerabilities` and `diffScans`
 * both apply, so a chart's totals equal the table's for the same scan. Rows
 * must arrive newest-first. Shared by the per-project and the workspace trend.
 */
function countTrendPoints(metas: ScanMeta[], findingRows: TrendFindingRow[]): ScanTrendPoint[] {
  const latestByScan = new Map<string, Map<string, TrendFindingRow>>();
  for (const f of findingRows) {
    if (!f.scanId) continue;
    let perScan = latestByScan.get(f.scanId);
    if (!perScan) latestByScan.set(f.scanId, (perScan = new Map()));
    const key = `${f.package} ${f.advisoryId}`;
    if (!perScan.has(key)) perScan.set(key, f);
  }
  return metas.map((meta) => {
    const perScan = latestByScan.get(meta.id);
    let confirmedCount = 0;
    let reachableCount = 0;
    let unknownCount = 0;
    let notReachableCount = 0;
    for (const f of perScan?.values() ?? []) {
      if (isConfirmedFinding(f.verdict, { status: f.taintStatus, trust: f.taintTrust })) confirmedCount++;
      if (f.verdict === 'reachable' || f.verdict === 'used-in-app') reachableCount++;
      else if (f.verdict === 'unknown') unknownCount++;
      else if (f.verdict === 'not-reachable') notReachableCount++;
    }
    return {
      ...meta,
      // `undefined` and an empty map are different states, and only the first
      // means "never analysed". A scan can legitimately analyse and find
      // nothing, which IS a zero worth plotting.
      analyzed: perScan !== undefined,
      confirmedCount,
      reachableCount,
      unknownCount,
      notReachableCount,
    };
  });
}

function toScanMeta(r: {
  id: string;
  createdAt: Date;
  lockfileType: string;
  dependencyCount: number;
  vulnerableCount: number;
  gitCommit: string | null;
  gitBranch: string | null;
  gitDirty: boolean | null;
  lockfileHash: string | null;
}): ScanMeta {
  return {
    id: r.id,
    createdAt: r.createdAt.toISOString(),
    lockfileType: r.lockfileType,
    dependencyCount: r.dependencyCount,
    vulnerableCount: r.vulnerableCount,
    gitCommit: r.gitCommit,
    gitBranch: r.gitBranch,
    gitDirty: r.gitDirty,
    lockfileHash: r.lockfileHash,
  };
}

/** Coerce a timestamp aggregate (Date or ISO string) to ISO; null passes through. */
function toIso(v: Date | string | null): string | null {
  if (v == null) return null;
  return v instanceof Date ? v.toISOString() : new Date(v).toISOString();
}

/** A transaction handle — same query API as `Database`, scoped to one tx. */
type Tx = Parameters<Parameters<Database['transaction']>[0]>[0];

/** Drizzle/Postgres implementation of the persistence boundary. */
export class DrizzleRepo implements Repo {
  constructor(private readonly db: Database) {}

  async upsertProject(name: string, rootPath: string): Promise<Project> {
    const [row] = await this.db
      .insert(projects)
      .values({ name, rootPath })
      .onConflictDoUpdate({ target: projects.rootPath, set: { name } })
      .returning();
    return toProject(row!);
  }

  async getProject(id: string): Promise<Project | undefined> {
    const [row] = await this.db.select().from(projects).where(eq(projects.id, id));
    return row ? toProject(row) : undefined;
  }

  async setApproxTimeoutSec(projectId: string, seconds: number | null): Promise<void> {
    await this.db
      .update(projects)
      .set({ approxTimeoutSec: seconds })
      .where(eq(projects.id, projectId));
  }

  async setApproxModuleTimeoutSec(projectId: string, seconds: number | null): Promise<void> {
    await this.db
      .update(projects)
      .set({ approxModuleTimeoutSec: seconds })
      .where(eq(projects.id, projectId));
  }

  async setMaxIndirections(projectId: string, maxIndirections: number | null): Promise<void> {
    await this.db
      .update(projects)
      .set({ maxIndirections })
      .where(eq(projects.id, projectId));
  }

  async setMaxScopePackages(projectId: string, maxScopePackages: number | null): Promise<void> {
    await this.db.update(projects).set({ maxScopePackages }).where(eq(projects.id, projectId));
  }

  async setDeployment(projectId: string, deployment: 'self-hosted' | 'managed' | null): Promise<void> {
    await this.db.update(projects).set({ deployment }).where(eq(projects.id, projectId));
  }

  async setScriptAnalysis(projectId: string, mode: 'analyze' | null): Promise<void> {
    await this.db.update(projects).set({ scriptAnalysis: mode }).where(eq(projects.id, projectId));
  }

  async setStorageSources(projectId: string, on: boolean): Promise<void> {
    await this.db.update(projects).set({ storageSources: on }).where(eq(projects.id, projectId));
  }

  async setHostOs(projectId: string, hostOs: 'windows' | 'linux' | 'macos' | null): Promise<void> {
    await this.db.update(projects).set({ hostOs }).where(eq(projects.id, projectId));
  }

  async setRuntimeScripts(projectId: string, runtimeScripts: string[]): Promise<void> {
    await this.db.update(projects).set({ runtimeScripts }).where(eq(projects.id, projectId));
  }

  async setServedDirs(projectId: string, servedDirs: string[]): Promise<void> {
    await this.db.update(projects).set({ servedDirs }).where(eq(projects.id, projectId));
  }

  async setAppPackages(projectId: string, appPackages: string[]): Promise<void> {
    await this.db.update(projects).set({ appPackages }).where(eq(projects.id, projectId));
  }

  async deleteProject(id: string): Promise<void> {
    // FK onDelete: 'cascade' removes scans/analyses/findings/triage (+events).
    await this.db.delete(projects).where(eq(projects.id, id));
  }

  async deleteProjects(ids: readonly string[]): Promise<DeletedProject[]> {
    const wanted = [...new Set(ids)];
    if (wanted.length === 0) return [];
    return this.db.transaction(async (tx) => {
      const rows = await tx
        .select({ id: projects.id, name: projects.name, rootPath: projects.rootPath })
        .from(projects)
        .where(inArray(projects.id, wanted));
      if (rows.length === 0) return [];
      const found = rows.map((r) => r.id);
      // Counted and collected BEFORE the rows go: the cascade below takes them.
      const analysisRows = await tx
        .select({ projectId: analyses.projectId, logPath: analyses.logPath })
        .from(analyses)
        .where(inArray(analyses.projectId, found));
      const findingRows = await tx
        .select({ projectId: findings.projectId, n: count() })
        .from(findings)
        .where(inArray(findings.projectId, found))
        .groupBy(findings.projectId);
      const findingsBy = new Map(findingRows.map((r) => [r.projectId, Number(r.n)]));
      // FK onDelete: 'cascade' removes scans/analyses/findings/triage (+events) and project specs.
      await tx.delete(projects).where(inArray(projects.id, found));
      return rows.map((r) => {
        const mine = analysisRows.filter((a) => a.projectId === r.id);
        return {
          id: r.id,
          name: r.name,
          rootPath: r.rootPath,
          analyses: mine.length,
          findings: findingsBy.get(r.id) ?? 0,
          logNames: mine.map((a) => a.logPath).filter((n): n is string => Boolean(n)),
        };
      });
    });
  }

  async listProjects(): Promise<ProjectWithCounts[]> {
    const rows = await this.db.select().from(projects).orderBy(desc(projects.createdAt));
    const triageRows = await this.db
      .select({
        projectId: triage.projectId,
        status: triage.vexStatus,
        package: triage.package,
        advisoryId: triage.advisoryId,
      })
      .from(triage);
    // Latest finding per (project, package, advisory) → whether it's confirmed.
    // Project ONLY `taint.status` (`->>'status'`) rather than the whole `taint`
    // JSONB (which carries sources/sinks/paths/reason) — the dashboard scan reads
    // every finding across every project, so pulling the full JSONB per row is the
    // dominant transfer/memory cost. `isConfirmedFinding` needs only the status.
    const findingRows = await this.db
      .select({
        projectId: findings.projectId,
        package: findings.package,
        advisoryId: findings.advisoryId,
        verdict: findings.verdict,
        taintStatus: sql<string | null>`${findings.taint}->>'status'`,
        taintTrust: sql<string | null>`${findings.taint}->>'trust'`,
        createdAt: findings.createdAt,
      })
      .from(findings)
      .orderBy(desc(findings.createdAt));
    const latestFinding = new Map<string, (typeof findingRows)[number]>();
    for (const f of findingRows) {
      const key = `${f.projectId} ${f.package} ${f.advisoryId}`;
      if (!latestFinding.has(key)) latestFinding.set(key, f);
    }

    // Most recent scan timestamp per project (for "last scanned" on the dashboard).
    const scanRows = await this.db
      .select({ projectId: scans.projectId, lastScannedAt: max(scans.createdAt) })
      .from(scans)
      .groupBy(scans.projectId);
    const lastScannedByProject = new Map<string, string | null>();
    for (const s of scanRows) lastScannedByProject.set(s.projectId, toIso(s.lastScannedAt));

    // Newest analysis per (project, status) — folded to "last analysis" per project.
    const analysisRows = await this.db
      .select({ projectId: analyses.projectId, status: analyses.status, newest: max(analyses.createdAt) })
      .from(analyses)
      .groupBy(analyses.projectId, analyses.status);
    const analysisGroups = new Map<string, Array<{ status: string; newest: string | null }>>();
    for (const a of analysisRows) {
      let g = analysisGroups.get(a.projectId);
      if (!g) analysisGroups.set(a.projectId, (g = []));
      g.push({ status: a.status, newest: toIso(a.newest) });
    }

    const countsByProject = new Map<string, Record<VexStatus, number>>();
    const verdictByProject = new Map<string, ProjectWithCounts['verdictCounts']>();
    for (const t of triageRows) {
      let counts = countsByProject.get(t.projectId);
      if (!counts) countsByProject.set(t.projectId, (counts = EMPTY_COUNTS()));
      counts[t.status as VexStatus]++;
      const f = latestFinding.get(`${t.projectId} ${t.package} ${t.advisoryId}`);
      if (!f) continue;
      let vc = verdictByProject.get(t.projectId);
      if (!vc)
        verdictByProject.set(
          t.projectId,
          (vc = { exploitable: 0, reachable: 0, unknown: 0, notReachable: 0 }),
        );
      // Partition each finding into exactly one tier: exploitable (confirmed) sits
      // above the raw verdict, so it is checked first; the rest fall to their verdict.
      if (isConfirmedFinding(f.verdict, { status: f.taintStatus, trust: f.taintTrust })) vc.exploitable++;
      else if (f.verdict === 'reachable' || f.verdict === 'used-in-app') vc.reachable++;
      else if (f.verdict === 'unknown') vc.unknown++;
      else if (f.verdict === 'not-reachable') vc.notReachable++;
    }
    const EMPTY_VERDICTS = (): ProjectWithCounts['verdictCounts'] => ({
      exploitable: 0,
      reachable: 0,
      unknown: 0,
      notReachable: 0,
    });
    return rows.map((r) => ({
      ...toProject(r),
      statusCounts: countsByProject.get(r.id) ?? EMPTY_COUNTS(),
      confirmedCount: verdictByProject.get(r.id)?.exploitable ?? 0,
      verdictCounts: verdictByProject.get(r.id) ?? EMPTY_VERDICTS(),
      lastScannedAt: lastScannedByProject.get(r.id) ?? null,
      lastAnalysis: foldLastAnalysis(analysisGroups.get(r.id) ?? []),
    }));
  }

  async saveScan(
    projectId: string,
    inventory: InventoryReport,
    codeVersion?: CodeVersion,
  ): Promise<string> {
    const [row] = await this.db
      .insert(scans)
      .values({
        projectId,
        lockfileType: inventory.lockfileType,
        dependencyCount: inventory.dependencyCount,
        vulnerableCount: inventory.vulnerableCount,
        inventory,
        gitCommit: codeVersion?.gitCommit ?? null,
        gitBranch: codeVersion?.gitBranch ?? null,
        gitDirty: codeVersion?.gitDirty ?? null,
        lockfileHash: codeVersion?.lockfileHash ?? null,
      })
      .returning({ id: scans.id });
    return row!.id;
  }

  async getLatestScan(projectId: string): Promise<InventoryReport | undefined> {
    const [row] = await this.db
      .select()
      .from(scans)
      .where(eq(scans.projectId, projectId))
      .orderBy(desc(scans.createdAt))
      .limit(1);
    return row ? (row.inventory as InventoryReport) : undefined;
  }

  async getLatestScanMeta(projectId: string): Promise<ScanMeta | undefined> {
    const [row] = await this.db
      .select()
      .from(scans)
      .where(eq(scans.projectId, projectId))
      .orderBy(desc(scans.createdAt))
      .limit(1);
    return row ? toScanMeta(row) : undefined;
  }

  async listScans(projectId: string): Promise<ScanMeta[]> {
    const rows = await this.db
      .select()
      .from(scans)
      .where(eq(scans.projectId, projectId))
      .orderBy(desc(scans.createdAt));
    return rows.map(toScanMeta);
  }

  async scanTrend(projectId: string): Promise<ScanTrendPoint[]> {
    const scanRows = await this.db
      .select()
      .from(scans)
      .where(eq(scans.projectId, projectId))
      .orderBy(scans.createdAt); // oldest first — plot order, decided once
    if (scanRows.length === 0) return [];
    const findingRows = await this.trendFindingRows(eq(findings.projectId, projectId));
    return countTrendPoints(scanRows.map(toScanMeta), findingRows);
  }

  async workspaceTrend(): Promise<WorkspaceTrendPoint[]> {
    // Every scan of every project, with the project's name for the readout; the
    // fold into one series happens in `buildWorkspaceTrend`.
    const scanRows = await this.db
      .select({ scan: scans, projectName: projects.name })
      .from(scans)
      .innerJoin(projects, eq(scans.projectId, projects.id))
      .orderBy(scans.createdAt);
    if (scanRows.length === 0) return [];
    const findingRows = await this.trendFindingRows();
    const points = countTrendPoints(
      scanRows.map((r) => toScanMeta(r.scan)),
      findingRows,
    );
    const byScan = new Map(scanRows.map((r) => [r.scan.id, r]));
    return buildWorkspaceTrend(
      points.map((p) => {
        const r = byScan.get(p.id)!;
        return { ...p, projectId: r.scan.projectId, projectName: r.projectName };
      }),
    );
  }

  /**
   * The finding rows a trend needs — for one project, or for the workspace when
   * no filter is given.
   *
   * Project ONLY what the counts need, and reduce `taint` to its status string
   * (`->>'status'`) rather than pulling the whole JSONB — it carries sources,
   * sinks, paths and reason, and this read spans every finding of every scan.
   * Same reduction `listVulnerabilities` makes, for the same reason. A finding
   * whose scan was deleted is undateable and belongs to no point. Newest first,
   * so the first row seen per key within a scan is the one that counts.
   */
  private async trendFindingRows(filter?: SQL): Promise<TrendFindingRow[]> {
    const dated = sql`${findings.scanId} is not null`;
    return this.db
      .select({
        scanId: findings.scanId,
        package: findings.package,
        advisoryId: findings.advisoryId,
        verdict: findings.verdict,
        taintStatus: sql<string | null>`${findings.taint}->>'status'`,
        taintTrust: sql<string | null>`${findings.taint}->>'trust'`,
      })
      .from(findings)
      .where(filter ? and(filter, dated) : dated)
      .orderBy(desc(findings.createdAt));
  }

  async getScan(
    scanId: string,
  ): Promise<{ meta: ScanMeta; inventory: InventoryReport } | undefined> {
    const [row] = await this.db.select().from(scans).where(eq(scans.id, scanId));
    return row ? { meta: toScanMeta(row), inventory: row.inventory as InventoryReport } : undefined;
  }

  /** Count what a scan deletion would take with it (see `deleteScan`). */
  private async scanDeletionCounts(
    tx: Tx | Database,
    projectId: string,
    scanId: string,
  ): Promise<{ analyses: number; findings: number }> {
    const [a] = await tx
      .select({ n: count() })
      .from(analyses)
      .where(and(eq(analyses.projectId, projectId), eq(analyses.scanId, scanId)));
    const [f] = await tx
      .select({ n: count() })
      .from(findings)
      .where(and(eq(findings.projectId, projectId), eq(findings.scanId, scanId)));
    return { analyses: a?.n ?? 0, findings: f?.n ?? 0 };
  }

  async previewScanDeletion(
    projectId: string,
    scanId: string,
  ): Promise<{ analyses: number; findings: number } | undefined> {
    const [scan] = await this.db
      .select({ id: scans.id })
      .from(scans)
      .where(and(eq(scans.id, scanId), eq(scans.projectId, projectId)));
    if (!scan) return undefined;
    return this.scanDeletionCounts(this.db, projectId, scanId);
  }

  async deleteScan(
    projectId: string,
    scanId: string,
  ): Promise<{ analyses: number; findings: number; logNames: string[] } | undefined> {
    // Scoped by projectId as well as id: the scan id arrives from a URL, and a
    // valid id belonging to ANOTHER project must read as "not found" here rather
    // than delete someone else's history.
    const [scan] = await this.db
      .select({ id: scans.id })
      .from(scans)
      .where(and(eq(scans.id, scanId), eq(scans.projectId, projectId)));
    if (!scan) return undefined;

    return this.db.transaction(async (tx) => {
      const removed = await this.scanDeletionCounts(tx, projectId, scanId);
      // Collect the log names BEFORE the rows go, so the caller can remove the
      // files. An orphaned log is the file-system twin of the undateable row the
      // explicit deletes below exist to prevent.
      const logRows = await tx
        .select({ logPath: analyses.logPath })
        .from(analyses)
        .where(and(eq(analyses.projectId, projectId), eq(analyses.scanId, scanId)));
      // Findings first, explicitly. Their FK is ON DELETE SET NULL, so dropping
      // the scan alone would leave them behind with scan_id NULL — invisible to
      // every as-of-scan view and to the diff, yet still counted in the project's
      // vulnerability list. Undateable, undiffable rows are worse than no rows.
      await tx
        .delete(findings)
        .where(and(eq(findings.projectId, projectId), eq(findings.scanId, scanId)));
      await tx
        .delete(analyses)
        .where(and(eq(analyses.projectId, projectId), eq(analyses.scanId, scanId)));
      await tx.delete(scans).where(and(eq(scans.id, scanId), eq(scans.projectId, projectId)));
      return {
        ...removed,
        logNames: logRows.map((r) => r.logPath).filter((n): n is string => Boolean(n)),
      };
    });
  }

  async diffScans(
    projectId: string,
    baseScanId: string,
    headScanId: string,
  ): Promise<ScanDiff | undefined> {
    const [baseScan, headScan] = await Promise.all([
      this.getScan(baseScanId),
      this.getScan(headScanId),
    ]);
    if (!baseScan || !headScan) return undefined;
    const rows = await this.db
      .select()
      .from(findings)
      .where(and(eq(findings.projectId, projectId), inArray(findings.scanId, [baseScanId, headScanId])))
      .orderBy(desc(findings.createdAt));
    // Latest finding per (package, advisory) within a given scan.
    const latestFor = (scanId: string): Map<string, DiffFinding> => {
      const m = new Map<string, DiffFinding>();
      for (const f of rows) {
        if (f.scanId !== scanId) continue;
        const key = `${f.package} ${f.advisoryId}`;
        if (!m.has(key)) m.set(key, f);
      }
      return m;
    };
    return buildScanDiff(baseScan.meta, headScan.meta, latestFor(baseScanId), latestFor(headScanId));
  }

  async createAnalysis(
    projectId: string,
    pkg: string,
    scanId?: string,
    logPath?: string,
  ): Promise<string> {
    const [row] = await this.db
      .insert(analyses)
      .values({
        projectId,
        package: pkg,
        status: 'running',
        scanId: scanId ?? null,
        logPath: logPath ?? null,
      })
      .returning({ id: analyses.id });
    return row!.id;
  }

  async getAnalysisContexts(analysisId: string): Promise<AnalysisContexts | undefined> {
    // Projected: `contexts` only, never the call/flow graphs on the same row.
    const [a] = await this.db
      .select({ analysisId: analyses.id, projectId: analyses.projectId, package: analyses.package, contexts: analyses.contexts })
      .from(analyses)
      .where(eq(analyses.id, analysisId));
    if (!a) return undefined;
    const rows = await this.db.select({ contexts: findings.contexts }).from(findings).where(eq(findings.analysisId, analysisId));
    return {
      analysisId: a.analysisId,
      projectId: a.projectId,
      package: a.package,
      contexts: analysisContextRows(a.contexts, rows.map((r) => r.contexts as FindingContextRow[] | null)),
    };
  }

  async getAnalysisLogRef(
    analysisId: string,
  ): Promise<
    { analysisId: string; projectId: string; package: string; status: string; logPath: string | null } | undefined
  > {
    // Projected, not a bare select(): this table carries `call_graph`/`flow_graph`,
    // which Postgres TOASTs out of line and which this route has no use for.
    const [row] = await this.db
      .select({
        analysisId: analyses.id,
        projectId: analyses.projectId,
        package: analyses.package,
        status: analyses.status,
        logPath: analyses.logPath,
      })
      .from(analyses)
      .where(eq(analyses.id, analysisId));
    return row;
  }

  async completeAnalysis(analysisId: string, report: ReachabilityReport): Promise<void> {
    const [a] = await this.db.select().from(analyses).where(eq(analyses.id, analysisId));
    if (!a) return;
    // Atomic: mark the analysis done AND write its findings/triage in ONE
    // transaction, so a crash mid-write can't leave an analysis `done` with a
    // partial finding set. Idempotent: clear this analysis's prior findings first,
    // so a retry can't duplicate rows (findings has no analysis+advisory unique key).
    await this.db.transaction(async (tx) => {
      await tx
        .update(analyses)
        .set({
          status: 'done',
          scopeMode: report.scopeMode,
          analysisReduced: report.analysisReduced,
          jellyStats: report.jelly,
          contexts: (report as { contexts?: unknown }).contexts ?? null,
          callGraph: (report as { callGraph?: unknown }).callGraph ?? null,
          flowGraph: (report as { flowGraph?: unknown }).flowGraph ?? null,
          taint: (report as { taint?: unknown }).taint ?? null,
          finishedAt: new Date(),
        })
        .where(eq(analyses.id, analysisId));

      await tx.delete(findings).where(eq(findings.analysisId, analysisId));

      for (const f of report.findings) {
        await tx.insert(findings).values({
          analysisId,
          projectId: a.projectId,
          scanId: a.scanId ?? null,
          package: f.package,
          advisoryId: f.advisoryId,
          verdict: f.verdict,
          reason: f.reason,
          aliases: f.aliases,
          versionRange: f.versionRange ?? null,
          vulnerableSymbol: f.vulnerableSymbol ?? null,
          targets: f.targets ?? null,
          evidencePath: f.evidencePath ?? null,
          callSite: (f as { callSite?: unknown }).callSite ?? null,
          codeContext: f.codeContext ?? null,
          evidenceNodeIds: (f as { evidenceNodeIds?: unknown }).evidenceNodeIds ?? null,
          taint: (f as { taint?: unknown }).taint ?? null,
          unknownReason: (f as { unknownReason?: unknown }).unknownReason ?? null,
          provedBy: (f as { provedBy?: string }).provedBy ?? null,
          informational: (f as { informational?: boolean }).informational ?? false,
          requiresFeature: (f as { requiresFeature?: string }).requiresFeature ?? null,
          notApplicable: (f as { notApplicable?: boolean }).notApplicable ?? false,
          contexts: (f as { contexts?: unknown }).contexts ?? null,
          exposure: (f as { exposure?: unknown }).exposure ?? null,
        });
        // Ensure a stable triage row exists (default status) for this vuln.
        await tx
          .insert(triage)
          .values({ projectId: a.projectId, package: f.package, advisoryId: f.advisoryId })
          .onConflictDoNothing({ target: [triage.projectId, triage.package, triage.advisoryId] });
      }
    });
  }

  async failAnalysis(analysisId: string, error: string): Promise<void> {
    await this.db
      .update(analyses)
      .set({ status: 'error', error, finishedAt: new Date() })
      .where(eq(analyses.id, analysisId));
  }

  async listVulnerabilities(
    projectId: string,
    opts?: { scanId?: string },
  ): Promise<VulnerabilityRow[]> {
    const triageRows = await this.db.select().from(triage).where(eq(triage.projectId, projectId));
    if (triageRows.length === 0) return [];
    const triageByKey = new Map(triageRows.map((t) => [`${t.package} ${t.advisoryId}`, t]));

    // Latest finding per (package, advisory) — scoped to a scan session when asked
    // (the historical "as of scan X" view), else the newest across all scans.
    const scope = opts?.scanId
      ? and(eq(findings.projectId, projectId), eq(findings.scanId, opts.scanId))
      : eq(findings.projectId, projectId);
    // Project ONLY the columns the row output uses — NOT `codeContext`/`evidencePath`/
    // `targets`/`evidenceNodeIds`/`callSite`/`taint` (large JSONB the list discards);
    // `taint` is reduced to its `status` string. Cuts the per-row transfer on a list
    // that reads every finding of the project.
    const findingRows = await this.db
      .select({
        id: findings.id,
        package: findings.package,
        advisoryId: findings.advisoryId,
        aliases: findings.aliases,
        verdict: findings.verdict,
        reason: findings.reason,
        versionRange: findings.versionRange,
        vulnerableSymbol: findings.vulnerableSymbol,
        taintStatus: sql<string | null>`${findings.taint}->>'status'`,
        taintTrust: sql<string | null>`${findings.taint}->>'trust'`,
        reviewSinkCount: sql<number>`coalesce(jsonb_array_length(case when jsonb_typeof(${findings.taint}->'reviewSinks') = 'array' then ${findings.taint}->'reviewSinks' end), 0)`,
        unknownCause: sql<string | null>`${findings.unknownReason}->>'cause'`,
        informational: findings.informational,
        requiresFeature: findings.requiresFeature,
        notApplicable: findings.notApplicable,
        exposureOutcome: sql<string | null>`${findings.exposure}->>'outcome'`,
        // The npm-script contexts that do NOT prove the package unreachable, by name.
        scriptExposure: sql<string[] | null>`jsonb_path_query_array(${findings.contexts}, '$[*] ? (@.verdict != "not-reachable").context')`,
        createdAt: findings.createdAt,
      })
      .from(findings)
      .where(scope)
      .orderBy(desc(findings.createdAt));
    const latest = new Map<string, (typeof findingRows)[number]>();
    for (const f of findingRows) {
      const key = `${f.package} ${f.advisoryId}`;
      if (!latest.has(key)) latest.set(key, f);
    }

    // First/last seen span the WHOLE project history (a lifetime fact of the vuln),
    // independent of the scan scope above.
    const spanRows = await this.db
      .select({
        package: findings.package,
        advisoryId: findings.advisoryId,
        firstSeen: min(findings.createdAt),
        lastSeen: max(findings.createdAt),
      })
      .from(findings)
      .where(eq(findings.projectId, projectId))
      .groupBy(findings.package, findings.advisoryId);
    const span = new Map<string, { first: string | null; last: string | null }>();
    for (const s of spanRows) {
      span.set(`${s.package} ${s.advisoryId}`, { first: toIso(s.firstSeen), last: toIso(s.lastSeen) });
    }

    const out: VulnerabilityRow[] = [];
    for (const [key, f] of latest) {
      const t = triageByKey.get(key);
      if (!t) continue;
      const analyzedAt = f.createdAt.toISOString();
      const s = span.get(key);
      out.push({
        triageId: t.id,
        findingId: f.id,
        package: t.package,
        advisoryId: t.advisoryId,
        aliases: (f.aliases as string[]) ?? [],
        verdict: f.verdict,
        reason: f.reason,
        vexStatus: t.vexStatus as VexStatus,
        versionRange: f.versionRange,
        vulnerableSymbol: f.vulnerableSymbol,
        updatedAt: t.updatedAt.toISOString(),
        analyzedAt,
        firstSeenAt: s?.first ?? analyzedAt,
        lastSeenAt: s?.last ?? analyzedAt,
        taintStatus: (f.taintStatus as 'reaches' | 'no-path' | 'unknown' | null) ?? null,
        confirmed: isConfirmedFinding(f.verdict, { status: f.taintStatus, trust: f.taintTrust }),
        review: isStoredReviewFinding(f.verdict, { status: f.taintStatus, trust: f.taintTrust }),
        reviewSinks: Number(f.reviewSinkCount ?? 0),
        informational: f.informational,
        requiresFeature: f.requiresFeature ?? null,
        notApplicable: f.notApplicable ?? false,
        unknownCause: (f.unknownCause as UnknownCause | null) ?? null,
        scriptExposure: f.scriptExposure ?? [],
        exposure: (f.exposureOutcome as VulnerabilityRow['exposure']) ?? null,
      });
    }
    // Most recently analyzed first.
    out.sort((a, b) => b.analyzedAt.localeCompare(a.analyzedAt));
    return out;
  }

  async getFinding(findingId: string): Promise<FindingDetail | undefined> {
    const [f] = await this.db.select().from(findings).where(eq(findings.id, findingId));
    if (!f) return undefined;
    // Project the analysis columns explicitly. A bare `select()` here would drag
    // `flow_graph` — the heaviest column on the table — into a route that loads
    // on every finding visit and never renders it. The flow graph has its own
    // route; see `getFindingFlowGraph`.
    const [a] = await this.db
      .select({
        callGraph: analyses.callGraph,
        jellyStats: analyses.jellyStats,
        taint: analyses.taint,
      })
      .from(analyses)
      .where(eq(analyses.id, f.analysisId));
    // Join the CVE description live from the effective spec (source of truth), so
    // editing the spec's prose reflects on every finding without re-analyzing.
    // Disabled global specs count here: disabling stops FUTURE analyses, it must
    // not strip the description from findings an earlier analysis produced.
    const [allGlobal, projectOwn] = await Promise.all([
      this.db.select({ spec: globalSpecs.spec }).from(globalSpecs),
      this.getProjectSpecs(f.projectId),
    ]);
    const specs = mergeEffectiveSpecs(allGlobal.map((r) => r.spec as VulnerableFunctionSpec), projectOwn);
    const spec = specs.find((s) => s.package === f.package && s.advisoryId === f.advisoryId);
    return {
      id: f.id,
      analysisId: f.analysisId,
      projectId: f.projectId,
      package: f.package,
      advisoryId: f.advisoryId,
      verdict: f.verdict,
      reason: f.reason,
      aliases: (f.aliases as string[]) ?? [],
      versionRange: f.versionRange,
      vulnerableSymbol: f.vulnerableSymbol,
      description: spec?.description ?? null,
      apiPatterns: spec ? specPatterns(spec) : null,
      targets: f.targets,
      evidencePath: f.evidencePath,
      callSite: f.callSite ?? null,
      codeContext: f.codeContext,
      evidenceNodeIds: f.evidenceNodeIds,
      taint: f.taint,
      informational: f.informational,
      requiresFeature: f.requiresFeature ?? null,
      notApplicable: f.notApplicable ?? false,
      unknownReason: (f.unknownReason as UnknownReason | null) ?? null,
      provedBy: (f.provedBy as FindingDetail['provedBy']) ?? null,
      contexts: (f.contexts as FindingContextRow[] | null) ?? null,
      exposure: (f.exposure as FindingDetail['exposure']) ?? null,
      callGraph: a?.callGraph ?? null,
      jellyStats: a?.jellyStats ?? null,
      taintMeta: a?.taint ?? null,
    };
  }

  /**
   * The enriched flow graph for a finding's ANALYSIS, plus the nodes this
   * particular finding puts on its evidence path.
   *
   * One graph per analysis with a per-finding highlight, mirroring how
   * `analyses.call_graph` and `findings.evidence_node_ids` already divide the
   * work: the analysis serializes once over the union of every finding's
   * targets, and each finding says which part of it is its own.
   *
   * A single-column read on its own route, because the document is the heaviest
   * thing the schema stores and only this page wants it.
   */
  async getFindingFlowGraph(findingId: string): Promise<FindingFlowGraph | undefined> {
    const [f] = await this.db
      .select({
        analysisId: findings.analysisId,
        evidenceNodeIds: findings.evidenceNodeIds,
        advisoryId: findings.advisoryId,
        taint: findings.taint,
      })
      .from(findings)
      .where(eq(findings.id, findingId));
    if (!f) return undefined;
    const [a] = await this.db
      .select({ flowGraph: analyses.flowGraph })
      .from(analyses)
      .where(eq(analyses.id, f.analysisId));
    const ids = (f.evidenceNodeIds as number[] | null) ?? [];
    const graph = (a?.flowGraph as FindingFlowGraph['graph']) ?? null;
    // The definition layer's traces are keyed by (advisory, sink); this finding's
    // own sinks are in its persisted taint result, so the join is exact.
    let definition: NonNullable<FindingFlowGraph['highlight']['definition']> | undefined;
    const traces = graph?.definition?.traces;
    if (traces && traces.length > 0) {
      const taint = f.taint as { sinks?: { file: string; line: number }[]; path?: unknown } | null;
      const sinkKeys = new Set((taint?.sinks ?? []).map((s) => `${s.file}:${s.line}`));
      const nodeIds = new Set<string>();
      const edgeIds = new Set<string>();
      const steps: Record<string, number> = {};
      let numbered = false;
      for (const t of traces) {
        if (t.advisoryId !== f.advisoryId) continue;
        // A finding written before sinks were recorded matches by advisory alone.
        if (sinkKeys.size > 0 && !sinkKeys.has(`${t.sink.file}:${t.sink.line}`)) continue;
        for (const n of t.nodeIds) nodeIds.add(n);
        for (const e of t.edgeIds) edgeIds.add(e);
        if (t.steps) {
          numbered = true;
          for (const [e, n] of Object.entries(t.steps)) if (!(e in steps)) steps[e] = n;
        }
      }
      if (nodeIds.size > 0) definition = { nodeIds: [...nodeIds], edgeIds: [...edgeIds], ...(numbered ? { steps } : {}) };
    }
    return {
      graph,
      // Call-layer ids are namespaced `c:<functionIndex>`; `evidence_node_ids`
      // holds the raw Jelly indices, so the mapping is the namespace prefix.
      highlight: { nodeIds: ids.map((i) => `c:${i}`), ...(definition ? { definition } : {}) },
    };
  }

  async setTriage(triageId: string, vexStatus: VexStatus, note: string | null): Promise<void> {
    // Atomic: the status update and its audit-log event must both land or neither.
    await this.db.transaction(async (tx) => {
      await tx
        .update(triage)
        .set({ vexStatus, note, updatedAt: new Date() })
        .where(eq(triage.id, triageId));
      await tx.insert(triageEvents).values({ triageId, vexStatus, note });
    });
  }

  async getTriageHistory(triageId: string): Promise<TriageEvent[]> {
    const rows = await this.db
      .select()
      .from(triageEvents)
      .where(eq(triageEvents.triageId, triageId))
      .orderBy(desc(triageEvents.createdAt));
    return rows.map((r) => ({ vexStatus: r.vexStatus as VexStatus, note: r.note, createdAt: r.createdAt.toISOString() }));
  }

  async addComment(triageId: string, body: string): Promise<void> {
    await this.db.insert(triageComments).values({ triageId, body });
  }

  async getActivity(triageId: string): Promise<ActivityItem[]> {
    const [events, comments] = await Promise.all([
      this.db.select().from(triageEvents).where(eq(triageEvents.triageId, triageId)),
      this.db.select().from(triageComments).where(eq(triageComments.triageId, triageId)),
    ]);
    const items: ActivityItem[] = [
      ...events.map((e) => ({
        kind: 'status' as const,
        vexStatus: e.vexStatus as VexStatus,
        body: e.note,
        createdAt: e.createdAt.toISOString(),
      })),
      ...comments.map((c) => ({ kind: 'comment' as const, body: c.body, createdAt: c.createdAt.toISOString() })),
    ];
    items.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    return items;
  }

  async getSinkTriage(triageId: string): Promise<SinkMark[]> {
    const rows = await this.db.select().from(triageSinks).where(eq(triageSinks.triageId, triageId));
    return rows.map((r) => ({ sinkKey: r.sinkKey, status: r.status as SinkStatus }));
  }

  async setSinkTriage(triageId: string, sinkKey: string, status: SinkStatus): Promise<void> {
    // Atomic: the sink mark upsert and any derived-VEX recompute it triggers must
    // land together (the recompute reads the just-written mark within the tx).
    await this.db.transaction(async (tx) => {
      await tx
        .insert(triageSinks)
        .values({ triageId, sinkKey, status, updatedAt: new Date() })
        .onConflictDoUpdate({
          target: [triageSinks.triageId, triageSinks.sinkKey],
          set: { status, updatedAt: new Date() },
        });
      await this.recomputeVexFromSinks(tx, triageId, sinkKey, status);
    });
  }

  async getSinkComments(triageId: string): Promise<SinkComment[]> {
    const rows = await this.db
      .select()
      .from(sinkComments)
      .where(eq(sinkComments.triageId, triageId))
      .orderBy(desc(sinkComments.createdAt));
    return rows.map((r) => ({ id: r.id, sinkKey: r.sinkKey, body: r.body, createdAt: r.createdAt.toISOString() }));
  }

  async addSinkComment(triageId: string, sinkKey: string, body: string): Promise<SinkComment> {
    const [row] = await this.db
      .insert(sinkComments)
      .values({ triageId, sinkKey, body })
      .returning();
    return { id: row!.id, sinkKey: row!.sinkKey, body: row!.body, createdAt: row!.createdAt.toISOString() };
  }

  async deleteSinkComment(commentId: string): Promise<void> {
    await this.db.delete(sinkComments).where(eq(sinkComments.id, commentId));
  }

  /** Recompute the advisory VEX from the sink marks (only when there are sinks).
   *  Runs on the caller's transaction (`tx`) so the read of the sink marks and the
   *  derived triage update are consistent and atomic with the mark that triggered it. */
  private async recomputeVexFromSinks(
    tx: Tx,
    triageId: string,
    changedKey: string,
    changedStatus: SinkStatus,
  ): Promise<void> {
    const [t] = await tx.select().from(triage).where(eq(triage.id, triageId));
    if (!t) return;
    const [f] = await tx
      .select()
      .from(findings)
      .where(
        and(
          eq(findings.projectId, t.projectId),
          eq(findings.package, t.package),
          eq(findings.advisoryId, t.advisoryId),
        ),
      )
      .orderBy(desc(findings.createdAt));
    const sinks = sinksOfTaint(f?.taint);
    if (sinks.length === 0) return; // nothing to derive → keep the manual VEX
    const sinkRows = await tx.select().from(triageSinks).where(eq(triageSinks.triageId, triageId));
    const marks = new Map(sinkRows.map((r) => [r.sinkKey, r.status as SinkStatus]));
    const vex = deriveVex(sinks, marks);
    if (vex === (t.vexStatus as VexStatus)) return;
    // Inline the triage update + audit event on the SAME tx (don't call setTriage,
    // which would open a separate transaction).
    const note = `derived: ${changedKey} → ${changedStatus}`;
    await tx.update(triage).set({ vexStatus: vex, note, updatedAt: new Date() }).where(eq(triage.id, triageId));
    await tx.insert(triageEvents).values({ triageId, vexStatus: vex, note });
  }

  async listSpecs(projectId: string): Promise<ProjectSpecRow[]> {
    const rows = await this.db
      .select()
      .from(projectSpecs)
      .where(eq(projectSpecs.projectId, projectId))
      .orderBy(desc(projectSpecs.updatedAt));
    return rows.map((r) => ({
      id: r.id,
      advisoryId: r.advisoryId,
      package: r.package,
      source: r.source as SpecSource,
      createdAt: r.createdAt.toISOString(),
      updatedAt: r.updatedAt.toISOString(),
      spec: r.spec as VulnerableFunctionSpec,
    }));
  }

  async getProjectSpecs(projectId: string): Promise<VulnerableFunctionSpec[]> {
    const rows = await this.db
      .select({ spec: projectSpecs.spec })
      .from(projectSpecs)
      .where(eq(projectSpecs.projectId, projectId));
    return rows.map((r) => r.spec as VulnerableFunctionSpec);
  }

  async upsertSpecs(projectId: string, specs: VulnerableFunctionSpec[], source: SpecSource): Promise<number> {
    // All-or-nothing: a partial batch (some specs saved, some not) is worse than none.
    await this.db.transaction(async (tx) => {
      for (const spec of specs) {
        await tx
          .insert(projectSpecs)
          .values({ projectId, advisoryId: spec.advisoryId, package: spec.package, spec, source })
          .onConflictDoUpdate({
            target: [projectSpecs.projectId, projectSpecs.advisoryId, projectSpecs.package],
            set: { spec, source, updatedAt: new Date() },
          });
      }
    });
    return specs.length;
  }

  async updateSpec(projectId: string, specId: string, spec: VulnerableFunctionSpec): Promise<void> {
    await this.db
      .update(projectSpecs)
      .set({ spec, advisoryId: spec.advisoryId, package: spec.package, source: 'edited', updatedAt: new Date() })
      .where(and(eq(projectSpecs.id, specId), eq(projectSpecs.projectId, projectId)));
  }

  async deleteSpec(projectId: string, specId: string): Promise<void> {
    await this.db
      .delete(projectSpecs)
      .where(and(eq(projectSpecs.id, specId), eq(projectSpecs.projectId, projectId)));
  }

  async deleteAllSpecs(projectId: string): Promise<number> {
    const deleted = await this.db
      .delete(projectSpecs)
      .where(eq(projectSpecs.projectId, projectId))
      .returning({ id: projectSpecs.id });
    return deleted.length;
  }

  // --- global specs (shared library) ---

  async listGlobalSpecs(): Promise<ProjectSpecRow[]> {
    const rows = await this.db.select().from(globalSpecs).orderBy(desc(globalSpecs.updatedAt));
    return rows.map((r) => ({
      id: r.id,
      advisoryId: r.advisoryId,
      package: r.package,
      source: r.source as SpecSource,
      createdAt: r.createdAt.toISOString(),
      updatedAt: r.updatedAt.toISOString(),
      spec: r.spec as VulnerableFunctionSpec,
      enabled: r.enabled,
    }));
  }

  async getGlobalSpecs(): Promise<VulnerableFunctionSpec[]> {
    // Ordered, not physical row order: the spec order reaches Jelly's pattern
    // list, and the evidence path a finding shows followed it (the first reachable
    // match in pattern order), so an upsert that moved a row changed the web's
    // evidence with no code change. Deterministic order on both surfaces.
    const rows = await this.db
      .select({ spec: globalSpecs.spec })
      .from(globalSpecs)
      .where(eq(globalSpecs.enabled, true))
      .orderBy(globalSpecs.package, globalSpecs.advisoryId);
    return rows.map((r) => r.spec as VulnerableFunctionSpec);
  }

  async upsertGlobalSpecs(specs: VulnerableFunctionSpec[], source: SpecSource): Promise<number> {
    // All-or-nothing: never leave the shared library half-written.
    await this.db.transaction(async (tx) => {
      for (const spec of specs) {
        await tx
          .insert(globalSpecs)
          .values({ advisoryId: spec.advisoryId, package: spec.package, spec, source })
          .onConflictDoUpdate({
            target: [globalSpecs.advisoryId, globalSpecs.package],
            set: { spec, source, updatedAt: new Date() },
          });
      }
    });
    return specs.length;
  }

  async updateGlobalSpec(specId: string, spec: VulnerableFunctionSpec): Promise<void> {
    await this.db
      .update(globalSpecs)
      .set({ spec, advisoryId: spec.advisoryId, package: spec.package, source: 'edited', updatedAt: new Date() })
      .where(eq(globalSpecs.id, specId));
  }

  async setGlobalSpecEnabled(specId: string, enabled: boolean): Promise<boolean> {
    // Deliberately leaves updatedAt alone: that column means "spec content edited".
    const rows = await this.db
      .update(globalSpecs)
      .set({ enabled })
      .where(eq(globalSpecs.id, specId))
      .returning({ id: globalSpecs.id });
    return rows.length > 0;
  }

  async deleteGlobalSpec(specId: string): Promise<void> {
    await this.db.delete(globalSpecs).where(eq(globalSpecs.id, specId));
  }

  async deleteAllGlobalSpecs(): Promise<number> {
    const deleted = await this.db.delete(globalSpecs).returning({ id: globalSpecs.id });
    return deleted.length;
  }

  async getEffectiveSpecs(projectId: string): Promise<VulnerableFunctionSpec[]> {
    const [global, project] = await Promise.all([this.getGlobalSpecs(), this.getProjectSpecs(projectId)]);
    return mergeEffectiveSpecs(global, project);
  }
}

function toProject(row: typeof projects.$inferSelect): Project {
  return {
    id: row.id,
    name: row.name,
    rootPath: row.rootPath,
    appPackages: row.appPackages ?? [],
    approxTimeoutSec: row.approxTimeoutSec ?? null,
    // `?? null` for the same reason as the bound below: 0 means "watchdog off".
    approxModuleTimeoutSec: row.approxModuleTimeoutSec ?? null,
    // `?? null` and NOT `|| null`: 0 means UNBOUNDED and must survive the read.
    maxIndirections: row.maxIndirections ?? null,
    // `?? null` again: 0 means NO CAP and must survive the read.
    maxScopePackages: row.maxScopePackages ?? null,
    runtimeScripts: row.runtimeScripts ?? [],
    servedDirs: row.servedDirs ?? [],
    deployment: (row.deployment as Project['deployment']) ?? null,
    hostOs: (row.hostOs as Project['hostOs']) ?? null,
    scriptAnalysis: row.scriptAnalysis === 'analyze' ? 'analyze' : null,
    storageSources: row.storageSources !== false,
    createdAt: row.createdAt.toISOString(),
  };
}
