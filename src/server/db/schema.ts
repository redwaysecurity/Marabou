import {
  boolean,
  index,
  integer,
  jsonb,
  pgEnum,
  pgTable,
  text,
  timestamp,
  uniqueIndex,
  uuid,
} from 'drizzle-orm/pg-core';

/** VEX triage status per vulnerability (the manual-confirmation outcome). */
export const vexStatus = pgEnum('vex_status', [
  'under_investigation', // default — not yet triaged
  'affected', // confirmed reachable/exploitable (true positive)
  'not_affected', // reviewed and dismissed (false positive)
  'fixed', // remediated (upgraded/patched)
]);

/** Lifecycle of one per-package analysis job. */
export const analysisStatus = pgEnum('analysis_status', ['queued', 'running', 'done', 'error']);

export const projects = pgTable('projects', {
  id: uuid('id').defaultRandom().primaryKey(),
  name: text('name').notNull(),
  rootPath: text('root_path').notNull().unique(),
  /**
   * Packages that are really part of THIS app, not third-party deps — a
   * micro-frontend shipping its UI as private packages (`@acme/*`). The app module
   * closure descends into them, so their code is analyzed and their taint sources
   * and sinks are visible. Empty for a normal app. See `appPackages` in
   * `reachability/index.ts` — and note it is NOT Jelly's `includePackages` scope.
   */
  appPackages: jsonb('app_packages').$type<string[]>().notNull().default([]),
  /**
   * Wall-clock budget (seconds) for Jelly's `--approx` pass on THIS project.
   * NULL = use `DEFAULT_APPROX_TIMEOUT_SEC`. Persisted per project because it is a
   * property of the app, not of one analysis: a large closure needs approx to run
   * longer every time, and the per-run field made you retype it (and silently
   * reverted to the default on a page reload). Distinct from the analysis
   * `--timeout`, which bounds the whole Jelly run — approx has its own budget so a
   * single CPU-bound package cannot consume the entire scan.
   */
  approxTimeoutSec: integer('approx_timeout_sec'),
  /**
   * Per-MODULE watchdog (seconds) inside the approx pass on THIS project
   * (`--approx-module-timeout`). NULL = Jelly's own default (120s); **0 disables
   * the watchdog**.
   *
   * Not a duplicate of the budget above, which it cannot substitute for in either
   * direction: the phase budget is checked BETWEEN interpretation requests, so a
   * single file whose force-executed code spins forever is never reached by it
   * (the interpreter stays alive and simply stops answering), while this one
   * cannot bound the pass as a whole. Per project because a slow file is a
   * property of the app's dependencies, like the budget itself.
   */
  approxModuleTimeoutSec: integer('approx_module_timeout_sec'),
  /**
   * Bound on Jelly's points-to fixpoint for THIS project (`--max-indirections`).
   * NULL = use `DEFAULT_MAX_INDIRECTIONS`; **0 = unbounded** (the idiom this code
   * already uses for `taintTimeoutSec`), for an app small enough to afford the
   * full fixpoint.
   *
   * Persisted per project for the same reason as the approx budget: it is a
   * property of the app. A large app closure is what exhausts Jelly's heap, and
   * the bound is what lets such an app produce a result at all — so it has to be
   * settable BEFORE the first scan, which already deep-analyses every package.
   */
  maxIndirections: integer('max_indirections'),
  /**
   * Cap on a package's analysis SCOPE for THIS project (`--max-scope-packages`):
   * its prod path plus the packages that depend on it, in packages. NULL = use
   * `DEFAULT_MAX_SCOPE_PACKAGES`; **0 = no cap**. Per project like the bound
   * above: a hoisted utility's dependent family (lodash under a charting library)
   * is a property of the app, and the cap is what lets such a package finish at
   * all. A capped package is a reduced analysis.
   */
  maxScopePackages: integer('max_scope_packages'),
  /**
   * package.json scripts that run in PRODUCTION (a custom server): their entry
   * files are analysed as app-runtime entries, not as script contexts. Empty for
   * a normal app. Forwarded to the runner as `runtimeScripts`.
   */
  runtimeScripts: jsonb('runtime_scripts').$type<string[]>().notNull().default([]),
  /**
   * Project-relative directories a backend serves BEYOND the build output
   * (`--served-dir`). The load closure follows their files; a package they
   * import or name by a `node_modules` path counts as loaded. Empty by default.
   */
  servedDirs: jsonb('served_dirs').$type<string[]>().notNull().default([]),
  /**
   * How the app is deployed, for advisories that affect self-hosted deployments
   * only: NULL = `self-hosted` (the conservative default), or `managed`. Declared
   * by the user, never inferred. `hostOs` is the production host's OS, when known.
   */
  deployment: text('deployment'),
  /**
   * npm-script contexts depth: NULL = contexts only (phase A, the default);
   * `analyze` = also a Jelly pass per script that loads a vulnerable package
   * (phase B). Opt-in: it adds a forked pass per (script, package).
   */
  scriptAnalysis: text('script_analysis'),
  /**
   * The stored taint tier (localStorage / sessionStorage reads as a lower-trust
   * source, review level). ON by default, like the CLI; `false` = opted out
   * (`--no-storage-sources`).
   */
  storageSources: boolean('storage_sources').notNull().default(true),
  hostOs: text('host_os'),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
});

/**
 * A dated scan session for a project (inventory snapshot + the anchor that its
 * deep analyses attach to). Append-only: each scan run inserts a new row, so the
 * table is the project's scan history. Git/lockfile columns correlate a scan with
 * the code version it ran against (best-effort — null when the project isn't a
 * git repo).
 */
export const scans = pgTable('scans', {
  id: uuid('id').defaultRandom().primaryKey(),
  projectId: uuid('project_id')
    .notNull()
    .references(() => projects.id, { onDelete: 'cascade' }),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  lockfileType: text('lockfile_type').notNull(),
  dependencyCount: integer('dependency_count').notNull(),
  vulnerableCount: integer('vulnerable_count').notNull(),
  inventory: jsonb('inventory').notNull(),
  /** Code-version correlation (all best-effort, null when unavailable). */
  gitCommit: text('git_commit'),
  gitBranch: text('git_branch'),
  gitDirty: boolean('git_dirty'),
  lockfileHash: text('lockfile_hash'),
});

export const analyses = pgTable(
  'analyses',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    projectId: uuid('project_id')
      .notNull()
      .references(() => projects.id, { onDelete: 'cascade' }),
    /** The scan session this analysis was run against (null for legacy rows). */
    scanId: uuid('scan_id').references(() => scans.id, { onDelete: 'set null' }),
    package: text('package').notNull(),
    status: analysisStatus('status').notNull().default('queued'),
    scopeMode: text('scope_mode'),
    analysisReduced: boolean('analysis_reduced'),
    jellyStats: jsonb('jelly_stats'),
    callGraph: jsonb('call_graph'),
    /**
     * The enriched flow graph: Jelly's call graph and value flow plus what
     * Marabou added to each, with the technique behind every addition.
     *
     * Bounded at build time (a few hundred nodes per layer), so this is tens of
     * KB — but it is still the heaviest column on the table, and Postgres TOASTs
     * it out of line. Read it through `getFindingFlowGraph`, never through a
     * bare `select()`.
     */
    flowGraph: jsonb('flow_graph'),
    /** Report-level taint summary: { enabled, sourcesDetected, reaches, error }. */
    taint: jsonb('taint'),
    /** The project's npm-script contexts as the analysis saw them (report.contexts). */
    contexts: jsonb('contexts'),
    /**
     * BASENAME of this analysis's debug log, under `MARABOU_LOG_DIR`.
     *
     * The log itself is a file, not a column: the analysis that most needs one is
     * the one that dies, and on that path no report ever reaches the database.
     * Only the name is stored, and only `server/scan-logs.ts` may resolve it —
     * the value originates from a URL parameter, so it must never be joined onto
     * a directory anywhere else.
     */
    logPath: text('log_path'),
    error: text('error'),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    finishedAt: timestamp('finished_at', { withTimezone: true }),
  },
  (t) => [index('analyses_project_idx').on(t.projectId), index('analyses_scan_idx').on(t.scanId)],
);

export const findings = pgTable(
  'findings',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    analysisId: uuid('analysis_id')
      .notNull()
      .references(() => analyses.id, { onDelete: 'cascade' }),
    projectId: uuid('project_id')
      .notNull()
      .references(() => projects.id, { onDelete: 'cascade' }),
    /** Denormalized scan session (copied from the analysis) for per-scan reads. */
    scanId: uuid('scan_id').references(() => scans.id, { onDelete: 'set null' }),
    package: text('package').notNull(),
    advisoryId: text('advisory_id').notNull(),
    verdict: text('verdict').notNull(),
    reason: text('reason').notNull(),
    aliases: jsonb('aliases').notNull(),
    versionRange: text('version_range'),
    vulnerableSymbol: text('vulnerable_symbol'),
    targets: jsonb('targets'),
    evidencePath: jsonb('evidence_path'),
    /** Real vulnerable-call location (narrowest match span): { file, line }. */
    callSite: jsonb('call_site'),
    codeContext: jsonb('code_context'),
    evidenceNodeIds: jsonb('evidence_node_ids'),
    /** Taint (data-flow) result: { status, sources, path?, reason }. */
    taint: jsonb('taint'),
    /** Structured cause + next action for an `unknown` verdict: { cause, nextStep }.
     *  Snapshotted from the analysis (it depends on the run's ambiguity/closure, not
     *  the spec), null for a non-unknown verdict. */
    unknownReason: jsonb('unknown_reason'),
    /** Which static proof decided a `not-reachable` (`static-load` | `api-absence` | `binding-absence`); NULL otherwise. */
    provedBy: text('proved_by'),
    /** Package-level/informational detection (import/read/component presence, no
     *  taint-traceable call sink) — snapshotted from the spec at analysis time. */
    informational: boolean('informational').notNull().default(false),
    /** Framework feature this finding's relevance is gated on (spec `requiresFeature`). */
    requiresFeature: text('requires_feature'),
    /** NOT APPLICABLE: the gated feature is confidently absent from the project. */
    notApplicable: boolean('not_applicable').notNull().default(false),
    /** Framework exposure of this advisory: { outcome, features[], hostConditions?, reason }; null when its spec declares none. */
    exposure: jsonb('exposure'),
    /** npm-script contexts for this advisory ([{ context, command, kind, verdict, reason, … }]); null when none. */
    contexts: jsonb('contexts'),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (t) => [
    index('findings_project_idx').on(t.projectId),
    index('findings_analysis_idx').on(t.analysisId),
    index('findings_scan_idx').on(t.scanId),
    // Supports listVulnerabilities' GROUP BY (package, advisory) and
    // recomputeVexFromSinks' filter, both scoped to a project.
    index('findings_project_pkg_advisory_idx').on(t.projectId, t.package, t.advisoryId),
  ],
);

/** Stable triage record per (project, package, advisory) — survives re-analysis. */
export const triage = pgTable(
  'triage',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    projectId: uuid('project_id')
      .notNull()
      .references(() => projects.id, { onDelete: 'cascade' }),
    package: text('package').notNull(),
    advisoryId: text('advisory_id').notNull(),
    vexStatus: vexStatus('vex_status').notNull().default('under_investigation'),
    note: text('note'),
    updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (t) => [uniqueIndex('triage_key').on(t.projectId, t.package, t.advisoryId)],
);

/** Append-only history of triage status changes. */
export const triageEvents = pgTable(
  'triage_events',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    triageId: uuid('triage_id')
      .notNull()
      .references(() => triage.id, { onDelete: 'cascade' }),
    vexStatus: vexStatus('vex_status').notNull(),
    note: text('note'),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  // Append-only, read by getTriageHistory/getActivity filtering on triageId.
  (t) => [index('triage_events_triage_idx').on(t.triageId)],
);

/** Curated/generated vulnerable-function specs, owned per project. */
export const specSource = pgEnum('spec_source', ['generated', 'uploaded', 'edited']);

export const projectSpecs = pgTable(
  'project_specs',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    projectId: uuid('project_id')
      .notNull()
      .references(() => projects.id, { onDelete: 'cascade' }),
    advisoryId: text('advisory_id').notNull(),
    package: text('package').notNull(),
    /** The full VulnerableFunctionSpec object. */
    spec: jsonb('spec').notNull(),
    source: specSource('source').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (t) => [uniqueIndex('project_specs_key').on(t.projectId, t.advisoryId, t.package)],
);

/**
 * Tool-wide vulnerable-function specs — the shared "internal repository",
 * available to ALL projects. A project spec of the same (package, advisoryId)
 * overrides the global one at analysis time (see repo.getEffectiveSpecs).
 */
export const globalSpecs = pgTable(
  'global_specs',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    advisoryId: text('advisory_id').notNull(),
    package: text('package').notNull(),
    /** The full VulnerableFunctionSpec object. */
    spec: jsonb('spec').notNull(),
    source: specSource('source').notNull(),
    /** Disabled specs stay in the library but are NOT served to deep analysis or
     * the deep-analyze spec picker (repo.getGlobalSpecs filters them out). */
    enabled: boolean('enabled').default(true).notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (t) => [uniqueIndex('global_specs_key').on(t.advisoryId, t.package)],
);

/** Free-form comments on a vulnerability (a discussion thread, many per vuln). */
export const triageComments = pgTable(
  'triage_comments',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    triageId: uuid('triage_id')
      .notNull()
      .references(() => triage.id, { onDelete: 'cascade' }),
    body: text('body').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  // Read by getActivity filtering on triageId.
  (t) => [index('triage_comments_triage_idx').on(t.triageId)],
);

/** Per-sink verdict within a finding (which data-flow sink is really vulnerable). */
export const sinkStatus = pgEnum('sink_status', [
  'undetermined', // default — not yet marked
  'vulnerable', // a real exploitable sink
  'not_vulnerable', // reviewed and dismissed (e.g. guarded by a sanitizer)
]);

/**
 * Human mark on one taint sink. Keyed by the advisory triage row + a stable
 * `sinkKey` (`file:line:label`) so it survives re-analysis. The advisory's
 * `vexStatus` is DERIVED from these marks (see repo.setSinkTriage).
 */
export const triageSinks = pgTable(
  'triage_sinks',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    triageId: uuid('triage_id')
      .notNull()
      .references(() => triage.id, { onDelete: 'cascade' }),
    sinkKey: text('sink_key').notNull(),
    status: sinkStatus('status').notNull().default('undetermined'),
    updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (t) => [uniqueIndex('triage_sinks_key').on(t.triageId, t.sinkKey)],
);

/** Incremental comment thread on a single sink (many per triage+sinkKey). */
export const sinkComments = pgTable(
  'sink_comments',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    triageId: uuid('triage_id')
      .notNull()
      .references(() => triage.id, { onDelete: 'cascade' }),
    sinkKey: text('sink_key').notNull(),
    body: text('body').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (t) => [index('sink_comments_key').on(t.triageId, t.sinkKey)],
);

/**
 * Local OSV cache — the result of a `POST /v1/querybatch` for one `name@version`:
 * which advisory ids apply. Avoids re-querying OSV.dev on every scan. `fetchedAt`
 * drives a lazy TTL: a row older than the TTL is revalidated on next use.
 */
export const osvQueries = pgTable('osv_queries', {
  /** `name@version` coordinate (the querybatch key). */
  coord: text('coord').primaryKey(),
  /** OSV advisory ids that apply to this coordinate (string[]; may be empty). */
  osvIds: jsonb('osv_ids').notNull(),
  fetchedAt: timestamp('fetched_at', { withTimezone: true }).defaultNow().notNull(),
});

/**
 * Local OSV cache — one advisory's distilled details (`GET /v1/vulns/{id}`),
 * shared across every coordinate that references it. Same lazy-TTL revalidation.
 */
export const osvVulns = pgTable('osv_vulns', {
  /** OSV advisory id (e.g. `GHSA-…`). */
  osvId: text('osv_id').primaryKey(),
  /** The distilled `Vulnerability` object (osvId/aliases/summary/severity/ranges/refs). */
  data: jsonb('data').notNull(),
  fetchedAt: timestamp('fetched_at', { withTimezone: true }).defaultNow().notNull(),
});
