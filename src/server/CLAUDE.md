# Web platform — `src/server/` + `web/`

Loaded only when working under this directory. Cross-cutting rules stay in the root `CLAUDE.md`:
the server adds NO analysis of its own, and nothing under `src/inventory/` or `src/reachability/`
may import `src/server/` (the CLI stays DB-free; the fork infra lives in
`reachability/per-package/` and is re-exported here via `candidates.ts`).

## Process and layout

- `index.ts` builds the Fastify app: `createServer(config, deps)` — `deps` is the injection seam
  tests use. `main.ts` is the standalone entry behind `npm run serve` (the `marabou serve` subcommand
  calls `startServer` itself). `web/dist` is served statically by the same server, so UI and API share
  one origin (default port 4000).
- `main.ts` applies `applyResourcePolicy('supervisor')` (reads `.env` for `MARABOU_MAX_OLD_SPACE_MB`
  via `adoptHeapCapForWorkers`, BEFORE `autoConcurrency` sizes the pool) — the server's own heap never
  holds an analysis, so it does not re-exec; workers get the cap as an explicit `execArgv` flag.
  SIGINT/SIGTERM become `app.close()`, whose `onClose` hook calls `queue.cancelAll()` so detached Jelly
  groups are reaped.
- `routes/` — one module per resource under `/api` (`ls src/server/routes`).
- `web/src/` — `api.ts` (all fetches), `types.ts` (mirrors the server's response shapes BY HAND —
  update both together), `screens/` + `components/`, one hand-written `styles.css` (no CSS framework).

## `repo.ts` (`DrizzleRepo`) owns the derived shapes

Put query logic here, not in a route: `VulnerabilityRow.confirmed`, dashboard counts,
`getEffectiveSpecs`, spec coverage. **Trend counting is shared** (`countTrendPoints`: latest finding
per package × advisory WITHIN a scan, newest-first rows) between `scanTrend` (one project,
`/api/projects/:id/scan-trend`) and `workspaceTrend` (`/api/workspace/trend`, the projects page): the
latter folds every project's scans with `workspace-trend.ts#buildWorkspaceTrend` — at each scan event
the SUM of every project's LATEST scan, carried forward, with `projectsAnalyzed`/`projectsScanned` so a
re-scan not yet analysed is a gap and not a drop to zero. Pure, so the fold is pinned on literals and
FakeRepo composes it from `scanTrend`; the SQL in `drizzle-repo.test.ts`. The projects page's tiles are
the SUM OF THE CARDS (`web/src/workspace.ts#workspaceTotals`, latest finding per package × advisory
across a project's scans), which can differ from the history's last point (latest SCAN only) when a
package was analysed on an older scan — documented, not reconciled. **Scan deletion** (`deleteScan` / `previewScanDeletion`) removes
the scan's analyses and findings EXPLICITLY in one transaction before the scan row — the FKs are
`ON DELETE SET NULL`, so deleting the scan alone would leave undateable, undiffable results that still
count in the project's vulnerability list. Human triage survives (keyed on project + package +
advisory, references neither scans nor findings). Both methods are scoped by projectId AND scan id
(the id comes from a URL). Only observable against real SQL → pinned in
`test/server/drizzle-repo.test.ts` (pglite harness), not in `FakeRepo`.

## Schema and migrations

`db/schema.ts` + `drizzle/` — 13 tables: `projects`, `scans`, `analyses`, `findings`,
`triage`/`triage_events`/`triage_comments`/`triage_sinks`/`sink_comments`, `project_specs`/
`global_specs`, `osv_queries`/`osv_vulns` (the OSV cache). **Editing `schema.ts` requires
`npm run db:generate`** (a committed migration); `marabou.sh up`/`restart` apply them.

## Job queue (`job-queue.ts`)

In-memory `JobQueue`, one forked worker per package via the injected `ForkRunner` (memory reclaimed
between jobs). **The constructor defaults to concurrency 1** (what route tests get), but `main.ts`
passes `resolveConcurrency()` = `MARABOU_CONCURRENCY` else `autoConcurrency()` — a real server is
AUTO-sized; do not read the constructor default as deployed behaviour. Progress fans out to SSE
subscribers; a finished job stays resident `FINISHED_JOB_TTL_MS` (5 min) for late reconnects. Cancel
aborts the running fork's whole Jelly process group or drops a queued job.

## Deep-analyze shape

One job is ONE package, so `routes/analyze.ts` sets `dataflowTaint: true` and the fork reads pass 1's
own `--dataflow-json` artifact — no second solve, and a WIDER graph than the CLI's shared pass. Approx
is always on. The analysis scope is `analysisScopePackages(pkg)` (prod path ∪ caller closure), with the
reverse-dependency edges built PER REQUEST. Per package the UI offers **"Automatic Detection"** (all
applicable specs, `advisoryIds` omitted; falls back to synthesized package-level) or a specific spec
(`advisoryIds: [id]`). Two Jelly-less fast paths decide a package BEFORE forking: dev-only scope and the
static load closure. **Known, documented difference from the CLI (V1 of the 2026-12-02 audit):** the
dev-only report here lists one finding per OSV advisory of the package (`devOnlyReport(inventory, …)`),
the CLI's lists one per SPEC (`devOnlyReportFromSpecs`, its inventory runs with `skipOsv`); an advisory
with no spec therefore appears only on the web — both `not-reachable`, nothing to reconcile. Dev-only and
static load closure (`getLoadClosure`, cached per scan + `appPackages`). The closure is computed with the
project's PLATFORM (`resolvePlatform`) and `appPackages`, exactly as the fork would: without the platform,
entry detection throws on every web app and the swallowed error sent the package to a full Jelly run — same
verdict, opposite `informational`/`analysisReduced` flags (the 2026-12-02 audit found 18 of 22 static-proof
findings decided that way). A request that short-circuits without forking writes its scan log through the
returned sink DIRECTLY rather than installing the process-wide sink — a server serves concurrent
requests and a global sink would rope other requests' `logger` output into this log.

## The proof name is persisted (`findings.proved_by`, migration 0026)

`provedBy` (`static-load` | `api-absence` | `binding-absence`) is stored and served on the finding detail,
as the CLI report carries it — the web used to drop it, so a `not-reachable` there did not say which proof
decided it. The static-load FAST PATH names it too (`staticLoadNotReachableReport`), on both surfaces.

## Built-in checks on the static fast paths (`routes/analyze.ts#withBuiltins`)

The spec-less checks (DOM-XSS, RN sinks) arrive with a forked job's taint pass. A package decided WITHOUT a
fork (dev-only, static load proof) gets them from `reachability/builtin-checks.ts#runBuiltinChecks` — the
function the CLI orchestrator calls when no fork ran — computed once per scan over the app files (in-house
engine, no Jelly; `builtinChecksByScan`, cached like the load closure) and appended to the report before it
is persisted. Skipped when a forked pass of the scan has completed (`scansWithForkedPass`, in memory) or when
another package's analysis of the scan already holds a built-in finding; a re-run of the same package carries
them again. Best-effort: a failure attaches nothing.

## Not-exposed findings on the list (`exposure-view.ts`)

A view, never a cut: `GET /api/projects/:id/vulnerabilities` returns the same rows as always;
`?notExposed=only|hide` filters and `?sort=exposure` lists the not-exposed ones last (stable). The web list
sorts them last BY DEFAULT (`web/src/exposure.ts#notExposedLast`, overridden by a column sort) and offers the
three-way switch (`NotExposedFilter`). Counts, badges and the confirmed cut never look at exposure.

## Per-project settings (`PATCH /api/projects/:id`)

Every key is applied INDEPENDENTLY (a body without `appPackages` returns before that validator; an
unknown key is a 400 naming it), so raising one setting never clears another.

- `appPackages` (`projects.app_packages`): exact names or `@scope/*`; a bare `*` is a 400. Forwarded to
  the runner as `--app-packages`.
- `maxScopePackages` (`projects.max_scope_packages`): caps a package's analysis scope (prod path +
  callers, `scope.ts#analysisScope`). `NULL` = `DEFAULT_MAX_SCOPE_PACKAGES`, **`0` = no cap**; request body
  `maxScopePackages` wins per analysis (`effectiveMaxScopePackages`). A capped job is reduced
  (`scopeCap` → `reducedReason: 'caller-closure-capped'`).
- `maxIndirections` (`projects.max_indirections`): bounds Jelly's points-to fixpoint. `NULL` =
  `DEFAULT_MAX_INDIRECTIONS` (**3**), **`0` = unbounded** — so every test on it is `>= 0`/`!= null`,
  never truthiness (a `||` turns "unbounded" into "the default"). `maxIndirectionsOption` resolves
  request > project > default and OMITS the option for 0, because the engine spells "no bound" as the
  option being absent (passing 0 would return an empty graph). The CLI's own default is unbounded; 3 is
  the server's policy. Bounding only removes edges and counts toward `reducedAnalysis`.
- `deployment` / `hostOs` (`projects.deployment`, `projects.host_os`): declared deployment facts for the
  exposure checks; NULL = `self-hosted` / not declared. `withContexts` also calls `attachExposure`
  (`findings.exposure`; the list projects `exposure->>'outcome'`, pinned in `drizzle-repo.test.ts`).
- `storageSources` (`projects.storage_sources`, boolean, default TRUE, migration 0025): the stored taint tier
  (review level). `routes/analyze.ts` passes it to the job; `false` is the CLI's `--no-storage-sources`.
  The list projects `review` (and `?review=1` filters to it) from `taint->>'trust'`, which every confirmed
  count also reads — a status-only projection would count a review-level finding as confirmed.
- `scriptAnalysis` (`projects.script_analysis`): NULL = script contexts only; `analyze` = `withContexts`
  also runs phase B for the job's package through `ctx.forkRunner`, OUTSIDE the queue (it belongs to the
  job; a pass that dies is that context's `unknown`).
- `servedDirs` (`projects.served_dirs`): project-relative directories a backend serves beyond the
  build output. Validated in `routes/projects.ts` (inside the project: no absolute path, no `..`),
  part of the `getLoadClosure` cache key, and a job param (`servedDirs`) because the server's fork
  recomputes the closure. The CLI's `--served-dir` reaches the same `computeLoadClosure` option.
- `runtimeScripts` (`projects.runtime_scripts`): package.json scripts that run in production; their
  entries join the app's (job param `runtimeScripts` AND the fast path's `getLoadClosure`, keyed by
  them). Every other script is an npm-script context attached by `withContexts` before
  `completeAnalysis` (`findings.contexts`, `analyses.contexts`; the list's `scriptExposure` is a
  `jsonb_path_query_array` over the former, pinned in `drizzle-repo.test.ts`).
  Two VIEWS over them (`script-contexts.ts`, pure helpers shared with FakeRepo): `?scriptOnly=1` on the
  vulnerability list (`isScriptOnlyExposure`: `not-reachable` at runtime + a script that does not prove
  absence) and `GET /api/analyses/:id/contexts` (contexts + per-context verdict counts over that analysis's
  findings; the web renders it on the analysis page). Neither feeds a default list or a counter.
- `approxTimeoutSec` / `approxModuleTimeoutSec` (`approx_timeout_sec`, `approx_module_timeout_sec`):
  NULL = default; floor 5 s; NULL is deliberately not 0. Request value > project column > default.

## Specs: two stores

- **Global library** (`global_specs`, `/specs`): seeded once from every bundled `examples/*.yaml`
  (CVE-* and GHSA-*) by `seed-global-specs.ts` ONLY when the table is empty — an already-populated
  library never gains new bundled specs retroactively — that is the explicit action
  `syncGlobalSpecs` (`POST /api/specs/sync`, `marabou.sh specs-sync`): it upserts every
  bundled spec that is missing or whose content hash (`specDigest`, key-order-free) differs
  from the row, leaves matching rows and `enabled` alone, keeps library-only uploads, and
  reports the `edited` rows it overwrote. A row can be **disabled**
  (`global_specs.enabled`): `getGlobalSpecs` returns enabled rows only, so a disabled spec is absent
  from deep-analyze, the spec picker and spec coverage (reads as a gap — correct). `getGlobalSpecs` is
  ORDERED by (package, advisory_id): the order feeds Jelly's pattern list, so physical row order (which
  every upsert changes) must not reach the analysis. Three reads
  deliberately ignore the filter: `listGlobalSpecs` (the library screen), the seed's emptiness check
  (an all-disabled library is not empty) and `getFinding`'s `description` join (disabling stops future
  analyses, it must not strip prose from existing findings). Upsert on conflict leaves `enabled` alone.
- **Per-project** (`project_specs`, `/projects/:id/specs`). `getEffectiveSpecs(projectId)` =
  `mergeEffectiveSpecs(global, project)`; a project spec OVERRIDES the global one of the same
  `(package, advisoryId)`.
- Finding `description` and spec coverage are joined LIVE from the effective specs at read time, never
  snapshotted — editing a spec updates every finding and closes a gap without a re-scan.

## OSV cache

`osv-cache.ts` (`DrizzleOsvCache` over `osv_queries`/`osv_vulns`) backs the client's `OsvCache` seam
with `MARABOU_OSV_CACHE_TTL_HOURS` (default 24h); only stale/unseen entries hit api.osv.dev.

## Scan logs (`scan-logs.ts`)

`analyses.log_path` stores only a **basename**; only `scan-logs.ts` may resolve it against
`MARABOU_LOG_DIR` (the value originates in a URL — joining it anywhere else is a traversal).
`deleteScan` returns `logNames` so the route deletes the files (an orphan log is the file-system twin
of the orphan row), and `pruneScanLogs` (`MARABOU_LOG_RETENTION_DAYS`, default 30) backstops the
PROJECT cascade, which cannot be hooked. Served at `GET /api/analyses/:id/log`, page
`/analyses/:id/log`.

## Testing

Route/logic tests use `test/server/fake-repo.ts`; anything touching a `DrizzleRepo` query (projection,
`->>` cast, GROUP BY/DISTINCT ON, index-dependent filter) MUST also be covered in
`test/server/drizzle-repo.test.ts`, which runs the real SQL against pglite (`pg-harness.ts`).
