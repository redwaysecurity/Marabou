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
- `routes/` — one module per resource under `/api`: `projects` (CRUD + `PATCH /projects/:id`),
  `candidates` (`/projects/:id/overview`), `inventory` (scans, `/scan-diff`, `/scan-trend`,
  `/scan.csv`, `DELETE …/scans/:scanId` + its read-only `GET …/deletion` preview), `analyze`
  (deep analyze, `:jobId/events` SSE, `:jobId/cancel`), `findings` (`/findings/:id`, `/flow`,
  `/projects/:id/vulnerabilities`), `specs` (per-project, incl. `/upload`, `/generate`) and
  `global-specs` (`/specs`, `/upload`, `PATCH /specs/:specId {enabled}`), `triage`
  (`/vulnerabilities/:id/…` status, sinks, comments, history), `source` (`/search`, `/tree`, `/file`),
  `logs` (`GET /api/analyses/:id/log`).
- `web/src/` — `api.ts` (all fetches), `types.ts` (mirrors the server's response shapes BY HAND —
  update both together), `screens/` + `components/`, one hand-written `styles.css` (no CSS framework).

## `repo.ts` (`DrizzleRepo`) owns the derived shapes

Put query logic here, not in a route: `VulnerabilityRow.confirmed`, dashboard counts,
`getEffectiveSpecs`, spec coverage. **Scan deletion** (`deleteScan` / `previewScanDeletion`) removes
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
(`advisoryIds: [id]`). A request that short-circuits without forking writes its scan log through the
returned sink DIRECTLY rather than installing the process-wide sink — a server serves concurrent
requests and a global sink would rope other requests' `logger` output into this log.

## Per-project settings (`PATCH /api/projects/:id`)

Every key is applied INDEPENDENTLY (a body without `appPackages` returns before that validator; an
unknown key is a 400 naming it), so raising one setting never clears another.

- `appPackages` (`projects.app_packages`): exact names or `@scope/*`; a bare `*` is a 400. Forwarded to
  the runner as `--app-packages`.
- `maxIndirections` (`projects.max_indirections`): bounds Jelly's points-to fixpoint. `NULL` =
  `DEFAULT_MAX_INDIRECTIONS` (**3**), **`0` = unbounded** — so every test on it is `>= 0`/`!= null`,
  never truthiness (a `||` turns "unbounded" into "the default"). `maxIndirectionsOption` resolves
  request > project > default and OMITS the option for 0, because the engine spells "no bound" as the
  option being absent (passing 0 would return an empty graph). The CLI's own default is unbounded; 3 is
  the server's policy. Bounding only removes edges and counts toward `reducedAnalysis`.
- `approxTimeoutSec` / `approxModuleTimeoutSec` (`approx_timeout_sec`, `approx_module_timeout_sec`):
  NULL = default; floor 5 s; NULL is deliberately not 0. Request value > project column > default.

## Specs: two stores

- **Global library** (`global_specs`, `/specs`): seeded once from every bundled `examples/*.yaml`
  (CVE-* and GHSA-*) by `seed-global-specs.ts` ONLY when the table is empty — an already-populated
  library never gains new bundled specs retroactively. A row can be **disabled**
  (`global_specs.enabled`): `getGlobalSpecs` returns enabled rows only, so a disabled spec is absent
  from deep-analyze, the spec picker and spec coverage (reads as a gap — correct). Three reads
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
