# Stage 1 — `inventory` (`src/inventory/`)

Loaded only when working under this directory. Cross-cutting: `reachability/` reuses this stage
(`parseLockfile`, `runInventory`); nothing here imports `reachability/` or `server/`.

Lockfile → normalized deps → OSV cross-reference.

- `lockfile/`: `LockfileParser` for npm (`@npmcli/arborist` `loadVirtual`, offline), yarn (classic v1
  via `@yarnpkg/lockfile`, Berry via `yaml`) and pnpm (v9 `snapshots:`, v6/v5 inline; peer `(…)`
  suffix stripped by splitting the `@` BEFORE any `(`; multiple YAML docs unioned). All feed the shared
  `graph.ts#normalizeTree` (BFS computing `isDirect`/`scope`/`pathInTree`, collapsing duplicates by
  `name@version`) — a new parser builds `GraphNode`s and calls it, never reimplements the BFS.
- **Aliases and workspace members must resolve, not skip.** `parseSpecifier` splits on the FIRST `@`
  after a leading scope (an alias range carries a second `@`); a bare `npm:^4` is a protocol prefix,
  not an alias; `aliasTarget` records the REAL package because that is what OSV is queried with; npm
  nodes are named by `GraphNode.packageName`, not the alias folder; pnpm reads an alias value as the
  target's graph key. Anything still unresolved goes to `parser.unresolved`, one aggregated `warn`,
  and `report.unresolvedDescriptors` (shown on the web project page).
- **Monorepos** (`parser.ts#findLockfile`): a sub-package without a lockfile walks UP to the nearest
  ancestor lockfile (only past a dir with `package.json`) and passes its posix-relative `importerPath`;
  pnpm selects `importers[<path>]`, npm/yarn parse the root tree (sound over-approximation). Analyze a
  sub-package, not the monorepo root.
- `osv/client.ts`: `POST /v1/querybatch` then `GET /v1/vulns/{id}` deduped; HTTP is injectable
  (`OsvHttpClient`). `OsvCache` seam with lazy TTL — the server backs it with Postgres
  (`MARABOU_OSV_CACHE_TTL_HOURS`, default 24h); the CLI passes no cache.
- `spec-coverage.ts` — **the spec-gap alert.** Stage 2 only reports advisories it has a spec for, so an
  uncovered advisory is ABSENT from every reachability report, indistinguishable from "safe". Computed
  PER ADVISORY (a package usually has a spec for a different CVE), identity = ID SET (`osvId` + aliases,
  case-insensitive). Two reasons: `no-spec` vs `version-mismatch`. An unparseable `versionRange` counts
  as COVERING, mirroring `isApplicable`. Never snapshotted — recomputed from the current effective
  specs on every read. CLI: `inventory --specs <path>` turns it on, `--fail-on-spec-gap` exits **4**
  (opt-in: a coverage hole is not a vulnerability). Specs arrive as the structural `SpecRef` so
  `inventory/` never imports `reachability/`; `SpecCoverage` lives in `core/`.
