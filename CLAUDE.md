# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

Marabou is a CLI for **reachability-based SCA of React Native (Hermes) and web apps**, analyzed from
source (`src` + `node_modules`), not from the bundle or bytecode. It answers "is the *specific
vulnerable function* of a CVE'd library reachable from my app?" rather than "this library has a CVE".

It is **tool 1 of 2**. A future runtime Babel tracer (out of scope here) will emit the same
`FunctionIdentity` schema so "called at runtime" can be overlaid on "statically reachable". Treat
`src/core/function-identity.ts` as a cross-tool contract.

Three more `CLAUDE.md` files load only when working under their directory and hold the detail for
that subsystem: `src/reachability/framework/CLAUDE.md` (framework-mediated call edges),
`src/reachability/taint/CLAUDE.md` (the data-flow pass) and `src/server/CLAUDE.md` (the web
platform). Cross-cutting rules stay here.

## Commands

```bash
npm run build        # tsc -> dist/  (also runs on `npm install` via prepare)
npm run typecheck    # tsc --noEmit (does NOT cover web/ or test/)
npm test             # vitest run — full suite, includes real-Jelly E2Es (slow)
npm run test:watch
npx vitest run test/reachability/verdict.test.ts                       # one file
npx vitest run -t "NOT-REACHABLE when the package is never loaded"     # one test by name
npx tsx src/cli.ts <subcommand> ...                                     # run CLI from source (alias: npm run dev -- ...)
npx tsx src/cli.ts reachability <project> --specs <path> --log scan.ndjson   # + debug log
npm run measure:coverage          # taxonomy/edge measurement over the OSS app corpus
npm --prefix web run dev          # Vite dev server for the UI; web/ has its own package.json
npm --prefix web run typecheck
```

CLI subcommands (`src/cli.ts`): `inventory` | `gen-specs` | `reachability` | `serve`. After build:
`node dist/cli.js reachability <project> --specs <file-or-dir> [--package-specs <name...>]`.
A new CLI flag goes in BOTH `src/cli.ts` (Commander) and the cheat-sheet in `src/util/banner.ts`.

**Node 22+ is required in practice** although the root `package.json` says `>=18`: the vendored
Jelly declares `engines.node >=22` and hard-exits on older Node, which shows up as a healthy server
on which every analysis fails with exit 255. `scripts/marabou.sh` refuses to start on an older major.

Web platform (Postgres + Fastify + React UI) — `scripts/marabou.sh` is the entry point, not
`npm run serve` alone. `.env` (copy `.env.example`) is read by both `docker-compose.yml` and the
script. `marabou.sh up` = Postgres + migrations (with a pre-migration backup) + web build + server;
`restart`, `rebuild`, `status`, `logs`, `down [--all]`, `db-backup`, `db-restore <file>`. `npm run
db:generate` is REQUIRED after editing `src/server/db/schema.ts` (commits a migration under
`drizzle/`); `up`/`restart` apply migrations. Postgres is pinned to the named volume
`marabou_marabou-pgdata` even in the host-network fallback — an anonymous volume would silently wipe
the DB.

## Jelly: a vendored fork

`package.json` pins `"@cs-au-dk/jelly": "file:vendor/jelly"`; `vendor/jelly/lib/` is TRACKED so
`npm install` needs no build. **`.npmrc` `install-links=true` is load-bearing**: without it npm
symlinks the fork, which then resolves its own `@babel/*` copies and silently breaks the in-process
(`fused`) path (verdicts collapse to `unknown`). Never hand-edit `node_modules/@cs-au-dk/jelly`:
change `vendor/jelly/src`, `npm run build` inside `vendor/jelly`, re-run `npm install`. Static mode
needs no GraalVM (`SETUP.md`).

Fork deltas Marabou depends on (full table in `SETUP.md`):

1. **Approx sandbox globals** (`approx/sandbox.ts`): `Blob`/`File`/`URL.createObjectURL`/`WebSocket`/
   `Request`/… stubbed with `theProxy`; otherwise `--approx` SIGABRTs on any app touching them.
2. **`--dataflow-json <file>`** (`output/dataflowfile.ts`, schema v2 with `basedir`+`name`): serializes
   the solved value flow so the taint pass can read it instead of solving again
   (`taint/backends/jelly-dataflow.ts` refuses anything below v2).
3. **Pattern-matcher cache scoped to the module filter** (`patternmatching/patternmatcher.ts`): the
   expression caches were keyed by pattern alone, so advisories sharing a pattern string inherited
   each other's package gate; one filter per vulnerability now.
4. **Approx scope containment** (`globalstate.ts#reachedFile`, `approx/processmanager.ts`): the scope
   filter is keyed on `entry`, so `--ignore-dependencies`/`--include-packages` also apply to modules the
   interpreter loaded. The interpreter CHILD is the memory bound; `JELLY_APPROX_MAX_OLD_SPACE_MB` caps it.
5. **Approx child death is handled**: `exit`/`error` settle the pending request and the analysis
   CONTINUES with the hints collected (sound — hints only add edges). Before, a dead child made Jelly
   exit 0 with no call graph. `ApproxDiagnostics.died` records it.
6. **`-v` file validation at load time** (`typings/vulnerabilities.ts#validateVulnerabilities`): a
   descriptor without `osv`/`npm` or a TAPIR pattern file handed to `-v` exits -1 immediately instead of
   dying in `saveMatches` after a full run. Missing `patterns`/`loc` is an aggregated WARNING.

Fork-only flags passed by `buildJellyArgs`: `--dataflow-json`, `--approx-timeout`,
`--approx-module-timeout`. `--matches-file`, `--reachable-file`, `--max-file-size` are upstream 0.13.
Marabou deliberately does NOT pass the fork's `--parse-cache` (measured useless; `--parse-cache-max-mb`
is a no-op there).

## Architecture

Two **independent** stages exposed as subcommands plus a web surface over both. Dependency is
one-way: `reachability/` reuses Stage 1 (`parseLockfile`, `runInventory`); nothing in `inventory/`
imports `reachability/`; `src/server/` imports both stages and **nothing under `src/inventory/` or
`src/reachability/` may import `src/server/`** (the CLI stays DB-free — the fork infra lives in
`reachability/per-package/` for that reason and the server re-exports it via `server/candidates.ts`).
Both stages are typed orchestrators (`runInventory`, `runReachability`); the CLI is a thin wrapper.

### Stage 1 — `inventory` (`src/inventory/`)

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

### Stage 2 — `reachability` (`src/reachability/`)

Jelly builds the call graph and matches API patterns; Marabou decides reachability.

- Pipeline (`index.ts`): load specs → version-gate against the lockfile → detect entry points → run
  Jelly → per-advisory verdict → taint → confirmed cut.
- `spec/`: `VulnerableFunctionSpec` (zod, YAML/JSON). `apiPattern` is Jelly's access-path DSL
  (`call <lodash>.template`, also `read`/`write`/`import`/`component`); `to-jelly.ts` converts 1:1.
  Optional `description` is prose only (never affects matching), joined LIVE from the effective spec
  on the web and carried on `ReachabilityFindingFull.description` on the CLI; `gen-specs` pre-fills it
  from OSV `details`. `--specs` takes a file OR a directory (`loadSpecsFromPath`, tolerant per file);
  `--package-specs <name...>` selects by package before version-gating.
- `jelly/`: `locate.ts` resolves the binary (`--jelly-bin` → `JELLY_BIN` → node_modules → PATH);
  `adapter.ts` runs it detached in a temp dir and parses the JSON outputs; `in-process.ts` is the
  library-only fused path.
- **Platform seam** (`platform.ts`): `'react-native' | 'web'` selects ONLY entry detection and the
  taint source taxonomy. Auto-detected from deps (react-native/expo wins; any `WEB_SIGNALS` dep → web;
  else RN). `--platform` overrides.
- `entrypoints/detect.ts`: RN = `AppRegistry.register*` + Expo `registerRootComponent`; web SPA =
  `createRoot`/`hydrateRoot`/`ReactDOM.render` with `src/main.tsx`/`index.tsx` fallbacks; meta-frameworks
  (`web-routes.ts`, file-system routing → every route file is an entry): Next.js (`pages/`, `app/`,
  `src/` variants, `middleware`), Remix AND React Router v7 framework mode (gated on `@react-router/dev|
  node|serve` or `react-router.config.*` — plain `react-router(-dom)` is a library inside SPAs and must
  NOT root the app at `app/`), SvelteKit (`src/routes`, `src/lib/server`, hooks), Nuxt (`server/**`),
  Vue/Svelte SPA mount markers. Over-approximating entries only adds roots. Jelly cannot parse
  `.vue`/`.svelte` SFCs — client coverage of those frameworks is a known gap; server routes are analyzed.
  `--entry` overrides. Fallbacks are probed case-EXACTLY (`existsExact`).
- **Paths are canonical (symlink-free) at every engine boundary** (`util/paths.ts#canonicalPath`):
  Node resolves to real paths and every "inside the closure" check is a string comparison, so a
  symlinked project otherwise stops the closure at the entry file. Tests comparing paths `realpath`
  their temp dirs.
- `entrypoints/resolve.ts#resolveAppModuleClosure` walks the app's local module graph from the entries
  (TS-aware, platform variants, `/index.*`), returning only source files (never `.json`/assets). It
  follows **path aliases** — `babel-plugin-module-resolver` `root`/`alias` and tsconfig
  `baseUrl`/`paths` — because real RN apps alias local imports; without them the closure is the entry
  file alone and everything reads `unknown`. **TS ESM specifiers** (`./util.js` for `util.ts`) are
  retried via `TS_ESM_REWRITE` (`.js`→`.ts`/`.tsx`, `.mjs`→`.mts`, `.cjs`→`.cts`). Bare specifiers are
  followed only when they resolve to a LOCAL file; node_modules is left to Jelly. The closure is passed
  to Jelly for ANALYSIS; the BFS still roots only at the entries. **`--app-packages <name|@scope/*>`**
  makes the closure descend into named packages — the micro-frontend case where the whole UI (and thus
  every taint source/sink) lives in private packages; bare `*` is rejected. Separate from
  `--analyze-packages` (Jelly's scope). Per-project on the web (`projects.app_packages`).
- **`node_modules` is required whenever the scope descends into dependencies** (`ensureNodeModules`):
  without it every library looks "not loaded" and the report is a false "nothing reachable". Skipped
  only in the engine's default `ignore-deps` scope; every CLI path widens the scope, so the CLI always
  requires it.
- **Scope modes** (`report.scopeMode`): `ignore-deps` (engine default: Jelly matches `<pkg>` from import
  strings, memory ∝ app size) | `include-packages` (`--analyze-packages`, one whole-app pass) | `full`
  (**library/test only** — no flag, no web action; it OOMs or hits the approx budget on real apps and
  then collapses to `unknown` anyway). Precedence include-packages > full > default. Dependency-internal
  reachability is not traced in the default → `used-in-app`/`unknown`, never a false `not-reachable`.
- **Approx (`--approx`) is ON on both surfaces** (`--no-approx` on the CLI; the engine option defaults
  off so tests are unaffected). It only ADDS edges. Three orphan-reaping layers because Jelly is spawned
  `detached` (another process group, so a signal to ours misses it): `adapter.ts` keeps a registry of
  live group pids with once-installed `exit`/`SIGINT`/`SIGTERM`/`SIGHUP` handlers (each removes only
  itself and re-raises); `analyze-one-package.ts` aborts on IPC `disconnect` (the only notice a fork
  gets of a SIGKILLed parent); the server's `onClose` cancels the queue and `main.ts` turns signals into
  `app.close()`. **Crash guard `runtime/approx-guard.cjs`**: approx's universal Proxy reaching
  `Module._resolveFilename` as `parent` SIGABRTs Node; the guard turns it into `MODULE_NOT_FOUND`.
  Injected via `NODE_OPTIONS=--require` in `jellyChildEnv` (the abort is in Jelly's grandchildren);
  lives outside `dist/` and in package.json `files`. A dropped approx is EXPLICIT:
  `report.jelly.approxDropped` (CLI warning, web "Approx failed" tag, OR-merged across packages).
- **`per-package/` — the CLI's DEFAULT orchestration** (`runPerPackageReachability`), mirroring the
  server's deep-analyze: each vulnerable package is analyzed in its own **forked** bounded pass
  (`includePackages = analysisScopePackages(pkg)`) and the reports are merged (`merge.ts`). Wins: web-
  grade precision (the app→…→pkg import chain is traced) and peak memory bounded to one package.
  Concurrency: `--concurrency` > `MARABOU_CONCURRENCY` > `autoConcurrency()` (cores/RAM, cap 8), same
  rule as the server. Jelly-less short-circuits: dev-only packages (`packageScopeByName`) and packages
  the static load closure proves cannot load (`staticLoadNotReachableReport`). The fork needs a TS
  loader in `execArgv` (present under `npx tsx` and `dist/`, ABSENT under vitest) — vitest tests inject
  a fake `ForkRunner`; the real fork is validated through the built CLI. `--analyze-packages` bypasses
  per-package. The engine's own default stays `ignore-deps`.
- **Per-package SCOPE = prod path ∪ caller closure** (`scope.ts#analysisScopePackages`, edges from the
  leaf module `dep-graph.ts`). `pathInTree` keeps ONE (shortest) path per `name@version`, so a hoisted
  package loses its real caller (`form-data` is a direct dep AND axios's dep → axios fell out of scope →
  `reachable` degraded to `used-in-app`; masked while approx leaks packages in, biting exactly when
  approx is off or fell back). `buildReverseDependencyEdges` walks `node_modules` (`dependencies` +
  `optionalDependencies`, **not `peerDependencies`** — they explode the scope and a missing edge only
  degrades to `used-in-app`), layout-agnostic and realpath-keyed so pnpm's `.pnpm` symlinks work;
  `callerPackages` BFS's up excluding dev-only packages. Declared deps are sound HERE because widening a
  scope only ADDS edges (the opposite of the rejected reverse-dependency proof below). Built once per run
  in the orchestrator, per request on the server; best-effort.
- **Worker heap cap** (`util/heap.ts`, `MARABOU_MAX_OLD_SPACE_MB`): the taint pass runs in-process in
  the worker, so V8's host-derived default (~4 GB) aborts on large apps ("exited without a result").
  Read from env or `.env` on both surfaces; applied to each fork as an explicit `--max-old-space-size`
  (a fork does not inherit a cap the parent lacks; `withMaxOldSpace` preserves the tsx loader). The CLI
  **re-execs itself** with the flag (`applyHeapCapFromEnv` via `applyResourcePolicy('orchestrator')`,
  sentinel `MARABOU_HEAP_REEXEC`, exit code/signal mirrored) because the shared taint pass peaks in the
  orchestrator; the server adopts it for workers without re-exec. `autoConcurrency` budgets per job from
  the cap, so raising it LOWERS concurrency instead of overcommitting. Invalid = warn + ignore.
- `analysis/`: `callgraph.ts` (BFS from entry functions, enclosing-function lookup, `FunctionIdentity`
  mapping, `edgeCallSites`), `verdict.ts` (decision logic), `load-closure.ts` (the static proof below).
- `framework/` — synthetic call-graph edges for framework-mediated invocation (RN handlers, React
  rendering, `next/dynamic`, Formik, Redux, navigation, …). Each entry cites a documented guarantee; an
  unresolvable handler yields NO edge; paths crossing one are tagged `pathUsesFrameworkEdge`.
  `options.frameworkModels` defaults ON. This is the CONTROL-flow counterpart of taint bridges; a
  construct is declared ONCE (`FrameworkInvocation.source`) and `taint/registry.ts` derives from it.
  Details in `src/reachability/framework/CLAUDE.md`.
- `taint/` — **data-flow dimension, ON by default on both surfaces** (`--no-taint`; engine option
  default OFF). Three facts to carry without opening its file: there are **FOUR** backends
  (`dataflow` | `fused` | `jelly` | `inhouse`) and the **SCOPE selects them** — `MARABOU_TAINT_BACKEND`
  is read only on the `app-only` branch, so `jelly` is the common path; **network responses are a
  source by default** (`--no-network-sources`); **placement** (`--taint-strategy`, CLI only) is
  `shared` (default, one pass over the union scope) or `per-package` (the web's shape — one job is one
  package, `routes/analyze.ts` sets `dataflowTaint: true` and the fork reads pass 1's own artifact).
  `shared-dataflow` is a deprecated alias. The enriched flow graph's **definition layer**
  (`taint/definition-graph.ts`, the web's "Data flow") re-reads the reached traces from the AST — one node
  per DEFINITION (`y#1`, `y#2`), one labelled transformation per edge, numbered in trace order — and is
  presentation only. Details in `src/reachability/taint/CLAUDE.md`.
- **Confirmed-exploitable cut** (`confirmed.ts`): `confirmed = taint.status==='reaches' &&
  (verdict==='reachable' || verdict==='used-in-app')`. Anchored on taint, not on `reachable` alone: RN
  exploits are framework-mediated (`used-in-app`), while call-graph `reachable` is satisfied by guarded
  dead code (the `react_native_vuln` decoy). High precision, accepts false negatives, **presentation
  only**: `runReachability` returns ALL findings and nothing is un-persisted. CLI shows confirmed +
  "N hidden" (`--all` reveals), **exit 3 fires on `report.confirmedCount > 0`**; `confirmedView` also
  `narrowToTaintSite`s the code context. Web defaults to the same cut with "Show all".

### The web platform (`src/server/` + `web/`)

A stateful triage surface (Fastify + Drizzle/Postgres + Vite/React) that **adds no analysis of its
own** — it persists and re-presents what `runInventory` and the per-package orchestrator produce, so an
analysis change lands on both surfaces at once. Routes, `repo.ts`, the job queue, the two spec
stores, per-project settings and the scan-log lifecycle are in `src/server/CLAUDE.md`.

### The scan debug log (`util/scan-log.ts`, `scan-log-read.ts`)

Opt-in record of every step (who, how, timing), the exact Jelly command lines and all Jelly output.
CLI: `--log <file>`; web: written for every package analysis. **A FILE, not a DB column**, because the
analysis that most needs a log is the one that DIES before any report crosses IPC; every record is a
`writeSync`. Instrumented at the seams: `loggedProgress` decorates the `ProgressReporter` once per layer
and `logger` mirrors into the sink (`debug` regardless of `verbose`). `runJellyAttempt` records the
command line and ONLY `NODE_OPTIONS` from the env (the file is meant to be attachable to a bug
report); Jelly output is streamed line by line. The sink is process-wide (one fork = one package = one
file) except on the server, which writes through the returned sink directly. Each CLI fork writes its
own file, folded in by `mergeScanLogFile` after it resolves OR throws. Per-package phases are not
logged as orchestrator steps (forks interleave). **A step with no `end` means the process was killed —
nothing ever synthesizes a missing end.** Raw on disk, grouped at read time (`digestScanLog`).

## Critical invariants (don't regress these)

- **Over-approximation contract.** A false negative is the worst error. `not-reachable` may only be
  emitted when the relevant region was fully resolved. Dynamic dispatch, dynamic `require`, `eval`, the
  JS↔native (JSI) boundary, unresolvable code → `unknown` or `reachable`, never `not-reachable`.
- **Two-layer reachability.** Jelly says *where* a vulnerable API is called (`matches.json`); Marabou
  says *whether* that site's function is reachable from the entries (call-graph BFS). **Jelly reports
  matches in unreachable code too**, so `matches.json` alone never decides.
- **Four verdicts on a confidence ladder** (`src/core/verdict.ts`): `reachable` (traced path) >
  `used-in-app` (called in `<app>` source, no traced path — the RN framework-mediation blind spot, rests
  on a real match so it is NOT collapsed by `reducedAnalysis`) > `unknown` > `not-reachable`. **Every
  `unknown` carries `unknownReason { cause, nextStep }`** (`UnknownCause`: `no-entry-points` |
  `called-in-dependency` | `dynamic-load-possible` | `loaded-no-match` | `reduced-scope` |
  `framework-internal`), set at the exact branch in `verdictForSpec`, surfaced on CLI and web,
  persisted in `findings.unknown_reason`. `<app>` vs dependency = `identityOf(...).package ===
  APP_PACKAGE_SENTINEL`. **Each `evidencePath` hop carries where it calls the next** (`EvidenceStep.
  callLine`/`callSites`, from `calls` + `call2fun`); `FunctionIdentity.line` stays the DECLARATION line
  (part of `functionKey`, the tracer's identity) — `EvidenceStep extends FunctionIdentity` instead. A
  framework edge records the invoking construct's line.
- **Ambiguity gate = external-capable dynamic module-load sites** (`classifyDynamicLoadSites(...).
  externalCapable`), NOT the unsupported-feature warning count and NOT zero-callee calls: only an unseen
  LOAD can falsify a claim about a PACKAGE; dynamic property access and native leaves cannot.
  `--warnings-unsupported` is passed so each warning has a location. No entry function → maximum
  ambiguity → every verdict `unknown`. `not-reachable` still rests on Jelly's unsound graph: a noise
  reducer, not a soundness guarantee.
- **Reduced analysis ⇒ never `not-reachable` FROM JELLY.** Narrowed scope, bounded fixpoint
  (`--max-indirections`) or timeout truncation sets `reducedAnalysis`; these only REMOVE edges, so found
  paths stay valid but "no path" collapses to `unknown`. No surface exposes a non-reduced scope, so a
  Jelly-derived `not-reachable` is unreachable in practice. **The ONE sound exception is the static
  load-closure proof** (`analysis/load-closure.ts#computeLoadClosure`): Marabou walks the app's real
  `import`/`require` graph DOWN into `node_modules` (follows real `require('P')` calls, so hoisting-
  proof; builtins are leaves; `.d.ts` skipped; Flow files fall back to a regex scan; **data/asset
  specifiers are leaves** (`NON_CODE_EXT`, `.node` excluded); a package ABSENT from an installed
  `node_modules` is a safe leaf, but NO `node_modules` at all keeps the closure `unbounded`). If the
  closure is **`bounded`** (no dynamic-external or unresolved load) and does not contain P →
  `not-reachable`, surviving the collapse and overriding the ambiguity gate. Any dynamic-external or
  unresolved load → `bounded=false` → prune nothing. Computed once per run when `reducedAnalysis &&
  entryFns>0`, passed as `staticLoadProof`. **The app's framework runtime is force-added**
  (`frameworkRuntimePackages`): a Next.js route file never imports `next` — the Next server does — so
  without this every `next` advisory would be a false `not-reachable`; detected from deps +
  `next.config.*`, only `next` needs it. It is deliberately NOT a reverse-dependency closure over
  DECLARED deps (that broke on hoisting). **The second and only other source of `not-reachable` is the
  API-absence proof** (`analysis/api-absence.ts` + `api-usage-probe.ts`), one level down: for a package
  that DOES load, if the closure is bounded and the spec patterns' terminal member names (`rename`) are
  spelled in none of the closure's files outside the package itself — as a property, key, import/export
  specifier or string literal — nothing can call them → `not-reachable` with `apiAbsenceProof`. The probe
  rides on the closure's own Babel parse (`extractImports(code, probeNames)`), is built from the run's
  specs (`apiProbeFor`) and travels to forks inside `precomputed.loadClosure.apiUsage`. Blockers (named
  in the `loaded-no-match` reason): the name spelled anywhere outside the package, or `obj[k]()`/`eval`
  in a file that IMPORTS the package (scoped to importers on purpose — all of `node_modules` would block
  every proof). A pattern with no terminal member (`call <pkg>`, `()`, `**`, `import`) is not applicable.
  It only runs on the no-match branch, so it can never cost a `reachable`/`used-in-app`.
- **stdout = report, stderr = everything else.** The JSON report or `--summary` is the only stdout.
  Logs (`util/logger.ts`) and the spinner (`util/progress.ts`) go to stderr; the logger clears the
  spinner line first via `setLineClearer`. Orchestrators take `onProgress: ProgressReporter`.

## Jelly facts (verified against v0.13)

- Binary `node_modules/@cs-au-dk/jelly/lib/main.js`; static analysis needs no GraalVM.
- `-j` call graph: `functions`/`calls` are `{index: "fileIdx:sl:sc:el:ec"}` over `files[]` (**relative**);
  edges `fun2fun`/`call2fun`.
- `-v <vulns.json> --matches-file <out>`: `{ vulnId: string[] }`, a FLAT list of `file:sl:sc:el:ec`
  (**absolute**, 1-indexed), enclosing-function and call-site matches mixed; every id present, `[]` when
  nothing matched. Entries need a valid `affected.ranges` or pattern matching is skipped — Marabou
  supplies `introduced: "0"` and gates versions itself.
- **The `-v` range gates the MODULE FILTER, not spec selection.** A per-package vuln file carries one
  package with identical permissive ranges, so every filter agrees. Keep it that way: real per-advisory
  ranges would move applicability from the lockfile gate to Jelly's OSV evaluation.
- `--reachable-file` gives loaded packages/modules with versions, including out-of-scope packages.
- **Three modeling switches are always ON** in `buildJellyArgs`, no Marabou flag: `--obj-spread`
  (`{...obj}` flow), `--proto` (`__proto__` as prototype operation — prototype-pollution specs need it),
  `--skip-tests` (skips `*.test.js`/`*.spec.js` FILES under `node_modules` even when passed explicitly;
  app files unaffected). Unconditional because pass 1, the `--dataflow-json` export and the in-process
  solves must be the SAME analysis; in-process counterparts in `jelly/in-process.ts` and
  `taint/analyze.ts` (`options.objSpread`/`options.proto`). `reachableUnresolvedCalls` is informational,
  not part of the ambiguity gate.

## Where documentation goes

Prose lives in Markdown, edited directly; no doc build. There is no `Docs/` folder in the repo:
**`README.md`** (user-facing: flags, verdicts, exit codes, analysis model), **`SETUP.md`**
(install/ops, the Jelly flag table, the fork) and **`sintaxe.txt`** (CLI syntax reference, Portuguese)
are the whole reference. Corpus readings go in the commit message of the change they justify, never
in a `CLAUDE.md`. A working tree may carry UNTRACKED leftovers (`Docs/diagrams`,
`marabou-vulnerability-review/`, `spike/`, `marabou-gaps.*`) removed in commits `1cd55bb`/`c6850cc`;
never `git add` them. `test/reachability/documented-counts.test.ts` asserts the contract/framework
counts in `README.md` and `framework/CLAUDE.md` against the registry — rewording a matched sentence
fails the test instead of skipping.

Never write client/employer names or internal structure into code, docs or memory; use `@acme/*`
and neutral codenames.

## Testing notes

- Vitest picks up `test/**/*.test.ts` only; the tree mirrors `src/` (`inventory`, `reachability`,
  `server`, `util`) plus `test/web`, which tests pure helpers from `web/src` under the ROOT vitest.
  `tsconfig.json` excludes `test/` and `fixtures/`, so only vitest types the tests.
- **`*.e2e.test.ts` spawn the REAL Jelly** against a fixture under `fixtures/` (one dir per scenario,
  `rn-*`/`web-*` plus a few unprefixed) and dominate suite runtime. `fixtures/rn-vulnerable-app/`
  vendors tiny stand-in `lodash`/`react-native` packages (kept via `.gitignore` `!fixtures/**/
  node_modules/`) so the E2E needs no install or network. A new taint construct or framework model is
  pinned by a fixture + an e2e run with the feature OFF and ON, asserting the promotion AND the
  unchanged `confirmedCount`; beyond the fixture it is measured on the OSS corpus (`npm run
  measure:coverage`) against the neutrality bar: finding-for-finding identical on the reference apps,
  web fixtures byte-identical, no app gains a new `confirmed`. The bar is the DIFF, never a remembered
  absolute. Readings go in the commit message.
- `test/reachability/callgraph.test.ts` and `verdict.test.ts` drive the analysis with a hand-built
  synthetic `JellyCallGraph` — prefer this for verdict/over-approximation logic.
- Lockfile fixtures (`fixtures/lockfiles/npm-v2`, `npm-v3`) have placeholder integrity hashes;
  arborist tolerates them.
- **Server data layer has TWO test paths**: `test/server/fake-repo.ts` (in-memory `Repo`) for fast
  route/logic tests, and `test/server/drizzle-repo.test.ts` running the ACTUAL SQL against pglite via
  `createTestRepo()` (`pg-harness.ts`, migrated from `drizzle/`). Any change to a `DrizzleRepo` query
  MUST be covered by the latter; FakeRepo cannot catch an SQL bug.

## ESM / TS notes

Pure ESM (`"type": "module"`, `module: NodeNext`). **Relative imports use `.js` extensions** in source
even though files are `.ts`. `noUncheckedIndexedAccess` is on — index access is `T | undefined`.
