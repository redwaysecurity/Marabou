# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

Marabou is a CLI for **reachability-based SCA of React Native (Hermes) and web apps**, analyzed from
source (`src` + `node_modules`), not from the bundle or bytecode. It answers "is the *specific
vulnerable function* of a CVE'd library reachable from my app?" rather than "this library has a CVE".

It is **tool 1 of 2**. A future runtime Babel tracer (out of scope here) will emit the same
`FunctionIdentity` schema so "called at runtime" can be overlaid on "statically reachable". Treat
`src/core/function-identity.ts` as a cross-tool contract.

Nested `CLAUDE.md` files load only when working under their directory and hold that subsystem's
detail: `src/inventory/` (Stage 1), `src/reachability/analysis/` (the load closure and its browser-bundle rules), `src/reachability/jelly/` (verified Jelly facts),
`src/reachability/framework/` (framework-mediated call edges), `src/reachability/taint/` (the
data-flow pass), `src/reachability/taint/backends/` (the four taint backends), `src/server/` (the web platform), `src/util/` (the scan log) and `vendor/jelly/`
(the fork deltas). Cross-cutting rules stay here.

## Commands

```bash
npm run typecheck    # tsc --noEmit (does NOT cover web/ or test/)
npm test                                                   # vitest run, whole suite (the 58 *e2e.test.ts files spawn real Jelly and dominate it)
npx vitest run test/reachability/verdict.test.ts           # one file
npx vitest run test/reachability/verdict.test.ts -t 'name' # one test by name
npx vitest run --exclude '**/*e2e.test.ts'                 # fast loop: everything but the Jelly e2e (nine older files are named *-e2e.test.ts, no dot)
npm run build        # tsc → dist/ (also runs on `npm install` via `prepare`)
npx tsx src/cli.ts <subcommand> ...                                     # run CLI from source (alias: npm run dev -- ...)
npx tsx src/cli.ts reachability <project> --specs <path> --log scan.ndjson   # + debug log
npm run measure:coverage          # taxonomy/edge measurement over the OSS app corpus
python3 scripts/corpus/diff_runs.py BEFORE/report.json AFTER/report.json [--out-after AFTER/out]   # diff two corpus runs (status changes, trace flags)
python3 -I scripts/corpus/run_cli_corpus.py --out DIR [--strategy per-package|shared] [--only-target-package]   # one CLI JSON report per corpus case
CORPUS=DIR RUN_DIR=RUN python3 -I scripts/corpus/run_web_corpus.py reset|submit|wait|collect   # drive the WEB server over the corpus; dumps every finding of each analysis, built-in (MARABOU-*) included
python3 -I scripts/corpus/diff_all_findings.py BEFORE/out AFTER/out   # every finding: verdict/taint/confirmed, sink sets, review sinks, trust, exposure, built-in counts
python3 -I scripts/corpus/builtin_findings_db.py STATE_BEFORE STATE_AFTER   # built-in findings from the DB, for runs collected before 2026-12-08
python3 -I scripts/corpus/check_expected.py --corpus DIR (--cli DIR | --web OUTDIR) [--prefix COV-lc-]   # results vs each case's expected values; a case marked known_gap is reported apart from failures
python3 -I scripts/corpus/compare_cli_web.py --a cli:DIR --b web:OUTDIR:STATE.json --out PREFIX   # CLI vs web (or run vs run) per field
npm --prefix web run typecheck
```

CLI subcommands (`src/cli.ts`): `inventory` | `gen-specs` | `reachability` | `serve`. Run the source
(`npx tsx src/cli.ts …`) during development; `dist/` (`node dist/cli.js`, the `marabou` binary) is the
PACKAGED CLI, compiled by `npm run build` and by `scripts/marabou.sh up`/`rebuild` — it is never kept in
sync by edits, so a `dist/` invocation after a pull is stale until rebuilt.
A new CLI flag goes in BOTH `src/cli.ts` (Commander) and the cheat-sheet in `src/util/banner.ts`.
There is no linter or formatter: `npm run typecheck`, `npm --prefix web run typecheck` and vitest are
the whole gate. CLI exit codes: 1 error, 3 confirmed finding, 4 spec gap (`--fail-on-spec-gap`),
5 script exposure (`--fail-on-script-exposure`). A release bumps the version in THREE places —
`package.json`, `web/package.json` (and both lockfiles), `.version(...)` in `src/cli.ts` — plus a
`CHANGELOG.md` entry whose breaking changes each carry a *Migration:* line.

**Node 22+ is required** (`engines.node` in the root `package.json`, whose description still says "Stage 1" only): the vendored
Jelly declares `engines.node >=22` and hard-exits on older Node, which shows up as a healthy server
on which every analysis fails with exit 255. `scripts/marabou.sh` refuses to start on an older major.

Web platform (Postgres + Fastify + React UI) — `scripts/marabou.sh` is the entry point, not
`npm run serve` alone. `.env` (copy `.env.example`) is read by both `docker-compose.yml` and the
script. `marabou.sh up` = Postgres + migrations (with a pre-migration backup) + web build + server;
`restart`, `rebuild`, `status`, `logs`, `down [--all]`, `db-backup`, `db-restore <file>`, `specs-sync`
(upsert bundled specs that are missing or changed in the global library — the seed only fills an EMPTY one). `npm run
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

The seven fork deltas Marabou depends on are listed in `vendor/jelly/CLAUDE.md` (loads when working
under the fork) and in `SETUP.md`.

Fork-only flags passed by `buildJellyArgs`: `--dataflow-json`, `--resolution-map`, `--approx-timeout`,
`--approx-module-timeout`. `--matches-file`, `--reachable-file`, `--max-file-size` are upstream 0.13.
Marabou deliberately does NOT pass the fork's `--parse-cache` (measured useless; `--parse-cache-max-mb`
is a no-op there).

## Architecture

Two **independent** stages exposed as subcommands plus a web surface over both. Dependency is
one-way: `reachability/` reuses Stage 1 (`parseLockfile`, `runInventory`); nothing in `inventory/`
imports `reachability/`; `src/server/` imports both stages and **nothing under `src/inventory/` or
`src/reachability/` may import `src/server/`** (the CLI stays DB-free — the fork infra lives in
`reachability/per-package/` for that reason and the server re-exports it via `server/candidates.ts`). **Spec selection per package is ONE function on
  both surfaces**, `per-package/scope.ts#resolveSpecsForPackage` (every in-range advisory; the function-level
  spec where an advisory has both) — the CLI orchestrator and `routes/analyze.ts` both call it.
Both stages are typed orchestrators (`runInventory`, `runReachability`); the CLI is a thin wrapper.

### Stage 1 — `inventory` (`src/inventory/`)

Lockfile → normalized deps → OSV cross-reference. The parser rules (aliases and workspace members
must resolve, monorepo lockfile walk-up), the OSV client/cache seam and the **spec-gap alert**
(`spec-coverage.ts` — an advisory with no spec is ABSENT from every reachability report; exit **4**
with `--fail-on-spec-gap`) are in `src/inventory/CLAUDE.md`, loaded when working under it.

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
  **Spec-authoring note, `next` and the API-absence proof (triaged 2026-12-01, parked):** a force-added
  package (`next`, build-injected runtimes) is exempt from the API-absence proof because its own code may
  call the API. A per-spec `invokedBy: app|framework|both` field was designed to lift the exemption for
  app-called APIs and NOT added: of the 49 import-level `next` specs, 45 are triggered by the framework
  handling a request (image optimizer, RSC/Flight and caches, middleware routing, the Server Actions
  endpoint, the dev server, rewrites/redirects, the WebSocket proxy, Windows paths, CSP nonces, response
  desync, metadata routes), 2 need a `'use cache'` directive the DSL cannot express (GHSA-rhh4-g77r-r9qj,
  GHSA-673q-mjm6-r5xr), 2 are a rendered component or app-named exports with no fixed member
  (GHSA-gx5p-jg67-6x7h `next/script`, GHSA-vc7v-qv4w-wrv8 `next/root-params`), and only
  GHSA-f3mh-rxg3-f5g2 (`NextResponse.cookies.set()/delete()`) is an app call — whose terminal members
  `set`/`delete` are spelled by nearly every app, so the proof could not realistically fire. The one
  function-level `next` spec (GHSA-vcvr-r3jv-pc5j) mixes an `import` pattern, which keeps the proof not
  applicable by rule. Do not redo this triage unless function-level `next` specs with distinctive member
  names are authored; if that happens, the design is: optional enum, `app` runs the proof despite the
  force-add, `framework`/`both`/missing keep today's exemption.
- `jelly/`: `locate.ts` resolves the binary (`--jelly-bin` → `JELLY_BIN` → node_modules → PATH);
  `adapter.ts` runs it detached in a temp dir and parses the JSON outputs; `in-process.ts` is the
  library-only fused path.
- **Platform seam** (`platform.ts`): `'react-native' | 'web'` selects ONLY entry detection and the
  taint source taxonomy. Auto-detected from deps (react-native/expo wins; any `WEB_SIGNALS` dep → web;
  else RN). `--platform` overrides.
- `entrypoints/detect.ts`: RN = `AppRegistry.register*` + Expo `registerRootComponent`; web SPA =
  `createRoot`/`hydrateRoot`/`ReactDOM.render` with `src/main.tsx`/`index.tsx` fallbacks — each also found
  through a BINDING of its module (`mountsThroughBinding`: a named or renamed import, a destructured `require`,
  Preact), because one file matching the usual spelling otherwise roots the app at that file alone; meta-frameworks
  (`web-routes.ts`, file-system routing → every route file is an entry): Next.js (`pages/`, `app/`,
  `src/` variants, and the files Next runs by name — `middleware.*`, `proxy.*`, `instrumentation.*` — through
  the ONE matcher `entrypoints/next-root-files.ts`, shared with the feature gate, the exposure detectors and the
  taint runtime), Remix AND React Router v7 framework mode (gated on `@react-router/dev|
  node|serve` or `react-router.config.*` — plain `react-router(-dom)` is a library inside SPAs and must
  NOT root the app at `app/`), SvelteKit (`src/routes`, `src/lib/server`, hooks), Nuxt (`server/**`),
  Vue/Svelte SPA mount markers. Over-approximating entries only adds roots. Jelly cannot parse
  `.vue`/`.svelte` SFCs — client coverage of those frameworks is a known gap; server routes are analyzed.
  `--entry` overrides. Fallbacks are probed case-EXACTLY (`existsExact`).
- **Paths are canonical (symlink-free) at every engine boundary** (`util/paths.ts#canonicalPath`):
  Node resolves to real paths and every "inside the closure" check is a string comparison, so a
  symlinked project otherwise stops the closure at the entry file. Tests comparing paths `realpath`
  their temp dirs.
- **A report never carries an absolute path, except `project`** (`util/report-paths.ts`): a project file is
  project-relative; a file elsewhere in the workspace (a sibling member, a dependency hoisted to the root) is
  `workspace:<path from the workspace root>` — the prefix is the mark, identical in the CLI, JSON, DB rows, flow
  nodes and the web; anything else is project-relative with `..`. Format with `toReportPath`, resolve with
  `fromReportPath`; the web's source viewer bounds a `workspace:` path to the workspace root
  (`source-access.ts#resolveWithin`). `no-absolute-paths.e2e.test.ts` walks whole reports for a violation.
- `entrypoints/resolve.ts#resolveAppModuleClosure` walks the app's local module graph from the entries
  (TS-aware, platform variants, `/index.*`), returning only source files (never `.json`/assets). It
  follows **path aliases** — `babel-plugin-module-resolver` `root`/`alias` and tsconfig
  `baseUrl`/`paths` — because real RN apps alias local imports; without them the closure is the entry
  file alone and everything reads `unknown`. **TS ESM specifiers** (`./util.js` for `util.ts`) are
  retried via `TS_ESM_REWRITE` (`.js`→`.ts`/`.tsx`, `.mjs`→`.mts`, `.cjs`→`.cts`). Bare specifiers are
  followed only when they resolve to a LOCAL file; node_modules is left to Jelly. The closure is passed
  to Jelly for ANALYSIS; the BFS still roots only at the entries. **`--app-packages <name|@scope/*>`**
  makes the closure descend into named packages — the micro-frontend case where the whole UI (and thus
  every taint source/sink) lives in private packages; bare `*` is rejected. **A WORKSPACE MEMBER needs no naming**: a bare specifier whose link's real path lies inside the workspace root and under no `node_modules` is the app's own code and is followed automatically; and a project that is itself a member is analysed with **Jelly rooted at the workspace root** (`jelly/basedir.ts` — Jelly skips every module outside its basedir, which for a member is the hoisted `node_modules` and its siblings; emitted paths are re-expressed project-relative in the runners). Separate from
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
  per-package. **The built-in sink checks (DOM-XSS, RN sinks) are spec-less and normally ride on a package's taint pass; when NO package gets one** (nothing applicable, or all dev-only / never loaded) the orchestrator runs them once over the app files (`builtinChecksOnly`, `taintScope: 'app-only'`, no Jelly). The web does the same through the SAME function (`builtin-checks.ts#runBuiltinChecks`): a package the server decides statically gets them appended to its report, once per scan (`routes/analyze.ts#withBuiltins`). The engine's own default stays `ignore-deps`.
- **Per-package SCOPE = prod path ∪ caller closure** (`scope.ts#analysisScopePackages`, edges from the
  leaf module `dep-graph.ts`). `pathInTree` keeps ONE (shortest) path per `name@version`, so a hoisted
  package loses its real caller (`form-data` is a direct dep AND axios's dep → axios fell out of scope →
  `reachable` degraded to `used-in-app`; masked while approx leaks packages in, biting exactly when
  approx is off or fell back). `buildReverseDependencyEdges` walks `node_modules` (`dependencies` +
  `optionalDependencies`, **not `peerDependencies`** — they explode the scope and a missing edge only
  degrades to `used-in-app`), layout-agnostic and realpath-keyed so pnpm's `.pnpm` symlinks work;
  `callerPackages` BFS's up excluding dev-only packages. Declared deps are sound HERE because widening a
  scope only ADDS edges (the opposite of the rejected reverse-dependency proof below). Built once per run
  in the orchestrator, per request on the server; best-effort. **The scope is then decided by
  `scope.ts#analysisScope` on both surfaces, in three steps the scan log and the report show:** (1) prod path
  ∪ caller closure; (2) a caller the BOUNDED load closure omits is pruned — it cannot run, so it adds no
  reachable edge — unless a build config names it by string (`configNamedPackages`: a webpack loader, a
  Babel/PostCSS plugin; the closure follows imports, not names), which keeps it; (3) the rest is ranked by
  distance from the app (shortest `pathInTree`) and CAPPED at `--max-scope-packages` /
  `projects.max_scope_packages` / `DEFAULT_MAX_SCOPE_PACKAGES` (0 = no cap; the prod path is never cut). A
  hoisted utility's caller closure is its whole dependent family (lodash under a 28-package charting library
  on the 2026-12-02 audit project: >8 GB in Jelly on either surface). **A capped package is a REDUCED
  analysis** (`scopeCap` → `analysisReduced`, `reducedReason: 'caller-closure-capped'`, `report.scope`):
  "no path" reads `unknown`, never `not-reachable`.
- **Worker heap cap** (`util/heap.ts`, `MARABOU_MAX_OLD_SPACE_MB`): the taint pass runs in-process in
  the worker, so V8's host-derived default (~4 GB) aborts on large apps ("exited without a result").
  **A worker that dies mid-analysis is that package's result, not the run's**: the orchestrator
  (`workerFailureReport`) reports every advisory of the package `unknown` (cause `reduced-scope`, reason
  quoting the failure), names the package on stderr and keeps the other packages — the server's per-job
  isolation, on the CLI. Only "Failed to start analysis worker" still aborts the run.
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
  `per-package` (DEFAULT since 2026-12-03 — the web's shape: one job is one package, `routes/analyze.ts`
  sets `dataflowTaint: true` and the fork reads pass 1's own artifact, so CLI and web agree by
  construction) or `shared` (EXPERIMENTAL: one pass over the union scope; two known gaps from the
  2026-12-02 audit — a source the union artifact cannot anchor reads `unknown` not `no-path`, and
  dependency-internal sinks can be missing). `shared-dataflow` is a deprecated alias of `shared`. The enriched flow graph's **definition layer**
  (`taint/definition-graph.ts`, the web's "Data flow") re-reads the reached traces from the AST — one node
  per DEFINITION (`y#1`, `y#2`), one labelled transformation per edge, numbered in trace order — and is
  presentation only. Details in `src/reachability/taint/CLAUDE.md`.
- **Confirmed-exploitable cut** (`confirmed.ts`): `confirmed = taint.status==='reaches' &&
  (verdict==='reachable' || verdict==='used-in-app')`. **Stored data is a REVIEW-level tier, ON by default on both surfaces** (`--no-storage-sources`, `projects.storage_sources`; engine option off): `localStorage`/`sessionStorage.getItem()` results are returned apart (`storageHits`, never in `hits`) and consulted only for an advisory — or the built-in DOM-XSS check — that no ordinary source reaches. Such a result is `reaches` with `taint.trust: 'stored'`: EXCLUDED from the cut, the confirmed counts and exits 3/5 (`isStoredReview`; the server's `isConfirmedFinding` reads `taint->>'trust'`), labelled `stored, lower trust — review` on the CLI and the web, with a list filter (`?review=1`). A finding an ordinary source reaches keeps EVERY existing field with and without the tier; the sinks of it that only stored data reaches are reported ADDITIVELY in `taint.reviewSinks` / `reviewSources` (never in `sinks`, never confirmed; the list row carries `reviewSinks` as a count, and `?review=1` includes such rows). Web platform only (RN has no `localStorage`); script passes never enable it. Anchored on taint, not on `reachable` alone: RN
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

Opt-in per-step record (CLI `--log <file>`; written for every web package analysis). **A FILE, not a
DB column**, every record a `writeSync`, and **a step with no `end` means the process was killed —
nothing ever synthesizes a missing end.** The rest is in `src/util/CLAUDE.md`.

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
  framework edge records the invoking construct's line. **The site the evidence leads to is chosen
  order-independently** (`verdict.ts#chooseTarget`: shortest entry→site path, then (file, line) of the
  target function) — never "the first match Jelly listed", which follows the spec order and differed between
  the CLI (file order) and the web (library row order) on 190 corpus findings in the 2026-12-02 audit.
- **Ambiguity gate = external-capable dynamic module-load sites** (`classifyDynamicLoadSites(...).
  externalCapable`), NOT the unsupported-feature warning count and NOT zero-callee calls: only an unseen
  LOAD can falsify a claim about a PACKAGE; dynamic property access and native leaves cannot.
  `--warnings-unsupported` is passed so each warning has a location. No entry function → maximum
  ambiguity → every verdict `unknown`. **No detectable entry point at all** (detection, the platform
  fallbacks and the declared `main` all empty) is an ANSWER, not a crash: `runReachability` and the
  per-package orchestrator return `noEntryPointsReport` (`analysis/no-entry-report.ts`) — every
  applicable advisory `unknown` with cause `no-entry-points` and the detector's hint — so a job
  persists findings instead of erroring; an explicit `--entry` that does not exist still throws. `not-reachable` still rests on Jelly's unsound graph: a noise
  reducer, not a soundness guarantee.
- **Reduced analysis ⇒ never `not-reachable` FROM JELLY.** Narrowed scope, bounded fixpoint
  (`--max-indirections`) or timeout truncation sets `reducedAnalysis`; these only REMOVE edges, so found
  paths stay valid but "no path" collapses to `unknown`. No surface exposes a non-reduced scope, so a
  Jelly-derived `not-reachable` is unreachable in practice. **The ONE sound exception is the static
  load-closure proof** (`analysis/load-closure.ts#computeLoadClosure`): Marabou walks the app's real
  `import`/`require` graph DOWN into `node_modules` (follows real `require('P')` calls, so hoisting-
  proof; builtins are leaves; `.d.ts` skipped; Flow files fall back to a regex scan; **data/asset
  specifiers are leaves** (`NON_CODE_EXT`, `.node` excluded), and so is a specifier that RESOLVES to a
  data file or to a `.d.ts` with no code beside it (`resolveBare`'s `leaf`, decided only when no JS
  resolved and after the workspace source fallback); a package ABSENT from an installed
  `node_modules` is a safe leaf, but NO `node_modules` at all keeps the closure `unbounded`). If the
  closure is **`bounded`** (no dynamic-external or unresolved load) and does not contain P →
  `not-reachable`, surviving the collapse and overriding the ambiguity gate. **A static-load
  `not-reachable` carries `provedBy: 'static-load'`, is `informational: true` and does not make the run
  `analysisReduced` on its own** — on BOTH paths (the server's pre-fork fast path in `routes/analyze.ts`
  and the verdict inside `runReachability`), so the flags never depend on which path decided the package. Any dynamic-external or
  unresolved load → `bounded=false` → prune nothing. Computed once per run when `reducedAnalysis &&
  entryFns>0`, passed as `staticLoadProof`. **The app's framework runtime is force-added**
  (`frameworkRuntimePackages`): a Next.js route file never imports `next` — the Next server does — so
  without this every `next` advisory would be a false `not-reachable`; detected from deps +
  `next.config.*`. **Build-injected runtimes are force-added the same way**: `@babel/runtime`
  (`-corejs2/3`) when a Babel config enables `plugin-transform-runtime`, `core-js` +
  `regenerator-runtime` for `preset-env` `useBuiltIns: usage|entry`, `tslib` for tsconfig
  `importHelpers` — the compiled output imports them, the source never does (CVE-2025-27789 was a
  false `not-reachable`). Each force-add records WHY (`frameworkRuntimeWhy`, appended to the
  verdict's reason), and a force-added package is also exempt from the API-absence proof below (its
  own code inside the package calls the API). It is deliberately NOT a reverse-dependency closure over
  DECLARED deps (that broke on hoisting). **The second and only other source of `not-reachable` is the
  API-absence proof** (`analysis/api-absence.ts` + `api-usage-probe.ts`), one level down: for a package
  that DOES load, if the closure is bounded and the spec patterns' terminal member names (`rename`) are
  spelled in none of the files that could call them — as a property, key, import/export specifier or
  string literal — nothing can call them → `not-reachable` with `apiAbsenceProof`. **The scan's scope
  follows where the member hangs** (`memberOffResult`): a member off the MODULE PATH
  (`<node-forge>.tls.createConnection`) is reachable only through a binding of the module, so the scan
  covers the app's files and the package's importers (`apiUsage.namesInImporters`); a member off a CALL
  RESULT or a wildcard (`<joi>.object().rename`, `**.rename`) sits on a value that can flow anywhere, so
  the scan covers every closure file outside the package (2026-12-04: 78 corpus findings were held
  `unknown` by react-dom's element-tag strings, 65 of them module-path members). The probe
  rides on the closure's own Babel parse (`extractImports(code, probeNames)`), is built from the run's
  specs (`apiProbeFor`) and travels to forks inside `precomputed.loadClosure.apiUsage`. **The index answers only
  for what its probe looked for** (`apiUsage.probed`: names and packages): a name never searched has no entry,
  like a name searched and absent, so `proveApiAbsent` is not applicable for a spec whose names or packages
  the probe did not cover (`notProbed`) — any closure shared or cached across spec sets relies on this. Blockers (named
  in the `loaded-no-match` reason): the name spelled in the app, in an importer of the package, or (call-
  result members) anywhere outside the package; in a file that IMPORTS
  the package (scoped to importers on purpose — all of `node_modules` would block every proof):
  `obj[k]()`/`eval`, a computed non-literal access on ANY import binding (`x[k]`, `x.sub[k]`, read or
  call), or a namespace/default/`require`/`import()` binding used as a plain value (`Object.values(x)`,
  `fn(x)`, `const o = x`, `export { x }`); and `export * from` the package anywhere outside it. Residual,
  documented not modelled: mangled property names in a compiled package, and a NAMED import passed as a
  value and indexed by a computed key elsewhere. A pattern with no terminal member (`call <pkg>`, `()`,
  `**`, `import`) is not applicable to it. **The binding-absence proof** (`provedBy: 'binding-absence'`,
  same module pair, `bindingPatterns`/`bindingBlocker`) takes the patterns that name a MODULE instead
  of a member — `call <P>`, `call <P/sub>` (brace alternatives expanded), `component <P>`,
  `component <P/sub>.X` — and follows every binding of the module (`FileProbe.bindings`, built at
  Program exit from static imports, TS import-equals, every `require()`/`import()` expression,
  interop wrappers, aliases, literal destructuring) to a call / render / member / escape; it blocks on
  a call or render of the module, an escape (plain value, computed index), a re-export of the package
  (`reexportFrom`), a bundler runtime in an importer (`BUNDLER_RUNTIME_RE`), an `exports` map for a
  subpath pattern (unknown manifest counts as one), and the API-absence dynamic blockers. Bare `<P>`
  counts every specifier of P; a subpath counts its normalised self. Item 6 of the 2026-12-04 batch;
  its edge cases are pinned one test each in `binding-absence.test.ts`.
  Both run only on the no-match branch, so they can never cost a `reachable`/`used-in-app`.
- **The load closure's browser-bundle rules never apply where Node may run the code.** A per-run
  browser-only test (`analysis/bundle-scope.ts`) gates three narrowings — a pattern `import()` walks
  its prefix directory, a dynamic request reaches only what a supported bundler builds in (option C),
  a run-time loader reaches only served files (bundle chunks, copied files) — and each depends on the
  bundler config's entries, aliases and copy rules being read whole (`entrypoints/bundler-aliases.ts`,
  never executed). A `not-reachable` that used them says so in its reason (`boundedNote`); an
  `unknown` they could not lift says why (`bundleRuleOff`). Details in
  `src/reachability/analysis/CLAUDE.md`.
- **The call graph and taint get the load closure's files and resolutions, and only ever gain from
  them** (`LoadClosure.alignment`, `alignToLoadClosure`, default ON in the ENGINE so both surfaces
  and every fork behave alike; `--no-closure-alignment`). Walked app files are analysed; scripts
  started on their own (worker URLs, copied and served files) are analysed and are BFS roots; the
  resolutions Node would not make and the targets of pattern `import()` sites go to Jelly as
  `--resolution-map` (fork delta 7, additive to Jelly's own resolution) and to the taint pass's own
  solve. The closure is computed from the app's files BEFORE they are extended, so the static proofs
  never see the extension. Worker control flow is two framework models (`framework/worker-edges.ts`).
- **Framework exposure is additive and never a default** (`analysis/next-exposure.ts` + `next-config.ts`,
  Part 1 of the 2026-12-07 round). A spec's `exposure: { all, any, host }` names detector ids
  (`EXPOSURE_FEATURES`); each detector returns exposed / not-exposed / unknown with evidence from the
  project's files and a PARSED-never-executed `next.config`. Presence is matched loosely (over-detecting
  only yields `exposed`); whatever a detector needs ABSENT is read from the AST (`analysis/next-exposure-ast.ts`:
  directives, redirects, cookie stores, forwarded fetches, the imports that could carry the call) and what a file
  does not decide — an import outside Next/React/builtins/assets, a file that does not parse — is `unknown`;
  `not-exposed` needs a complete scan and literal config keys; a function-export config, an env value, a
  spread, several Next roots → `unknown`. **No detector compares a version**: what depends on the installed release (does `images.unoptimized` gate `/_next/image`, which bundler `next build` defaults to, does `next start` pin the host) is a VERSION FACT stated by the spec under `exposure.when` (`analysis/exposure-version-facts.ts`: fixed vocabulary, zod-validated, `versionFactsFor` is the only place a version is compared; a lint test in `next-exposure.test.ts` fails on a version literal or `semver` in the detectors). No data, or an installed version no condition covers → `unknown`, never not-exposed. `host` conditions are never decided: only a DECLARED
  `--deployment managed` (default `self-hosted`; `projects.deployment`) turns a self-hosted-only advisory
  not-exposed. Attached by the surfaces like script contexts (`attachExposure`: CLI after the run, server
  in `withContexts`); `findings.exposure`; verdicts, the cut and exit codes untouched. `requiresFeature`
  /`notApplicable` remain as they were.
- **npm-script contexts are beside the verdict, never in it** (`scripts/contexts.ts`, item 4 phase A of
  the 2026-12-04 batch). Each `package.json` script is a context (`node-script` rooted at its file,
  `bin` rooted at the tool's bin file plus the packages its configs name — `configNamesIn`, per tool —,
  `opaque`), decided WITHOUT Jelly from its own load closure + the API/binding-absence proofs; it never
  says `reachable`. Attached by the SURFACES, not the engine: the CLI after the run on the FULL report
  (before the confirmed cut), the server per job (`withContexts`, cached per scan). Only findings whose
  app verdict is `not-reachable`/`unknown` carry `contexts`, and only when a script does not prove
  absence. `runtimeScripts` (`--runtime-scripts`, `projects.runtime_scripts`) turn listed scripts into
  app-runtime ENTRIES via `withRuntimeScriptEntries` — engine, orchestrator and the server's fast-path
  closure all call it, or the fast path could prove "never loaded" for what the server script loads.
  **Phase B** (`scripts/phase-b.ts`, opt-in `--scripts analyze` / `projects.script_analysis`): one FORKED
  pass per (script, package) the script loads (`phaseBPairs`; never the tool's OWN package — reported
  `notAnalysed`), `entryPoints` = the script, `scriptSources: true` → `taint/script-sources.ts` adds
  `cli:argv` / `env` / `fs:read` / `stdin` hits (only in such a pass), approx budget
  `DEFAULT_SCRIPT_APPROX_TIMEOUT_SEC` (30). `applyPhaseB` rewrites the matching `finding.contexts[i]`
  (`phase: 'B'`, `reachable` + `evidencePath`, `taint` with source kinds and trust notes); `used-in-app`
  there stays `unknown`; a dead pass is that context's `unknown`. Exit **5** only with
  `--fail-on-script-exposure`, after exit 3.
- **stdout = report, stderr = everything else.** The JSON report or `--summary` is the only stdout.
  Logs (`util/logger.ts`) and the spinner (`util/progress.ts`) go to stderr; the logger clears the
  spinner line first via `setLineClearer`. Orchestrators take `onProgress: ProgressReporter`.

## Jelly facts

The verified v0.13 facts (output formats, the `-v` range gating the MODULE FILTER, the three
modelling switches always ON) are in `src/reachability/jelly/CLAUDE.md`, loaded when working under
the adapter.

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
  `server`, `util`) plus `test/web`, which tests helpers AND renders components from `web/src` under the ROOT vitest
  (`vitest.config.ts` aliases `react`/`react-dom` to `web/node_modules`, so `npm --prefix web install`
  must have run or those tests fail to resolve React).
  `tsconfig.json` excludes `test/` and `fixtures/`, so only vitest types the tests.
- **`*e2e.test.ts` (`foo.e2e.test.ts`, and nine older `foo-e2e.test.ts` / `e2e.test.ts`) spawn the REAL Jelly** against a fixture under `fixtures/` (one dir per scenario,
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
