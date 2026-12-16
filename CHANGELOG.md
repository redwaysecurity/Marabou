# Changelog

## 1.2.1 — 2026-12-16

A patch release: fixes only. No flag, report field, route, exit code or default changed, and no
migration is needed.

### Result changes

- **A static proof no longer reads a probe index for names it never looked for.** The API-absence
  and binding-absence proofs (`provedBy: 'api-absence'` / `'binding-absence'`) decide from an index
  of where the specs' member names and modules are used. The index had no entry for a name its
  probe never searched, which read the same as "searched and spelled nowhere". An advisory proved
  from an index built for another set of specs could therefore come out `not-reachable` although
  the code calls the API. Both proofs are now *not applicable* in that case and the result is
  `unknown`. What can move:
  - **App verdicts: none in this release.** On the CLI and in every package analysis the index is
    built from the specs it proves. The fix closes the gap before anything shares an index between
    analyses.
  - **Script contexts on the web: from absent to `unknown`.** A finding whose script contexts were
    dropped as "every script proves the API absent" can now carry them, with the script's verdict
    `unknown`. This happened only when the spec library changed while a scan's packages were still
    being analysed (a pattern edited, a spec added and another removed, a project override, a
    specs sync). The app verdict, the confirmed cut and exit codes 3 and 5 are not affected: a
    script context never says `reachable` in this phase.

### Fixes

- **Web: the script analysis cached for a scan is keyed by the content of the spec set**, not by
  how many specs there are. A spec edited, or one added and another removed, during a scan handed
  the remaining packages an analysis probed for the earlier set — the case above.
- **A worker-failure reason carries no absolute path.** When a package's analysis worker dies, its
  advisories are reported `unknown` with a reason quoting Jelly's output, whose warnings name files
  by absolute path. Those paths are now written as everywhere else in a report: project-relative,
  `workspace:` for the rest of the workspace.
- `package.json` declares `engines.node >=22`. It said `>=18`, although Node 22 has been required
  since 1.1.0 (the vendored Jelly exits on an older Node), so `npm install` gave no warning on a
  Node that could not run an analysis.

## 1.2.0 — 2026-12-16

### Breaking changes

No flag, report field, route or exit code was removed or renamed. What breaks is what a run
*answers* and what it needs installed:

- **The call graph and the taint pass follow the load closure by default.** Files the closure
  found loaded are analysed and its resolutions are used, so findings move from `unknown` /
  `used-in-app` to `reachable`, some gain a confirmed data flow, and **exit 3 can fire where it
  did not**. Cost: about 2× on a package that ships dual builds, +3.9% over the second CLI corpus.
  *Migration:* nothing to do for the better answer; pass `--no-closure-alignment` for the previous
  one. Review a CI gate on exit 3 before upgrading it.
- **`not-reachable` from the browser-bundle rules.** In a project only a browser runs, a pattern
  `import()`, a dynamic request and a run-time loader no longer unbound the closure, so advisories
  that read `unknown` can read `not-reachable` (the reason names the rule and the browser-only
  test's evidence).
  *Migration:* if Node also runs the code and nothing in the project shows it, declare it —
  `--runtime-scripts <script>` (CLI) or "Runtime scripts" in the project settings (web); declare
  directories a backend serves with `--served-dir`.
- **More entry points.** `proxy.*` (Next 16), `instrumentation.*` and `middleware.*` in every
  extension Next accepts are entries, and a mount call is found through the binding of its module,
  not only its usual spelling. Packages those files load stop reading `not-reachable`.
  *Migration:* none; `--entry` still overrides detection.
- **Next.js exposure: `unknown` where a text match answered `not-exposed`.** `middleware-redirect`,
  `edge-cookies`, `route-forwards-fetch`, `server-fetch-with-body`, the `'use server'` /
  `'use cache'` directives and `dev-server-in-production` read the AST; what a file does not decide
  (an import that could carry the call, a file that does not parse) is `unknown`.
  `server-fetch-with-body` reads `unknown` for most apps.
  *Migration:* a consumer that filters on `exposure.outcome === 'not-exposed'` will see fewer such
  findings; treat `unknown` as "not decided", as before.
- **`npm install` is required after pulling.** The vendored Jelly gained `--resolution-map`, which
  Marabou passes whenever the closure resolved something Node would not (an alias, an extra
  condition, a pattern `import()`); with the previous install those analyses fail on an unknown
  option.
  *Migration:* `npm install` at the repository root (it rebuilds `dist/` through `prepare`), then
  `scripts/marabou.sh restart` for the web platform.
- **Database migration `0027`** adds `projects.served_dirs`.
  *Migration:* start the server with `scripts/marabou.sh up` or `restart`; both back the database
  up and apply it. A server started any other way fails on the missing column.
- **Web: deleting a project cancels its running and queued analyses and removes its debug logs.**
  *Migration:* download a log you want to keep before deleting the project.

### Text detection replaced by parsing (audit of 2026-12-15)

Nine places where a text match could produce a false negative. Each was reproduced by a failing
test before it was fixed.

- **Browser-only test**: every npm script is judged by its command head; `node serve.js`, a path
  or a flag that contained `serve`, `ng` or `turbo`, a process manager, a watcher or an unknown
  command no longer leave a Node-run project "browser-only".
- **Next.js root files**: one matcher (`entrypoints/next-root-files.ts`) for entries, the
  `requiresFeature: middleware` gate and the exposure detectors — `proxy.*`, `instrumentation.*`,
  every extension, `src/`.
- **Babel config**: a JavaScript config is parsed; `helpers: false` in a comment or on another
  plugin no longer drops the `@babel/runtime` force-add, and an option the AST cannot decide counts
  as enabled.
- **Taint runtime**: a file is server code by its project-relative path and only under the
  framework that has the convention; a checkout below a directory named `server/` no longer turned
  every sink into server code (confirmed client flows were being dropped).
- **Bundler config**: resolver plugins, HTML module scripts and builds driven by a Node script are
  read from the AST; a config that was not read whole is incomplete.
- **Exposure detectors**: see the breaking change above.
- **Entry detection**: mounts through a module binding.
- **Unparsable files**: in the text fallback only a closed string literal is a static load
  (`require('./locale/' + name)` is a computed one), and `export { x } from 'p'` is a re-export.
- **`<pkg>.default` patterns** are the default export called or rendered — a binding, not a member
  name: a spec whose only pattern ended in `.default` could be proved absent while the app called
  it. For the 72 bundled specs that pair it with `call <pkg>`, the word `default` spelled somewhere
  in the app no longer blocks the proof.

### The static load closure

- **Fewer false "unresolved import" blockers.** A dependency that resolves to a data file or to
  types only is a leaf; a types-only `types` entry beside a JS `main` follows the JS; an unbuilt
  workspace member imported through `dist/esm/x` is followed in `src/x`; a package-private
  `#import` follows every condition; imports the compiler erases are not imports.
- **Browser-bundle rules**, applied only where nothing but a browser can run the code (a per-run
  test that names the condition that failed): a pattern `import()` walks its prefix directory; a
  dynamic request reaches only what a supported bundler builds in (webpack 5, Rollup, Vite ≤ 7,
  esbuild); a run-time loader (a worker URL, `importScripts`, AMD, SystemJS) reaches only served
  files. The bundler's entry map roots the scan, its aliases are resolved, and its copy rules are
  read: a copied package counts as loaded. A `not-reachable` that used a rule says so in its reason.
- **`--served-dir <path...>`** / "Served directories" in the project settings: directories a
  backend serves beyond the build output. Their files are followed; a package they import or name
  by a `node_modules` path counts as loaded.

### The call graph and taint follow the load closure

- The files the closure found loaded are analysed, the requests that lead to them resolve the way
  the closure resolved them (aliases, `exports`/`#imports` conditions, unbuilt workspace sources,
  pattern `import()` targets), and scripts the page starts on their own (worker URLs, copied and
  served files) are roots. Findings that were `unknown` or `used-in-app` for lack of a visible file
  can now be `reachable`, and their data flow confirmed. `--no-closure-alignment` restores the
  previous behaviour.
- A build only the `react-server` export condition selects is analysed only where the project can
  select that condition (a server-components framework or package, a script or bundler config that
  names it); elsewhere it was doubling the analysis of `react`, `react-dom` and `react-router`.
- **Next.js `middleware` / `proxy` and instrumentation hooks**: the function such a file exports
  (named, or the default export; `register`, `onRequestError`) is called by the Next server, so the
  vulnerable call inside it reads `reachable` instead of `used-in-app`. `req.nextUrl` is a request
  source under the parameter name `req` as well as `request`.
- **Web workers**: a call edge from `new Worker(new URL(...))` — or a blob-URL wrapper class whose
  every use passes a literal URL — to the worker script, and from there to its `onmessage` handler.

### Web

- **Home page: project cards are collapsed by default.** A collapsed card is one row — name, path,
  the last analysis's date and status (done / running / failed), and the confirmed / reachable /
  unknown counts; expanded it shows what the card showed before. The chevron or the header toggles
  it, "Expand all" / "Collapse all" sit above the list, and the expanded cards are remembered per
  browser. `GET /api/projects` gains `lastAnalysis`.
- **Home page: select several projects and delete them in one action.** A checkbox per row, "Select
  all", and "Delete selected (N)" behind a confirmation that names the projects. New route
  `POST /api/projects/delete { ids }`: all or none in the database, unknown ids reported.
- **Home page: the project list sorts by its columns.** A header row above the list has one button
  per column of a collapsed row — project, path, last analysis, status, confirmed, reachable,
  unknown. A click sorts, a second click flips the direction; names sort in natural order
  ("proj2" before "proj10"), status as running, failed, done, and a project never analysed is last
  in both directions. The choice is remembered per browser; "Default order" returns to the
  server's (most recently added first). Shift-click on a checkbox selects the range on screen.
- **Home page: a compact "All projects" summary.** The numbers are stat tiles beside the history
  chart (stacked under 768 px), the triage ledger one line under both: 239 px tall instead of 446.
  The "Table" toggle and its table are gone — every value it listed is in the chart's readout,
  which the pointer and the arrow keys both reach.
- **Project page: a compact "Application scope" section.** App packages, Served directories,
  Runtime scripts and the single-value options (deployment, host OS, npm-script analysis, stored
  data) are four cards in a two-column grid instead of three full-width ones; each list is chips
  with a remove button, one input (a pasted comma- or newline-separated list adds several) and a
  "+N more" toggle past six; the long explanations sit behind "Learn more". Settings, validation
  and requests are unchanged.
- **Finding page: the data-flow card no longer lists every source above the sinks.** The flat
  "Source: …; …; …" line is gone; the sink cards follow the status directly, and each sink's flow
  still starts at its own source.
- **Deleting a project now also cancels its running and queued analyses and removes its debug-log
  files** (single and bulk delete). Before, the job ran on to a result nothing could store, and the
  logs stayed on disk until the retention prune.

### Operations

- Migration `0027` adds `projects.served_dirs`; `scripts/marabou.sh up` / `restart` applies it.
- The vendored Jelly gains `--resolution-map` (fork delta 7): run `npm install` after pulling.

### Known limitations

- **A script exposed on `window` and called from an inline `<script>` or another bundle**
  (`window.renderWidget = …`) has no caller the analysis can see: its body reads `used-in-app`
  at best, and a flow into it is not followed.
- **Next.js exposure, "server fetch with a body"**: any import the route file makes outside
  Next, React and Node builtins could carry the call, so the detector answers `unknown` rather
  than not-exposed. A finer rule (follow the local import and read it) is planned.
- **Babel configuration**: a config that computes its plugins or presets (`api.env()`, a spread,
  a helper call) is read as "may inject any runtime"; evaluating such configs is planned.
- **Vue and Svelte single-file components** are not parsed: client code of those frameworks is
  not analysed, their server routes are.
- **`--taint-strategy shared`** stays experimental (a source the union artifact cannot anchor
  reads `unknown`; dependency-internal sinks can be missing).

## 1.1.0 — 2026-12-09

### Breaking changes

- **Report paths are relative.** No field carries an absolute path except `project`; entry points are
  project-relative, and a file in a sibling workspace member or in a dependency hoisted to the
  workspace root is written `workspace:<path from the workspace root>`.
  *Migration:* resolve a path against `project` (or against the workspace root when it starts with
  `workspace:`) instead of using it as is.
- **Per-package is the CLI's default strategy.** Each vulnerable package gets its own bounded pass,
  with the taint pass inside it; the single shared pass is behind `--taint-strategy shared`
  (experimental).
  *Migration:* nothing to do for the same findings; pass `--taint-strategy shared` only if you
  depended on the old placement, and expect lower peak memory and one worker per package.
- **The stored tier is on by default, at review level.** `localStorage` / `sessionStorage` reads are
  a lower-trust source; a finding only they reach is reported and labelled, never confirmed, and
  changes no exit code. Reports gain review-level findings and `taint.reviewSinks`.
  *Migration:* pass `--no-storage-sources` (CLI) or untick the project setting (web) for the
  previous output.
- **Node 22 or later is required.** The vendored Jelly exits on older Node, which shows up as every
  analysis failing.
  *Migration:* run Marabou under Node 22+ (`nvm use 22`); `scripts/marabou.sh` refuses to start otherwise.

Marabou is no longer React Native only: this release analyses web applications
(React SPAs, Next.js, Remix / React Router, SvelteKit and Nuxt server routes,
Express and Fastify servers) with the same verdicts, and adds three ways of
looking at a finding beside "is it reachable": is the framework feature it needs
enabled, do the project's npm scripts load it, and does user input reach it.

### What the report says now

- **`not-reachable` from static proofs.** Besides "the package is never loaded",
  Marabou proves that a loaded package's vulnerable API is never named
  (API absence) or that no binding of the module is ever called or rendered
  (binding absence). Each proof is named on the finding (`provedBy`).
- **Framework exposure (Next.js).** 33 detectors read the project and a statically
  parsed `next.config` and answer exposed / not-exposed / unknown, with evidence,
  for the 50 bundled `next` advisories. Version-dependent facts live in the spec
  (`exposure.when`), never in code. `--deployment`, `--host-os`.
- **npm-script contexts.** Every `package.json` script is analysed on its own,
  beside the app-runtime verdict and never in it; `--scripts analyze` adds a
  call-graph and data-flow pass per script (argv, environment, file reads, stdin
  as sources). `--fail-on-script-exposure` → exit 5.
- **Review level.** `localStorage` / `sessionStorage` reads are a lower-trust
  source, on by default (`--no-storage-sources`): a finding only they reach is
  labelled "stored, lower trust — review" and is never confirmed. A value written
  with `setItem('k', v)` and read back under the same literal key is ordinary
  taint (the storage bridge).
- **Built-in DOM-XSS check** for web apps (`innerHTML`, `dangerouslySetInnerHTML`,
  `eval`, `document.write`, …), reported even when no vulnerable package needs an
  analysis pass. Navigation sinks are opt-in (`--navigation-sinks`).

### Data flow

- Network responses reach client sinks for `fetch` and `XMLHttpRequest` as well
  as axios: the body is followed to the awaited value and to `.then` callbacks.
- A constructor call is a sink (`new WebSocket(url)`, `new X(<svg>{value}</svg>)`),
  and so is the receiver of a vulnerable instance method.
- Sources: Fastify and Express request fields, Server Action `FormData`, worker
  and service-worker messages, service-worker fetch events.
- Bridges for DOM node factories and content reads, constructed instances, array
  callbacks, `for…of`, destructuring, `JSON.parse` members, library transforms and
  factory-returned sinks.
- The "Data flow" graph re-reads each trace from the AST: one node per definition,
  one labelled transformation per edge.

### Projects it can analyse

- **Monorepos.** A workspace member is analysable as the project: hoisted
  `node_modules` count, sibling members are followed as app code without
  `--app-packages`, and npm workspace members contribute their dependencies to the
  inventory.
- Worker, shared-worker, service-worker and worklet scripts are loads and entry
  points; exported functions of a `'use server'` module are framework-invoked.
- The per-package analysis scope is decided in three explained steps and can be
  capped (`--max-scope-packages`); a capped analysis is reduced, never a proof.
- A package whose analysis worker dies is reported `unknown` for that package;
  the run continues. No detectable entry point is an answer (`unknown`), not a crash.

### Web platform

- Workspace summary and vulnerability history across projects; scan-to-scan diff.
- Per-project settings: app packages, runtime scripts, deployment, host OS, script
  analysis, scope cap, stored tier.
- Vulnerability list filters: script-only exposure, stored — review, not-exposed
  (listed last by default, or only / hidden).
- `scripts/marabou.sh specs-sync` brings the server's spec library up to date with
  the bundled specs.

### Other behaviour changes

- A spec whose pattern names another package (react-router through
  `react-router-dom`) now matches in the app runtime.
- A devDependency that the app runtime loads — through a declared runtime script,
  or imported by the app — is analysed instead of answered "dev-only".
- The web finding carries `provedBy`, the static proof behind a `not-reachable`,
  as the CLI report does.

### Known limitations

- **Very large packages can exhaust memory.** Analysing `mongoose` (8.x / 9.x) or `vite` itself ran
  out of heap even with an 8 GB cap on a 16 GB machine. It is reported explicitly — every advisory
  of the package reads `unknown` on the CLI and the analysis is marked failed on the web — and the
  other packages are unaffected. `--max-scope-packages` does not help when the package itself is
  the cost.
- **A dev-only package lists different advisories on the two surfaces.** On the dev-only fast path
  the web lists every advisory the inventory knows for the package, the CLI those with a spec in
  range. All of them read `not-reachable` on both.
- **A vulnerable method on a constructed instance is matched only where the spec's pattern says.**
  node-forge `BigInteger#modInverse` (GHSA-h6cr-wjv9-3cpp) is matched inside the library, not at the
  app's `new BigInteger(x).modInverse(m)`, so the finding is `reachable` with taint `no-path`.
- **`no-path` is not a safety proof.** The data-flow pass is flow-insensitive and models a fixed set
  of transformations; a positive it misses reads `no-path` or `unknown`, never `not-reachable`.
- **Script contexts without the opt-in pass never say `reachable`.** A package only an npm script
  loads reads `unknown` in that script's context unless `--scripts analyze` (or the project
  setting) is on.
- **Exposure is about production.** A dev-server-only advisory reads not-exposed unless the dev
  script is declared a runtime script; a condition on the host OS reads unknown until the OS is
  declared.
- **An app with no detectable entry point reads `unknown`** (`no-entry-points`, with the hint).
  Declare `main`, a runtime script, or pass `--entry`.

### Corpus tooling

`scripts/corpus/` holds the scripts used to validate each change against a corpus
of vulnerable applications: run the CLI or the web server over it, and diff two
runs finding by finding (verdict, taint, sinks, exposure, built-in findings).
