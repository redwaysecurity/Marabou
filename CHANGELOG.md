# Changelog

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
