# Marabou

Reachability-based Software Composition Analysis (SCA) for **React Native
(Hermes)** apps, from source.

Traditional SCA says *"this library has a CVE"* — and drowns you in noise.
Marabou aims to answer the sharper question: *"is the specific vulnerable
function of that library actually reachable from my app's code?"*

This repository is **tool #1 of 2**. A future runtime tracer (Babel
instrumentation, out of scope here) will overlay *"called at runtime"* on top of
Marabou's *"statically reachable"*. Both tools share one
[`FunctionIdentity`](src/core/function-identity.ts) schema so their data lines
up.

## Two stages

| Stage | Subcommand | Status | What it does |
|-------|------------|--------|--------------|
| 1 | `inventory` | ✅ implemented | Parse the lockfile, list every dependency (incl. transitives), cross-reference each against [OSV.dev](https://osv.dev). |
| 2 | `reachability` | ✅ implemented | Build a call graph + match curated vulnerable-function specs via [Jelly](https://github.com/cs-au-dk/jelly), then emit `reachable` / `used-in-app` / `unknown` / `not-reachable` per advisory, plus a **taint** (data-flow) pass that confirms whether user input reaches the sink. Works for React Native **and** web apps (auto-detected). |

A stateful **web platform** (`serve`) wraps both stages with a React UI —
persisted scans, per-package deep analysis, and triage (VEX status). See
[SETUP.md](SETUP.md#platform-web-server--ui).

## Quick start

```bash
npm install
npx tsx src/cli.ts inventory /path/to/rn-app --summary   # runs the source directly — use this during development
# packaged CLI (what `npm link` / the `marabou` binary run): rebuild it first, it is not kept in sync by edits
npm run build && node dist/cli.js inventory /path/to/rn-app --summary
```

`scripts/marabou.sh up` compiles `dist/` on every start, so a `marabou` binary installed from this checkout
is as new as the server. Any other `node dist/cli.js` invocation after a `git pull` needs `npm run build`
first; `npx tsx src/cli.ts` never does.

See [SETUP.md](SETUP.md) for full setup, including Jelly (and why it does **not**
need GraalVM for the mode Marabou uses).

## Stage 1 output

```jsonc
{
  "project": "/abs/path",
  "generatedAt": "2026-06-30T12:00:00.000Z",
  "lockfileType": "npm",
  "dependencyCount": 812,
  "vulnerableCount": 7,
  "dependencies": [
    {
      "name": "lodash",
      "version": "4.17.20",
      "isDirect": true,
      "isTransitive": false,
      "scope": "prod",
      "pathInTree": ["<app>", "lodash"],
      "vulnerabilities": [
        {
          "osvId": "GHSA-35jh-r3h4-6jhm",
          "aliases": ["CVE-2021-23337"],
          "summary": "Command Injection in lodash",
          "severity": "high",
          "affectedRanges": [{ "type": "SEMVER", "package": "lodash", "introduced": "0.0.0", "fixed": "4.17.21" }],
          "references": [{ "type": "ADVISORY", "url": "https://github.com/advisories/..." }]
        }
      ]
    }
  ]
}
```

### Spec coverage — the advisories nothing will analyse

Stage 1 finds *"package P has advisory A"*. Stage 2 can only report on an advisory it has a
**spec** for — so an advisory with no spec is simply **absent** from every reachability
report, and absence there is indistinguishable from *"analysed and found safe"*. That is the
one failure mode this tool exists to prevent, so it is reported explicitly:

```bash
marabou inventory ./my-app --specs examples --prod-only --summary
```

```
  Spec coverage 45/66 advisories — 21 NOT covered

⚠ SPEC GAP — 21 advisories have no usable spec
  These will NOT appear in any reachability report — an absent finding reads the
  same as a safe one. Write a spec (or widen its versionRange) to close each gap.

  ● tar@6.2.1  GHSA-23hp-3jrh-7fpw (CVE-2026-59873)  [transitive, prod]
      node-tar: Decompression/parse DoS via unlimited input
```

The check is **per advisory, not per package** — the common case is a package that *does*
have a spec, for a different CVE. Two gap kinds are distinguished, because the fix differs:

| reason | meaning | fix |
| --- | --- | --- |
| `no-spec` | nothing names this (package, advisory) | author a spec |
| `version-mismatch` | a spec names it, but its `versionRange` excludes the installed version, so Stage 2's version gate drops it | widen the range |

Advisory identity is matched on the **id set** (`osvId` + aliases against `advisoryId` +
aliases), so a spec authored under `CVE-…` still covers an OSV hit reported as `GHSA-…`.

Flags (all scoped to this check; they do not change the dependency listing):
`--specs <file|dir>` enables it, `--prod-only` / `--direct-only` narrow it, and
`--fail-on-spec-gap` exits **4** for CI. Without `--specs` nothing changes.

On the **web**, the same check runs on the project page above the analysis table, recomputed
live from the current specs — writing a spec closes the gap without re-running the scan.

## Stage 2 — reachability

```bash
npx tsx src/cli.ts reachability /path/to/rn-app \
  --specs specs.yaml \
  --summary
# options: --platform <rn|web>  --entry <file...>  --package-specs <name...>  --all
#          --analyze-packages <pkg...>  --app-packages <name...>  --runtime-scripts <name...>
#          --served-dir <path...> (directories a backend serves beyond the build output)
#          --no-closure-alignment (call graph and taint without the load closure's files and resolutions)
#          --deployment <self-hosted|managed>  --host-os <windows|linux|macos>
#          --no-storage-sources (the stored tier, on by default)  --navigation-sinks (opt-in)
#          --scripts <contexts|analyze>  --script-approx-timeout <s>  --fail-on-script-exposure
#          --concurrency <n>  --max-indirections <n>  --context <n>
#          --taint-backend <inhouse|jelly>
#          --taint-scope <auto|app-only|full>          (auto is the DEFAULT)
#          --taint-strategy <per-package|shared>        (per-package is the DEFAULT; shared is experimental)
#          --approx-timeout <sec>                       (default 300)
#          --approx-module-timeout <sec>                (default 120, 0 = off)
#          --jelly-bin <path>  --timeout <sec>  --log <file>  -o report.json
#   on by default (disable with): --no-approx (Jelly approximate interpretation)
#                                  --no-taint  (user-input data-flow pass)
#                                  --no-network-sources (network responses as user input)
```

Requires [Jelly](https://github.com/cs-au-dk/jelly), which ships **inside this
repo** as a vendored fork (`vendor/jelly`, with its compiled `lib/` checked in) that
`npm install` installs from that directory — nothing
separate to install, no GraalVM needed (see [SETUP.md](SETUP.md)). Exit code is `3` when any finding is
**confirmed-exploitable** (`reachable`/`used-in-app` **and** user input reaches the
sink), so CI can gate on it.

**Stored data is a review-level tier, on by default** (`--no-storage-sources`; per project on the web):
`localStorage` / `sessionStorage.getItem()` results are a lower-trust source, consulted only for a vulnerable
call (or a built-in DOM-XSS sink) that no direct source reaches. Such a finding is reported with taint `reaches`
and `trust: "stored"`, labelled **stored, lower trust — review** in the summary and on the web (with its own
list filter), and is **never confirmed**: it is in no confirmed count and raises neither exit `3` nor `5`. A
finding a direct source already reaches keeps every field it has without the tier; the sinks of it that only
stored data reaches are listed beside it (`taint.reviewSinks`, "N further sink(s)" in the summary and on the
web), never among the confirmed ones. A value written with
`setItem('k', v)` and read back with `getItem('k')` under the same **literal** key is a different matter: that
is ordinary taint through the **storage bridge** (it can be confirmed, and the path shows the key and both
sites); only a computed key or an unmatched read falls back to the review tier. Opt-in separately,
`--navigation-sinks` reports input reaching `location.href` / `location.assign` / `location.replace` /
`window.open` as `MARABOU-DOM-NAVIGATION`.

### Execution modes

There are **two independent axes**: the **scope mode** (how much code Jelly
analyzes — this is the `Mode` line in the `--summary` header) and a few
**orthogonal toggles** that apply on top of any scope.

#### Scope mode

| Mode | Flag | Analyzes | `node_modules` | Memory |
|---|---|---|---|---|
| **per-package** (default) | *(none)* | one forked pass per vulnerable package: your app source **+ that package's scope** (see below); reports merged | **required** | bounded to the largest single package |
| **include-packages** | `--analyze-packages <pkg…>` | one whole-app pass: app **+ only the listed deps** (Jelly `--include-packages`; their own dependencies are not added) | **required** | bounded |

Neither scope lets the **call graph** emit `not-reachable` (see below) — that
verdict comes from the sound static **load-closure proof**, which needs no
dependency analysis at all. There is deliberately no "analyze everything" scope:
it was measured and removed (see *Why there is no full mode*).

Jelly's memory grows super-linearly with the code it analyzes, and a React Native
app pulls the whole framework and native SDKs into the graph — enough to OOM. But
you rarely need the dependency internals: Jelly builds the `<pkg>` access path
from the **import string**, so it matches a vulnerable API at the call site
without analyzing the package body. So the engine's base scope, **app source only**
(Jelly's `--ignore-dependencies` — what `runReachability` does when no packages are
listed; there is no CLI flag for it, both surfaces always name the packages):

- Drops peak Jelly memory to roughly the size of your app source (hundreds of MB
  instead of many GB) — measured **~183 MB** on an app that OOM'd past 8 GB.
- Needs **no `node_modules`** — matching comes from the import strings, and version
  applicability is decided by the lockfile.
- Trade-off: reachability *inside* dependency code isn't traced (a vuln called by
  another library, not by your code, becomes `used-in-app`/`unknown`).

Naming packages is the middle ground — and is exactly what the default
per-package orchestration (and the web "deep analyze") runs for each vulnerable
package, so it traces the app→…→package chain with memory bounded to one package
at a time.

That per-package scope is the package's production dependency path **union its
caller closure** — every package that can reach it through declared dependencies.
The path alone is not enough: the dependency graph keeps only *one* path per
`name@version` (the shortest), so a package that is also hoisted to a direct
dependency ends up with the path `<app> → pkg`, naming no intermediary at all.
`form-data` is both a direct dependency and a dependency of `axios`, so `axios` —
which actually calls the vulnerable code — fell out of the analysis scope and the
verdict dropped from `reachable` to `used-in-app`. Widening the scope only ever
*adds* call-graph edges, so it can never manufacture a false `not-reachable`.

Because a reduced analysis only *removes* edges, any path found is still real — so
`reachable` / `used-in-app` stay trustworthy and **`not-reachable` collapses to
`unknown`** (never a possibly-false "safe"). Every scope Marabou offers is reduced,
so a `not-reachable` never comes from the call graph — it comes from the **static
load-closure proof**: if the app's full `import`/`require` closure is *bounded* and
does not contain the package, nothing reachable can load it, so its code cannot run.

#### Why there is no full mode

An "analyze all of `node_modules`" scope existed (`--full-mode`, plus a "Resolve
reachability" action in the UI). It was the only scope whose analysis wasn't
reduced, i.e. the only one that could let the call graph emit `not-reachable`. It
was removed after measuring that it cannot deliver that in practice:

| run | time | peak RSS | outcome |
|---|---|---|---|
| RN app, per-package (default) | 59 s | 1.9 GB | 27 reachable / 1 used-in-app / 0 unknown / 15 not-reachable |
| RN app, full mode | 2:11 | 5.3 GB | **identical verdicts**, self-truncated |
| web app, per-package (default) | 33 s | 0.68 GB | 3 reachable / 5 unknown / 87 not-reachable |
| web app, full mode | 2:09 | 6.0 GB | **identical verdicts**, self-truncated |
| web app, full mode, `--no-approx` | 5:52 | 8.8 GB | **OOM** |
| web app, scoped to the loadable closure (32 of 1398 pkgs) | 6:18 | 8.6 GB | **OOM** |

With the shipped defaults Jelly hits the `--approx` budget on the whole tree,
returns a partial graph and marks the run truncated — which makes it *reduced*, so
the verdict it exists for collapses to `unknown` anyway. With approx off it runs out
of memory. Even scoping it to the provably-loadable closure OOMs: the cost is the
code volume of the big UI packages, not the package count. Meanwhile the load-closure
proof already resolves most of what it was meant to (0, 1 and 5 `unknown` findings
left on those apps).

#### Orthogonal toggles (apply in any scope)

| Toggle | Default | Change with | Effect |
|---|---|---|---|
| Approximate interpretation | **on** | `--no-approx` | resolves the dynamic `require`/dispatch RN apps rely on → more sites become `reachable`; only *adds* call-graph edges, so it can't cause a false `not-reachable`. If the approx attempt yields no call graph (e.g. a crash) or is killed by Marabou's wall-clock backstop, the run falls back to a plain static pass and **says so explicitly** (see below) |
| Approx time budget | **300 s** | `--approx-timeout <sec>` | wall-clock budget for the approx interpretation *phase*. Approx force-executes library code and can run for a long time on a large app; once the budget is spent Jelly stops interpreting and continues the static analysis with the hints collected so far (sound — hints only *add* edges) rather than stalling the scan |
| Approx per-module watchdog | **120 s** | `--approx-module-timeout <sec>` | abandons the interpretation of a single **file** (not package) whose interpreter is alive but has stopped answering: the interpreter is killed and the analysis continues without approx for the remaining modules. Clamped to what is left of the phase budget; `0` disables it (a wedged file then hangs the phase until `--approx-timeout`). Abandoning interpretation only loses hints, and hints only *add* edges |
| Taint (data-flow) | **on** | `--no-taint` | answers "does user input reach the sink?" — required to confirm exploitability (with it off, nothing is confirmed) |
| Network responses as sources | **on** | `--no-network-sources` | counts `fetch().json()` / axios `.data` as user input — the shape of the CVEs that consume downloaded data (parsers, tar, form-data). Only *adds* sources, so it can only widen the confirmed cut |
| Stored data as a source (review level) | **on** | `--no-storage-sources` | `localStorage` / `sessionStorage` reads, only for sinks no direct source reaches; labelled, never confirmed |
| Taint depth | **auto** | `--taint-scope app-only` | **auto** (default) traces the flow THROUGH dependency code, so a vulnerable call INSIDE a dependency can be confirmed. Its package list is DERIVED — the vulnerable packages and the packages holding the matched call sites (when pass 1's serialized value flow is reused inside a package's own pass, the graph carries that pass's analysis scope instead); nothing is configured by hand. `app-only` opts DOWN to the app closure: much cheaper (the only scope the in-house backend can serve) but blind to dependency-internal sinks. `include-packages` is a deprecated alias for auto |
| Taint placement | **per-package** (one bounded pass per package, inside its fork — the web's arrangement) | `--taint-strategy shared` (experimental) | WHERE the value-flow pass runs. `shared` runs one pass over the union of every package's scope — faster and lower-peak, but with two known gaps measured on the corpus (a source the union artifact cannot anchor reads `unknown` instead of `no-path`; dependency-internal sinks can be missing). For the shared placement, in *which process the fixpoint lives*: How the graph is obtained is NOT a choice: the value flow pass 1 serialized is read whenever the scope allows, and a failed export degrades to a solve on its own. Findings are identical either way on every application measured; a cost/robustness knob, not a recall one. See *Placement* below |
| Taint backend | follows the scope | `--taint-backend inhouse\|jelly` | in-house (Babel def-use, ~53× faster) analyzes only your app source **by construction**, so it serves `--taint-scope app-only` and nothing else; every deeper scope needs `jelly`. Since `auto` is the default scope, the in-house engine is used only when you opt down. Asking for `inhouse` with a deeper scope is a **hard error**, never a silent override. Also via `MARABOU_TAINT_BACKEND`. The call graph is always Jelly |
| Scope cap | **6** packages (the same cap the web applies; measured on a micro-frontend where lodash's 28 chart-library dependents exceed 8 GB at 10 and run at 3.8 GB at 6) | `--max-scope-packages <n>`, `0` = no cap | caps a package's analysis scope — its production dependency path plus every package that depends on it. A hoisted utility's dependents can be a whole library family and exhaust the heap. The prod path is never cut; callers nearest the app are kept first. A capped package is a **reduced** analysis (`reducedReason: caller-closure-capped`): a "no path" reads `unknown`, never `not-reachable`. The summary prints the scope size and the cap |
| Fixpoint bound | **3** (the same bound the web applies) | `--max-indirections <n>`, `0` = unbounded | caps Jelly's points-to fixpoint (less memory); marks the run reduced. The effective value is printed in the summary (`fixpoint ≤ 3 indirections`) and carried as `jelly.maxIndirections` in the JSON and in the web's analysis stats, so two runs can be compared on it |
| Presentation | confirmed only | `--all` | show every finding, not just confirmed-exploitable |
| Output | JSON | `--summary` | human-readable colored summary instead of the JSON report |
| Debug log | *(off)* | `--log <file>` | write a detailed record of the scan: every step with who ran it and how, the exact Jelly command lines, and all of Jelly's output, errors and warnings. See *Debug log* below |

**Which scope to pick:** stay on the **default** for most work (fast, no OOM, no
false "safe"). Use **`--analyze-packages <lib>`** to trace the app→…→lib chain
*inside* a specific dependency in a single whole-app pass.

#### Debug log

`--log <file>` (on `reachability` and `inventory`) writes an **NDJSON** record of
the run — one JSON object per line, appended as the scan happens:

```bash
marabou reachability ./my-app --specs examples --log scan.ndjson
jq -r '"\(.ts) [\(.actor)] \(.msg)"' scan.ndjson     # readable stream
jq -r 'select(.step=="jelly-invoke") | .detail.commandLine' scan.ndjson
```

It contains:

- **every step, with who ran it and how** — `marabou/orchestrator via in-process`,
  `marabou/worker via fork`, `jelly via subprocess` — each with its duration;
- **the exact Jelly command lines**, shell-quoted and pasteable, so you can re-run
  an identical analysis by hand;
- **all of Jelly's output**, streamed line by line and classified into errors,
  warnings and info;
- every warning and error Marabou itself emits, including the `debug` detail that
  stderr suppresses without `-v`.

It is written **as the scan runs**, not at the end, so it survives a crash or a
`kill` — which is the case it exists for. A step that starts and never ends means
the process was killed there; nothing invents a missing end.

Only the environment variables Marabou sets are recorded (`NODE_OPTIONS`), never
the full environment — the file is meant to be safe to attach to a bug report.

On the **web platform** every package analysis gets one automatically, reachable
from a finding's *Scan log* button. There the default view is **grouped**: one row
per distinct message with its occurrence count, because a real analysis writes
mostly repetition (measured: 1906 lines, 146 distinct messages). "Raw" and
"Download" serve the whole file.

### Vulnerable-function specs

Curated manually (YAML or JSON). `apiPattern` uses Jelly's access-path
detection-pattern DSL, fed straight into Jelly's vulnerability/pattern-matching
mode:

```yaml
- advisoryId: GHSA-35jh-r3h4-6jhm
  aliases: [CVE-2021-23337]
  package: lodash
  versionRange: "<4.17.21"          # Marabou gates applicability by installed version
  vulnerableSymbol: "_.template"
  apiPattern: "call <lodash>.template"   # also: read/write/import/component <pkg>.member
```

A subpath module is written without its extension — `call <lodash/trim>` or
`call <lodash/{trim,toNumber}>`, never `<lodash/trim.js>`: Jelly names the module
`lodash/trim` whether the app imports `lodash/trim` or `lodash/trim.js`, so a
`.js` subpath silently matches nothing. The schema rejects it, naming the fix (a
package whose name ends in `.js`, like `<chart.js>`, is fine).

Optional fields refine the **taint** pass (see below) and the inspect card:

| Field | Purpose |
|---|---|
| `description` | Full CVE/advisory prose, shown verbatim on the finding's inspect card. Informational only. |
| `sources` | Extra user-input origins (pin by `identifier`/`file`/`line`), on top of the built-in taxonomy. |
| `sinkAliases` | App-local wrapper methods that forward input to the API — e.g. `[{ method: GET, arg: 0, receiver: Api }]` for `Api(base).GET(url)`. Anchors an extra sink on the wrapper call. |
| `returnedSinks` | Hooks/factories whose RETURNED value is the vulnerable callable — e.g. `[{ factory: useNavigate, arg: 0 }]` for `const nav = useNavigate(); nav(input)`. The access-path match lands on `useNavigate()` (no argument), so the sink is anchored on the returned binding's calls instead. Generic across any `factory() → callable` pattern. |

`sinkAliases` and `returnedSinks` are over-approximation-safe: they only ever ADD
sinks, bridging indirection Jelly's access-path match can't express.

Don't hand-write from scratch — **scaffold** it from the lockfile + OSV, then
refine the `apiPattern`s:

```bash
npx tsx src/cli.ts gen-specs /path/to/app -o specs.yaml   # pre-fills id/CVE/package/versionRange
# edit specs.yaml: replace the coarse "import <pkg>" with the vulnerable function
```

`gen-specs` derives everything except the vulnerable function (out of scope to
auto-extract); it defaults each `apiPattern` to `import <pkg>` (a coarse "is this
package used" check; known HTTP clients get their request calls instead) that you
tighten to the specific API.

### Framework-mediated invocation

A React Native handler is never called from JavaScript — the runtime invokes it
across the JSI boundary:

```tsx
function handleInput(text) { _.template(text); }   // nothing calls this
<TextInput onChangeText={handleInput} />           // RN does, at runtime
```

Jelly's call graph therefore has no edge to `handleInput`, the reachability BFS
stops at the component, and the finding falls to `used-in-app`. Measured on a
minimal fixture, the entry→handler chain is broken at **three** points — the
module import, the `registerComponent` provider, and the JSX attribute — and
`--approx` bridges none of them.

`src/reachability/framework/` closes that gap with a **declarative registry** of
framework invocation semantics, scanned into synthetic call-graph edges. Adding a
framework (React DOM, Express, Redux, React Navigation…) is a data edit there, not
an engine change.

This is the control-flow counterpart of the taint **bridges**, which model data
flow: bridges answer *"how does a value keep flowing?"* over the value-flow graph;
framework models answer *"what invokes this function?"* over the call graph.

Three properties keep it sound:

- An entry asserts only what the framework's own contract guarantees — *if this
  construct is evaluated, the framework may invoke this callback*. That is the
  same standard as an ordinary call edge, which also may not execute at runtime.
- Synthetic edges only **add** reachability, so they can never manufacture a false
  `not-reachable`.
- **Nothing is inferred from a name.** Every entry cites its documented guarantee
  (a test enforces this); the JSX trigger fires only inside a JSX element, so a
  `{ onPress: fn }` config object is never mistaken for a rendered prop; and a
  handler that cannot be resolved to a definition yields no edge at all.

A path that crosses a modelled edge says so in the verdict reason, so a traced JS
call is never presented as equivalent to a framework-asserted one.

#### Frameworks modelled

**20 frameworks / 94 contracts**: React Native, Expo, React DOM, Formik, Redux,
React Navigation, react-hook-form, TanStack Query, Apollo, tRPC, Radix UI,
Firebase messaging, expo-notifications, react-native-camera,
react-native-vision-camera, React (`createElement`, the JSX runtime, `lazy`),
Next.js (`next/dynamic`, Server Functions, the function `middleware.*` / `proxy.*` exports and the
`instrumentation.*` hooks, which the Next server calls) and the browser's Web Workers (the start of a worker
script, the delivery of its messages) — plus `entry-module` (a route/entry file's default
export) and one model that is not about a framework at all (see *The app's own
components* below).

The React and Next.js contracts restore the renders a **micro-frontend** loses: a
component loaded with `next/dynamic` / `React.lazy`, and every render inside a
COMPILED package (`createElement` / `jsx` in its `dist/`). Jelly cannot see
either, because both go through `next` and `react`, which it does not analyse.
They reach into a package only when its files are in the analysis
(`--app-packages`).

A **workspace member** (a package of the same monorepo, linked into `node_modules`) is the app's own
code and is followed without being named. A project that is itself a member (`packages/web`) is analysed
with the workspace root as Jelly's base directory, so the hoisted `node_modules` and the sibling members
are in view.

React DOM contributes fifteen documented handlers on built-in elements —
`onClick`, `onChange`, `onInput`, `onSubmit`, `onKeyDown`, `onKeyUp`, `onFocus`,
`onBlur`, the pointer/mouse events `onPointerDown`, `onPointerEnter`,
`onPointerLeave`, `onMouseDown`, `onMouseEnter`, `onWheel`, and `onLoad` — and
Formik contributes `onSubmit` and `validate`.

React DOM is where the *"never infer from a name"* rule needed teeth. Each of
those entries is pinned to an **intrinsic** element: a lowercase JSX tag, which is
React's own rule for "a built-in element I render and wire up". On a capitalized
type the identical attribute is just a prop the component is free to ignore, so
`<button onClick={h}>` earns an edge and `<MyComponent onClick={h}>` does not —
the exact case in the brief. Formik pins to the `<Formik>` component by name.

That is also why one attribute can hold two models: `onSubmit` is React DOM's
guarantee on `<form>` and Formik's on `<Formik>`. The element decides which
applies, so the evidence always names the framework that actually invokes the
handler. A test rejects two models for one attribute whose constraints do not
differ, since the second could never be reached.

Everything beyond a JSX attribute is pinned by **provenance** — the mechanism
those APIs demand. `store.subscribe(fn)` is
a Redux contract only if `store` really is a Redux store — matching the method
name alone would equally accept an RxJS observable or an EventEmitter, which is
the "infer from the name" mistake one level up from the callback. So the
receiver is traced through the file's own imports to either an imported binding
of the package or the result of one of its factories (`configureStore`,
`createStore`, `useNavigation`, `useForm`), following **one hop through a
relative import** because the usual Redux idiom builds the store in its own
module and imports it everywhere else.

A receiver whose origin cannot be established yields **no edge** — most notably
React Navigation's `navigation` when it arrives as a screen prop, the dominant
idiom. That is the deliberate trade: a dropped edge leaves the finding at
`used-in-app`, already inside the confirmed cut, while a guessed one would put a
framework's name on a call it never makes.

Across the corpus this pinning rejected **all 54 `.subscribe(` call sites**
(6 in rn_field, 48 in mattermost) — every one an RxJS stream, none a Redux store —
while adding 2 React Navigation edges. Redux and react-hook-form score zero here
because the corpus barely uses them, not because the pin failed.

#### Options objects, chains and gating

Modern libraries hand the whole contract over as **one config object**, which no
positional rule can see. `{ kind: 'call-arg-prop' }` reads a named property of
the options argument, covering `{ queryFn }`, `{ queryFn: fn }` and
`{ queryFn() {} }`. Measured, this is where the volume is: TanStack Query alone
accounts for ~600 sites in the corpus, an order of magnitude more than every
positional server-framework registration combined.

Precision detail worth stating: `onSuccess`/`onError`/`onSettled` are modelled on
**`useMutation` only**. TanStack removed them from `useQuery` in v5, so modelling
them there would assert a guarantee the library withdrew.

tRPC needed one more step. `trpc.organisation.member.invite.accept.useMutation({…})`
is a *generated router chain* whose segments exist only in the types, so the
proof is what the chain's **root** is — and since the client is usually defined in
an internal workspace package, the resolver also matches a bare specifier's tail
against the closure and the surrounding repository.

Finally, a model only fires when its framework is a **declared dependency**. That
came from a measured defect: a Next.js app with zero React Native produced 59
edges citing React Native's documentation, because `onValueChange` is also a Radix
Select prop. The edges may have been real; the justification was not.

Still **unmodelled**: Express, Fastify, Koa and hapi. They are close to absent
from the measured corpus, and a plain Express server has no mount call, so entry
detection reaches its server file only through the fallbacks — a conventional
root file, then the `package.json` `main` field or the file the `start` script
runs.

Some attributes need a stronger pin than "built-in vs component". Instrumenting
a real app showed `onBlur` and `onFocus` appearing both on `<TextInput>` — React
Native's own component, documented — and on the app's `<InputTextField>` and
`<FilledTextField>` wrappers, which guarantee nothing. Modelling the attribute
alone would have covered both.

So an element constraint can also require **provenance**: the element's
identifier must itself be an imported binding of the named package. `<TextInput
onBlur={h}>` earns an edge when `TextInput` really came from `react-native`; the
app's own wrapper does not. Those wrappers are not abandoned — they belong to the
structural prop-forwarding proof, which reads the component rather than trusting
its prop names.

React Native's original entries (`onPress`, `onChangeText`, …) stay deliberately
unpinned: their broad behaviour is measured and shipped, and RN wrappers do
conventionally forward the prop down to a real `Pressable`/`TextInput` — rn_field's
`used-in-app` 24 → 0 depends on it. New entries adopt the stricter standard;
tightening the old ones is a separate change that needs its own measurement.

#### The app's own components

The largest gap a corpus measurement found was not a missing framework — it was
handlers passed to the app's *own* components: **209 sites in a single real app**.
`<MyButton onTap={h} />` guarantees nothing, and no registry could ever list
`onTap`, because the name is the author's invention.

But the component is in the analyzed source, so the question can be answered by
**reading it** instead of guessing. An edge is emitted only on structural proof:

- the component **calls** the prop — `onTap()`, `props.onTap()`; or
- it **forwards** the prop to an attribute that is already modelled —
  `<TextInput onChangeText={onTextChange}>`, where React Native's documented
  guarantee takes over; or
- it forwards to another local component whose prop is itself proved, up to a
  bounded depth (a cyclic forward terminates as *unproven*, never as *assume yes*).

A prop merely stored in an object, or handed to a component outside the analyzed
source, yields no edge. Measured: **43 of rn_field's 209 candidates proved (~21%)** —
the conservative direction, and `fixtures/rn-local-component-prop` pins the
resulting `used-in-app` → `reachable` promotion with `confirmed` unchanged.

This is the one mechanism that needs no metadata at all, and it benefits every
framework at once.

#### Trigger kinds

The registry has six for frameworks, and two for web workers (described under
*Web workers* below): a **JSX attribute** (`onPress`), a
**registration call** (`AppRegistry.registerComponent`), a **property of an
options object** handed to a call (`useQuery({ queryFn })`), a call to one
specific **imported function** (`next/dynamic`, `createElement`), the structural
**app-component prop** (above), and the **entry file's default export**. The last
fires both on file-system **route** files (Next.js,
Remix, SvelteKit and Nuxt all render a route module's default export — 22 such
edges on a real Next.js app) and on the **Expo managed workflow**, where the app
registers nothing itself — `package.json` `main` points at
`node_modules/expo/AppEntry.js`, which is literally
`import App from '../../App'; registerRootComponent(App)`. That file sits outside
the app closure, so entry detection lands on the component file instead and the
root component ends up with no caller — orphaning every handler edge beneath it.
On a real Expo app all 45 resolved handler edges bought *zero* reachability until
the root was connected.

Measured across four real React Native apps and one web app:

| app | framework edges | `used-in-app` | confirmed |
| --- | --- | --- | --- |
| react_native_vuln | 10 | **1 → 0** | 28, unchanged |
| rn_field | 328 | **24 → 0** | 0, unchanged |
| convene (Expo) | 46 | no change | unchanged |
| mattermost-mobile | 18 | no change | unchanged |
| gocart (Next.js) | **0 → 86** (react-dom 64, entry-module 22) | no findings to move | 0, unchanged |
| web_spa (React SPA) | **0 → 26** (react-dom) | already `reachable` | 1, unchanged |

The corpus was later tripled to measure the frameworks that had just been
modelled but were barely represented — cheap, because counting edges needs **no
`node_modules`**: the scan is source-only.

| app | files | edges | frameworks exercised |
| --- | --- | --- | --- |
| bluesky | 1422 | **1495** | react-native, TanStack, app-component, React Navigation |
| rocketchat-rn | 1110 | 545 | react-native, app-component, react-hook-form, React Navigation, expo |
| formbricks | 1896 | 454 | react-dom, app-component, react-hook-form, TanStack, **Radix** |
| documenso | 511 | 425 | entry-module, **tRPC**, react-hook-form, react-dom, app-component |
| rn_field | 689 | 386 | react-native, app-component, Formik, React Navigation, Firebase |

It paid for itself twice on the first run: it exposed the Radix misattribution
that motivated dependency gating, and it revealed that documenso resolved a
**2-file closure instead of 511** because it is a **React Router v7** app — the
successor of Remix, with the same `app/` routing but none of the `@remix-run`
packages. Now detected, and gated on the framework-mode signals so plain
`react-router-dom` inside an ordinary SPA is never mistaken for file-system
routing.

React DOM and Formik took the two web apps from *no control-flow modelling at
all* to 86 and 26 edges, and added 6 Formik edges on rn_field. Neither web app has a
finding sitting at `used-in-app`, so the corpus cannot show the promotion there —
`fixtures/web-formik-vulnerable-app` can, and does:

| | `frameworkModels: false` | `frameworkModels: true` |
| --- | --- | --- |
| verdict | `used-in-app` | **`reachable`** |
| confirmed | 1 | **1 — unchanged** |
| findings | 1 | 1 |

Every other web fixture's verdict is byte-identical. That invariant is the
precision claim, and an e2e test pins it: a model that *manufactured*
reachability would show up as a **new confirmation**, not as a better verdict.

Edges resolve at 100%, and the scan costs 0.9 s on a 689-file closure. On the two
apps whose shape fits, `used-in-app` goes to **zero** and the evidence becomes a
real chain (`index.js → App → context → AuthenticationContext`). It is inert on the
other two for diagnosable reasons: convene has 99.4% of its match sites *inside*
dependencies, where app-level handler edges cannot reach; mattermost has no matches
at all.

The confirmed count is unchanged everywhere — `isConfirmed` already accepted
`used-in-app`, so this buys verdict precision and evidence quality, not a different
exploitable set.

### When `--approx` cannot run

Approximate interpretation force-*executes* library code to resolve dynamic
requires and dispatch. On some apps it can't complete — Jelly crashes or runs out of
memory under it, or overruns the wall-clock backstop Marabou puts on the attempt.
The run then falls back to a plain static pass, which is **sound**
(approx only ever *adds* call-graph edges, so nothing is hidden) but has lower
recall on dynamic code.

That fallback is reported **explicitly**, on both surfaces: the CLI summary prints
`approx FAILED → fell back` plus an explanation, and the web shows an **"Approx
failed"** tag on the finding. Under per-package orchestration the flag is OR'd
across packages, so one package losing approx is never masked by the others.

This matters because the alternative is silence: `approx: false` on its own cannot
distinguish *"not requested"* from *"requested and crashed"*, and two runs of the
same app would look identical while having different recall.

**One known crash is handled** rather than tolerated. Approx substitutes a
universal Proxy for values it can't resolve; when that proxy reaches Node's module
resolver as the `parent`, Node reads a truthy non-string `filename`, slips past its
own guard and hits a native assertion — aborting the process outright, with no
catchable exception. Marabou injects a small guard
(`runtime/approx-guard.cjs`) that turns this into an ordinary
`MODULE_NOT_FOUND`, which approx already handles. It goes in via `NODE_OPTIONS`
because the abort happens in the *child processes* approx forks, which the analysis
process cannot reach any other way.

### Verdicts and the over-approximation contract

Per advisory, Marabou emits one of these, on a confidence ladder:

- **`reachable`** — a complete static call path from a configured entry point
  (auto-detected: RN `AppRegistry.register*` — `registerComponent`,
  `registerHeadlessTask`, … — or Expo `registerRootComponent`; web
  `createRoot`/`hydrateRoot`/`render`/`hydrate` + meta-framework routes — each found by its usual
  spelling or through a binding of its module (`import { render } from 'react-dom'`, a renamed
  default, a destructured `require`, Preact, `AppRegistry` under an alias); else a conventional root file
  such as `index.js` or `src/main.tsx`, and as a last resort
  the `package.json` `main` field or the `scripts.start` file — override any with
  `--entry`) to the vulnerable call site was traced. Proven; the report includes
  an entry→call-site evidence path, each hop showing **where it calls the next
  one** (not the enclosing function's declaration, which for module-level code is
  line 1 — the file's licence header). Where several call sites in a frame reach
  the next hop, the count is shown: the trace proves the edge exists, not which
  site carried it. (The non-zero CI exit code fires on the
  **confirmed-exploitable** cut below — a `reachable` finding enters it only once
  taint shows user input reaches the sink, not on `reachable` alone.)
- **`used-in-app`** — the vulnerable API is called from the **application's own
  source**, but no path from the entry could be traced. This is the React Native
  blind spot: the framework invokes the code (an `onPress` handler, a component
  render) which static analysis cannot follow, so the enclosing function has no
  traced caller. The code ships in the bundle and runs when the framework calls
  it — high-confidence usage, inferred (not proven) reachability. The report
  shows the call site. Because it rests on a real match, `used-in-app` is **not**
  weakened by the default app-source-only ANALYSIS scope reduction (a different
  setting from `--taint-scope`).
- **`unknown`** — anything ambiguous: dynamic dispatch / dynamic `require` /
  `eval` / the JS↔native (JSI) boundary, **or** the package is loaded but the
  pattern did not match (usage may be dynamic/aliased, or the spec is
  incomplete). Never silently "safe". Every `unknown` carries a **categorized
  cause and a next step** so the word is actionable — one of `no-entry-points`,
  `called-in-dependency`, `dynamic-load-possible`, `loaded-no-match`,
  `reduced-scope`, `framework-internal` — printed as `why unknown` / `next step`
  lines under the finding (and shown as the badge + a per-cause filter on the web).
- **`not-reachable`** — the vulnerable API is used only in **dependency** code
  not reachable from the entries (or the package is never loaded), *and* the
  analysis saw no dynamic language features that could hide a path. Under the
  reduced scopes the surfaces run, a Jelly-derived `not-reachable` collapses to
  `unknown`; the verdict then comes from one of two static proofs decided without
  Jelly — the **load-closure proof** (the package provably cannot load) or the
  **API-absence proof** (the package loads, but the vulnerable member's name is
  spelled nowhere in the files the app can load, see below) — or from a
  **dev-only** package.

**API-absence proof.** A package that *is* loaded used to stop at `unknown`
(`loaded-no-match`) when Jelly saw no call of the vulnerable API, because a
missing match in an unsound call graph proves nothing. But a method is invoked by
*name*, and the name must be spelled in code that can run. While the load closure
walks every file the app can statically load (a superset of what runs), it also
notes where each spec's terminal member (`rename` for `call <joi>**.rename`) is
spelled — as a property access, an object or destructuring key, an import or
export specifier, or a string literal that could become a key. If the closure is
bounded and the name appears in none of the files that could call it, nothing
can: `not-reachable`, with the names and the file count on the finding
(`apiAbsenceProof`). Which files could call it depends on where the member hangs:
a member reached straight off the module path (`<node-forge>.tls.createConnection`)
is reachable only through a binding of the module, so it is checked in the app's
own files and in the files that import the package; a member reached through a
call result or a wildcard (`<joi>.object().rename`, `<joi>**.rename`) sits on a
value that can flow anywhere — a schema handed to a plugin — so it is checked in
every loadable file. Blockers keep it `unknown` and are named in the reason so the
reader can check them: the name spelled in the app, in a file that imports the
package, or (for a call-result member) in another package
(`` `email` is spelled in react-dom (…) ``), or a computed-name method call
(`obj[k]()`) / `eval` in a file that imports the package. Both scopings exist for
the same reason — counting react-dom's element tags or `obj[k]()` across all of
`node_modules` blocked the proof on nearly every real app (78 corpus findings were
held `unknown` by a name spelled only in react-dom's bundle). A pattern that does
not end in a member name is handled by the binding-absence proof below when it
names a module, and is otherwise (a call result, `**`, `import`) not applicable.

**Binding-absence proof.** A pattern that names a module rather than a member —
`call <axios>` (the module invoked), `call <lodash/template>` (a subpath module),
`call <lodash/{trim,toNumber}>` (one per alternative), `component <next/script>`
(the module rendered), `component <react-router/dom>.HydratedRouter` (one export
rendered) — has no name to look for, so the probe follows every BINDING of the
module instead: static imports (default, namespace, named, `{ default as x }`),
`import x = require()`, `require()`/`import()` wherever they sit (`require('x')()`,
`(await import('x')).default()`, `import('x').then(m => …)`), interop wrappers
(`__importDefault(require('x')).default`, `(0, x.default)(…)`), `const` aliases and
literal destructuring. Each use is classified: the module itself invoked
(`m()`, `m.default()`, `new m()`, `m.call/apply/bind`, a tagged template), rendered
(`<M/>`, `<M.default/>`), one member taken (`m.get()`, `<M.Link/>`,
`import { Link }`), or used as a plain value — an argument, an assignment to a
container, an export, a computed index — which blocks, because the value can then
be invoked out of sight. Only files outside the package count, in the app and in
the package's importers. Also blocking: a re-export of the package by a file
outside it, a bundler runtime (`__webpack_require__`, esbuild's `__commonJS`/
`__toESM`, a UMD/AMD wrapper, `System.register`, parcel) in a file importing it,
an `exports` map in the package's manifest for a subpath pattern (another
specifier may name the same module), and the API-absence blockers (computed
dispatch, `eval`, an unparsable importer). A bare `<pkg>` pattern counts every
specifier of the package (`axios/dist/node/axios.cjs` may be the same function);
a subpath pattern counts its own module, normalised (`lodash/template.js`,
`lodash/template/index` → `lodash/template`; `lodash.template` and
`lodash/fp/template` are other modules). A not-reachable from this proof carries
`provedBy: 'binding-absence'` and lists the bindings it checked in
`apiAbsenceProof.bindings` and in the reason. Specs mixing member and module
patterns need both proofs to hold. Advisories whose vulnerable member is also the package's
everyday API (`validate`, `message`) stay `unknown`, which is correct.

**Ambiguity gate.** A `not-reachable` verdict is downgraded to `unknown` whenever
the analysis saw a dynamic construct that could hide the path. The gate counts
**dynamic module-load sites that could reach an external package**
(`classifyDynamicLoadSites`, over the located unsupported-feature warnings) — not
warnings in bulk, and not calls with zero resolved callees.

Both exclusions are deliberate. `not-reachable` is a claim about a **package**, so
the only thing that can falsify it is a load Marabou did not see — a dynamic
`require`/`import` that could pull the package in. The bulk of Jelly's warnings are
dynamic *property/method* access, which cannot pull in a package; and zero-callee
calls are dominated by benign native leaves (`String`, `Object.assign`,
`JSON.parse`) that cannot hide a path into a vulnerable JS function. Gating on
either would make `not-reachable` practically unreachable, so the tool would never
say anything useful.

If **no** entry function is found at all, ambiguity is forced to maximum and every
verdict degrades to `unknown` — with no root there is no honest claim to make.

> ⚠ `not-reachable` rests on Jelly's intentionally *unsound* call graph: it is a
> best-effort noise reducer, not a soundness guarantee. The residual risk is
> disclosed via the report's `reason` and the Jelly diagnostics counts.

### The static load closure: what it reads and what it assumes

The load-closure proof is only as good as the closure. This section says what the walk follows,
when it calls itself *bounded*, and which `not-reachable` verdicts rest on an assumption about how
the app runs. The reasoning behind the browser-bundle rules (with the bundler documentation it
cites) is kept in a design note, `DESIGN-option-C.md`, outside the repository; what follows is its
summary.

**What every scan follows.** Static `import`/`require`/`export … from`, TypeScript
`import x = require()`, literal `import()` and conditional requests (`require(a ? 'x' : 'y')`),
AMD `require(['a','b'])` with literal names, `new X(new URL('<literal>', import.meta.url))` for any
constructor (a relative literal *and* a package name, `'pkg/worker.js'`), literal
`serviceWorker.register` / `addModule` / `importScripts` / `System.import` targets, and explicit
bundler contexts (`require.context`, `import.meta.glob`, `import.meta.webpackContext` — narrowed by a
literal RegExp filter when there is one).

**Leaves — resolved, nothing to walk.** A Node builtin; a data or asset specifier (`.json`, `.css`,
images; `.node` is *not* a leaf); a package whose entry *is* a data file (JSON-only packages such
as `spdx-license-ids`); a specifier with only a `.d.ts` behind it (types-only packages such as
`csstype`) — decided only when no JavaScript resolved, so a package with a types-only `types` entry
*beside* a JS `main` is followed through its JS; a package absent from an installed `node_modules`.

**Resolution details that used to lose edges.**
- `exports` subpath patterns (`"./*.js"`) and every *condition* of an `exports` entry are followed.
- A package-private `#name` (the manifest's `imports` map) follows **every condition**, not only the
  one Node picks: a browser build takes the `browser` branch.
- A workspace member with no build output is resolved from its **source**: a deep import of
  `@ws/lib/dist/esm/x` falls back to `src/x` when `dist/` was never built.
- **The app's own aliases**: tsconfig `baseUrl`/`paths`, `babel-plugin-module-resolver`, static
  webpack and Vite `resolve.alias` / `resolve.modules`, and a readable
  `NormalModuleReplacementPlugin` (a string, or a function that only rewrites the request with a
  literal `replace`). A config that cannot be read whole — a computed alias, a resolver plugin
  (`resolve.plugins` in the literal, pushed or assigned onto it; a `resolveId` /
  `resolveDynamicImport` hook; `customResolver`), all read from the AST — is *incomplete*; nothing
  is concluded from a request it might have placed.

**The build's entries.** A build can produce several bundles and only one need mount the app. The
bundler config is read (as text, never executed) for its entries: webpack `entry` (a string, an
array, an object, descriptor objects with `import`), Vite `build.rollupOptions.input`,
`build.lib.entry` and the scripts of its HTML inputs (`index.html` by default: every `src`, quoted
or not, and the imports of an inline module script), Rollup `input`,
esbuild `entryPoints` and the files an `esbuild …` script names (not with `--platform=node`).
**A build driven through the bundler's API** — a Node file an npm script runs that loads `webpack`,
`vite`, `rollup`, `esbuild` (`node scripts/build.js`, the ejected CRA layout) — is read like a
config, and what it requires is followed; when such a file, or the file of a `build` script, loads
a module by a computed name, neither the aliases nor the entries are known.
**Every build config the scripts use is considered** — each `--config` a script names plus the
conventional file names; a config only a dev script names is dropped when another script names one.
Web entry detection adds the declared entries to the mount files it finds. With an explicit
`--entry` that leaves a declared entry out, the scan warns, names it, and still follows its imports:
what a shipped bundle loads is *loaded*, never `not-reachable` (its code is not analysed for
reachability).

**Bounded or not.** The closure is *unbounded* — and proves nothing — when it holds an unresolved
import or a load it cannot read: `require(x)`, `import(x)`, a spread, an unreadable context, a
worker started from an unknown URL (the package is walked whole instead). Three rules narrow that,
and all three apply only where nothing but a browser can run the code.

**The browser-only test** (per run; all must hold):
1. the platform is `web`, and no `--runtime-scripts` are declared;
2. no dependency that runs code in Node (`express`, `koa`, `fastify`, `next`, `@remix-run/*`,
   `@sveltejs/kit`, `nuxt`, `electron`, `ws`, …), and the project is not a Next / Remix / SvelteKit /
   Nuxt app;
3. no npm script that runs code in Node. Each script is split into commands and each command is
   judged by its **head**, never by a word somewhere in it: a file run in Node (`node serve.js`,
   `tsx src/server.ts`), or anything that is not clearly a browser build — a process manager, a
   watcher, `concurrently`, a shell script, a command this reader does not know — fails the test.
   Only scripts whose *name* says tooling (lifecycle hooks, `build`, `test`, `lint`, …) are not
   judged;
4. a bundler is declared or configured;
5. an app file mounts into a DOM (`createRoot`, `hydrateRoot`, `ReactDOM.render`, …);
6. no app file imports a Node-only module (`fs`, `http`, `node:*`, `react-dom/server.node`, …).

Two things do **not** count as a Node import: an import the compiler erases (`import type`, or a
name used only in type positions — unless `verbatimModuleSyntax`, `preserveValueImports`,
`importsNotUsedAsValues: preserve|error` or Babel's `onlyRemoveTypeImports` keeps it), and the plain
`react-dom/server` entry, which also renders strings in a browser. A hand-rolled SSR app (Express +
`react-dom/server` with a client bundle) fails on condition 2, and on 3 or 6 when Express is absent.

**Rule 1 — pattern imports.** `import(\`./locales/${x}.json\`)` can only name data: nothing to walk,
on any platform. `import(\`./panels/${id}/module\`)` walks the directory its literal prefix names —
the bundler's context module — instead of the whole package, **in a browser-only scan**. Where Node
may run the file the variable can hold `../`, so the package walk stays.

**Rule 2 — option C: dynamic requests in a bundle.** In a browser-only scan built by **webpack 5,
Rollup, Vite ≤ 7 or esbuild** (wrappers such as `react-scripts` qualify through the installed
webpack 5), a dynamic `require`/`import()` reaches only what the bundler built in: nothing for a
request with no literal part, the directory a literal head names for a pattern
(`'pkg/locale/' + x`). Guards — any one keeps today's rule (unbounded): the bundler config or its
entries cannot be read whole (**a computed entry turns option C off**); the config sets an option
that includes modules for an unreadable request (`exprContext*`, `unknownContext*`,
`wrappedContext*`, `ContextReplacementPlugin`, `dynamicRequireTargets`, `ignoreDynamicRequires`,
Module Federation); a global-`require` loader (`requirejs`, …) beside esbuild/Vite; a spread.
**Parcel, Vite 8, webpack ≠ 5, Rspack and patterns with no complete package name
(`\`@scope/${x}\``, `'plugin-' + x`) keep today's rule.** Packages the bundler config names by
string are counted as loaded.

**Rule 3 — served files: run-time loaders.** A loader that resolves its target when the page runs —
AMD `require([x])` with a non-literal list, `new Worker(x)`, `serviceWorker.register(x)`,
`importScripts(x)`, SystemJS, a blob-URL worker wrapper — fetches a URL. In a browser-only scan that
URL is a chunk the bundler emitted (already in the closure), a file the build **copies** into its
output, or an external URL. So it adds nothing, provided the copy rules were read:
`CopyWebpackPlugin` patterns, Vite `publicDir` (default `public/`) and static-copy targets, Rollup /
esbuild copy plugins, the `public/` of a CRA / Vue CLI app, any `node_modules/…` path an npm script
spells, plus the directories declared with `--served-dir` (see the limits below). **A copied package counts as
loaded** and its copied files are followed — on every web scan. **A copy config that cannot be read
keeps the closure unbounded**, with the reason in the `unknown` verdict. **An external URL** handed
to a loader is recorded and reported, and bounds nothing.

**The call graph and the taint pass work from the closure's files.** The closure reaches files that
Jelly, which resolves like Node and follows only literal `import`/`require`, does not: a file
behind one of the app's aliases, the `browser` branch of an `exports` / `#imports` map, the source of
an unbuilt workspace member (`@ws/lib/dist/esm/x` → `src/x`), the files a pattern `import()` can
name, a worker script named by URL, a copied or served file. Each run hands them over:
- **the files** — what a directory walk reached (a pattern `import()`, a bundler context) is
  analysed; scripts the page starts on their own (worker URLs, copied files, served files) are
  analysed **and are roots** of the call graph;
- **the resolutions** — a map of every request the closure resolved in a way Node would not, and of
  every pattern `import()` / `require()` site with the files it can name, passed to the Jelly fork
  (`--resolution-map`) and to the taint pass's own solve. Jelly **adds** these targets to its own
  resolution, so both builds of a dual package are analysed when the package is in scope.

So a real flow through an unbuilt workspace, an aliased module or a `browser` build can be traced
and confirmed; the "build the workspace" hint stays in the log as information. It only adds files,
edges and roots — `not-reachable` still never comes from the call graph. Two bounds, both on what
the call graph is told and neither on the closure itself: where Node may run a pattern
`import()`, the files outside its prefix directory are those ending in the pattern's fixed file
name (`…/index.js`), and a pattern with no fixed name gets none; more than 200 copied or served
files inside `node_modules` are not handed over (logged). `--no-closure-alignment` turns the
whole thing off.

A build that only the `react-server` export condition selects (`react`, `react-dom`,
`react-router` each publish one) is handed over only where the project can select that condition:
it depends on a framework or package that builds server components (Next.js, Waku, Gatsby,
`react-server-dom-*`, an RSC bundler plugin, …), an npm script or a bundler config names the
condition, or the bundler config could not be read whole. Elsewhere it stays in the closure — a
package only that build imports still counts as loaded — and is left out of the call graph, where
it only doubled the work on its package.

**Web workers.** `new Worker(new URL('./w.js', import.meta.url))` gets a call edge from the
function holding it to the worker script's top level, and `self.onmessage = fn` in a started
script gets one to `fn` — the two steps the browser performs. A blob-URL **wrapper class**
(`new CorsWorker(new URL('./w.js', import.meta.url))`, including one that `extends Worker` and
calls `super(blobUrl)`) gets the same start edge when every use of the class passes such a literal
URL — the check the closure already makes; a wrapper that fails it gets none. The message itself
is a taint source of its own (`worker message event`): what the page passes to `postMessage` is
not yet followed into `event.data`.

**Limits — read these before trusting a `not-reachable`.**
- **A separate backend may serve directories beyond the build output.** Grafana's Go server serves
  `public/` itself, including `public/vendor`. The scan cannot see that from the JavaScript project;
  **declare such directories with `--served-dir <path>`** (project-relative, repeatable;
  "Served directories" in the project's settings on the web, `projects.served_dirs`). Files there
  are followed like copied files: a package they import counts as loaded, and so does a package
  a script or page there names by a `node_modules/<pkg>/…` path (the named file is followed too).
  Without the setting the directory is not read. A directory outside the project is refused on
  the web.
- **Code fetched from a CDN is outside the lockfile and is not analysed.** No verdict covers it.
- **Copies made outside the project's config** (a Dockerfile, a CI step) are not read.
- **An inlined copy** of a package inside another package's bundle is that other package's code.
- **Every `not-reachable` that depends on these rules says so**: its reason states the browser-only
  assumption, how many dynamic loads and run-time loaders were held to the bundle and the served
  files, and any external URL. When a rule did *not* apply, the `unknown` reason says why.

### Data flow (taint): does user input *reach* the vulnerable argument?

`reachable` answers *"is the vulnerable API called from an entry point?"*. The
**taint** pass (on by default; `--no-taint` to skip) answers the sharper
exploitability question: *"can user-controlled input actually reach the vulnerable
call's argument?"* — e.g. an `axios.get(url)` where `url` is a constant is far
less interesting than one where `url` comes from a `TextInput`.

```bash
marabou reachability ./app --specs specs.yaml --summary
```

It runs a **second** value-flow analysis (at the `auto` depth by default, which descends into dependency code; `--taint-scope app-only` opts down) and does a source→sink search
([`src/reachability/taint/`](src/reachability/taint)). The value-flow graph is built
by one of **four backends**, and the SCOPE selects them rather than the user:
**`inhouse`** — a lightweight Babel def-use engine (~53× faster), the default
under an app-only scope and usable nowhere else; **`jelly`** — Jelly's solver run in-process, for any deeper
scope; **`dataflow`** — no solve at all, the graph rebuilt from a value-flow
artifact Jelly serialized with `--dataflow-json` (the default placement, and what
the web uses); **`fused`** — library/test only, reusing a live in-process fixpoint.
`--taint-backend` / `MARABOU_TAINT_BACKEND` is read only on the app-only branch.
The call graph is always Jelly. Either way:

- **Sinks** are the vulnerable call sites' **arguments** (in app code, or inside a
  dependency when the scope descends into it — see the depth note below). A spec can add
  more via `sinkAliases` (app wrapper methods) and `returnedSinks` (a callable a
  hook/factory returns, e.g. `useNavigate()`).
- **Sources** come from a **platform-selected taxonomy** (auto-detected):
  - **React Native** — `TextInput` `onChangeText` (wired to a `useState` setter
    *or* an inline handler), `route.params` (react-navigation),
    `AsyncStorage`/`Linking`/`Clipboard`, deep-link & push callbacks.
  - **Web** — DOM input events (`onChange` → `event.target.value`),
    `location`/`document.cookie`/`history`/`URL`, router hooks
    (`useSearchParams`, Next's `useRouter().query`), and server-side HTTP request
    reads (`req.query`/`.body`, `request.nextUrl.searchParams`, Remix
    `loader`/`action` params, Express/Koa/Fastify handlers, `'use server'` actions,
    `req.pipe(…)` request streams, properties a middleware sets on `req`, and
    WebSocket/stream `.on('message'|'data')` payloads). Values derived from them
    are followed through destructuring (incl. nested), array callbacks
    (`.map`/`.reduce`), `for…of`/`for await…of`, local generators,
    `Array.from`/`Object.values` and `str.replace` callbacks.
  - Both are extendable per spec with a `sources:` field.
  - **Network responses** (`fetch().json()`, axios `.data`) count as sources by
    default on both surfaces; `--no-network-sources` turns them off. The CVEs that
    consume downloaded data (parsers, tar, form-data) are exactly this shape.
- Taint-transparent gaps in the value-flow graph are **bridged** (synthetic edges):
  native string/array methods (`x.trim().split(…)`), `JSON.parse`/`String`/`new URL`,
  string concatenation & template literals, spreads, React `useState` setters
  (`setX(v)` taints `x`), React props into a child component and callback props
  back up to the parent's state, `EventEmitter` `emit` → `on` by event name, and
  promise continuations. Bridged hops are labeled in the reported path.
- Sinks whose result is discarded (`_.set(obj, path, v);`), whose argument is a
  property read (`qs.parse(body.filter)`), that are invoked curried
  (`_.template(v)(data)`), or that a request stream is piped into
  (`req.pipe(tar.x())`) are all resolved.
- **Built-in DOM-XSS** (web): a source reaching `innerHTML`/`dangerouslySetInnerHTML`/
  `eval`/`document.write` is reported as a synthetic finding, no CVE'd package needed.
- **Web meta-frameworks**: source→sink pairing is runtime-scoped (a server request
  can't reach a client sink and vice-versa), dropping cross-runtime false flows.

Each finding gains a `taint` field with a status on the same
over-approximation contract — **it only ever raises confidence, never downgrades
a verdict**:

- **`reaches`** — a data-flow path connects a user-input source to the argument;
  the report prints the path (through higher-order wrappers, closures, etc.).
- **`no-path`** — sources exist but none reach the sink. **Not** a safety proof:
  the analysis is flow-insensitive, has no sanitizer model, and (with
  `--taint-scope app-only`) is app-only — see the depth note below.
- **`unknown`** — no source identified, the sink argument could not be resolved,
  or the pass failed. Never silently "safe".

#### Depth: app-only vs through dependencies

An app-only value-flow pass analyzes **only the app closure**. When the
vulnerable call sits **inside a dependency** (`app → wrapper-lib → _.template`),
such a pass structurally cannot connect user input to it — the finding stays
`used-in-app` and *not confirmed*, no matter how often the analysis is re-run.

**`auto` is the default**, and it is spec-driven: the package list is DERIVED from
the run's own findings — the vulnerable packages (from the specs, version-gated)
and the packages that **contain** the matched call sites (a single whole-app pass,
i.e. `--analyze-packages`, also adds the vulnerable packages' production dependency
paths). You never configure it. (`include-packages` is the
former name, kept as a deprecated alias; it read like `--analyze-packages`, where
you *do* supply a list, which is why it was renamed.)

`--taint-scope app-only` opts **down** to the app closure. That is much cheaper —
it is the only scope the fast in-house value-flow backend can serve — but it is
structurally blind to a vulnerable call inside a dependency. On the web the same
choice is a **"Fast data flow (app source only)"** checkbox, plus a per-finding
**"Trace data flow through dependencies"** button for anything the shallow pass
could not decide.

Measured cost of the deep default on two real apps: `react_native_vuln` 84s vs
88s app-only, `web_spa` 77s vs 87s — **identical verdicts and
confirmed counts** in both. Both have small derived scopes, though; an app with
many vulnerable packages may cost more, and the deep scope always forces the
Jelly backend and needs `node_modules`.

Depth only ever *adds* a `reaches`, so it never produces a false "safe" — the risk
is time and memory, not correctness. Every finding records the depth it was
produced at, and the UI flags the shallow case with an **`app-only taint`** tag:
a `no-path` from a shallow pass is *not* evidence of safety, because a vulnerable
call inside a dependency was never in scope. (The tag marks the shallow pass, not
the deep one — deep is the default, so a "deep" badge would appear on nearly
every finding and say nothing.)

#### Choosing the backend

The in-house engine is app-only **by construction** — a Babel def-use graph over
your source, which cannot follow flow into dependency code. So `--taint-backend
inhouse` serves `--taint-scope app-only` and nothing else.

Because `auto` is the default scope, asking for the in-house engine on its own is
a contradiction, and Marabou **fails with an error** rather than silently giving
you the other engine:

```
$ marabou reachability ./app --specs examples --taint-backend inhouse
error: The in-house value-flow engine cannot be used with taint scope "auto" (the default).
…
Pick one:
  • drop the backend choice     — the deep scope runs on the Jelly engine
  • add --taint-scope app-only  — keeps the fast in-house engine, but then a
                                  vulnerable call INSIDE a dependency can never be confirmed
```

It errors *before* any analysis runs, and it names both ways out plus what opting
down costs. This is deliberate: a flag that quietly does nothing is worse than one
that refuses — you must never be unsure which engine produced a result.

#### Placement: where the value-flow pass runs (`--taint-strategy`)

Depth is *how far* the pass looks; placement is *where it runs* — and, for the
default, **which process holds the fixpoint**. Two options, producing the same
findings on every application measured:

| Strategy | Flag | How |
|---|---|---|
| **per-package** (default) | *(none)* | each package runs its own pass inside its own fork, fed by that fork's own pass 1 — **the same arrangement the web uses**, so the two surfaces give the same taint results by construction. Costs more (every package's pass 1 exports its value flow). The merged report's `analysisReduced` is the OR over every package it analysed (a web analysis is one package), so a CLI run reads reduced whenever any of its packages did. |
| shared (experimental) | `--taint-strategy shared` | one pass over all packages' targets, its graph **read from a value-flow artifact** that one extra Jelly subprocess serialized — no fixpoint in this process. Known gaps, measured on the corpus (2026-12-02): a source the union-scope artifact cannot anchor reads `unknown` instead of `no-path` (follow-redirects CVE-2026-40895), and dependency-internal sinks can be missing from the sink list (joi CVE-2026-48038: 1 of 4). Falls back to solving in-process if that export fails |

`shared-dataflow` was a third name for the default and is now deprecated: it is accepted, warns,
and means `shared`. The value-flow artifact stopped being a strategy — it is used whenever the
scope allows it.

One value-flow build can serve every package, which is why a *shared* pass is the
shape. What changed is where its graph comes from.

**The second pass was never a recomputation — it was a rebuild of something that
was never handed over.** Jelly computes the value flow while building the call
graph, but it lived in the solver's memory and died with the subprocess. Marabou's
Jelly fork adds `--dataflow-json`, which serializes it; the default placement runs
one extra Jelly at the union scope purely to produce that file, and the taint pass
rebuilds the graph from it (a load and a parse instead of an Andersen fixpoint).

The solve is **relocated, not saved** — so this is not a speed change. Measured on
six applications, wall time moves within noise (worst case +12%) and findings are
identical in every one. What it buys is that the fixpoint no longer shares a heap
with the process that must survive: the orchestrator's peak drops **2.45 → 1.31 GB**
on a 1009-package React Native app, and **2.80 → 2.40 GB** on a 1248-package
Next.js one.

**It is not a free win, and the exception is documented rather than hidden.** The
artifact trades a fixpoint for a JSON document plus the ASTs of every file it
references. On an application where the solve was *not* the expensive term — a
Remix app with a large file set and few findings — the peak went the other way,
**1.33 → 2.22 GB**. The default survives that because the regression landed at low
pressure and created no new worst case, while the three highest-peak applications
all improved. If your run is memory-bound and behaves differently, note that no
flag turns the artifact off on its own any more: it is skipped only under
`--taint-scope app-only` or `full`, and a failed export falls back to the in-process
solve by itself.

`per-package` pays the value-flow export once per package instead of once per run,
costing more with no findings to show for it — the shared pass already has the
isolation it was meant to add.

Two placements were **retired** after measurement: `fused` (Jelly in-process, one
fixpoint feeding call graph, matches and flow) bought no additional exploitable
finding on five real applications, was much slower on large closures and gave up
the subprocess boundary's safety — its heap is reclaimed on exit, a native
`--approx` abort is absorbed and retried instead of killing the worker, a crash
cannot poison the run, and the worker's stdout cannot corrupt the report. A
per-package artifact variant lost for a simpler reason: it paid the serialization
round trip once per *package* (16× on one app) instead of once per run — the
same cost today's `per-package` placement carries — accepted since 2026-12-03, when per-package became the default for agreeing with the web by construction.

**The web platform does not use this flag at all.** One analysis job there is one
package, so its forked worker consumes **pass 1's own artifact** — no second solve
of any kind. That halves the worker's peak on some apps (2.45 → 1.04 GB) and
raises it on others (2.78 → 3.77 GB), with identical findings either way; the
`MARABOU_MAX_OLD_SPACE_MB` cap is what keeps the latter safe, and the server now
applies it however it was started — the CLI and both server entry points adopt one
shared policy, so the caps, the auto-sized concurrency and the memory watchdog are
the same wherever a scan is launched from.

If a run ends up **pinned at that cap** rather than exceeding it, Marabou stops it
and says so: a process sitting at its heap ceiling is collecting garbage, not making
progress, and it used to be reported as a plain `timeout` (raise the time budget) or
as "exited without a result" (no diagnosis at all). It is now `heap-pressure`,
carrying the peak RSS and how long the plateau lasted, with memory remedies. The
watchdog only arms when a cap is configured, trips at 1.15× it, and requires a
continuous 90-second plateau — `MARABOU_HEAP_PRESSURE=off` disables it (see
`SETUP.md`).

### Framework exposure: is the vulnerable feature enabled here?

Most `next` advisories are triggered by the framework handling a request, not by
a call the app makes, so they read `unknown` (framework-internal) or `reachable`
by mere presence. For those the useful question is whether the **feature** the
advisory needs is enabled in this project. A spec can declare it:

```yaml
exposure:
  all: [image-optimizer, remote-images]   # every one must be on
  any: [server-actions, use-cache]        # optional: at least one
  host: [self-hosted]                     # only the deployment knows; never decided from code
```

**Version-dependent facts live in the spec, not in the detector.** Whether a config
switch or a default applies depends on the installed release, and that knowledge
belongs with the advisory. `exposure.when` states it, per feature, as conditions
tried in order (`versions` is a semver range over the installed version):

```yaml
exposure:
  all: [image-optimizer]
  when:
    image-optimizer:
      - versions: "<13.1.0-0"
        facts: { unoptimized-disables-optimizer: false, export-disables-optimizer: false }
      - versions: ">=13.1.0 <13.2.4-0"
        facts: { unoptimized-disables-optimizer: true, export-disables-optimizer: false }
      - versions: ">=13.2.4"
        facts: { unoptimized-disables-optimizer: true, export-disables-optimizer: true }
        note: "the output:export gate appears at v13.2.4 packages/next/src/server/next-server.ts:395"
```

The fact names are a fixed vocabulary (`analysis/exposure-version-facts.ts`),
validated by the spec schema on the CLI and on web uploads alike:
`image-optimizer` → `unoptimized-disables-optimizer`, `export-disables-optimizer`
(booleans); `unpinned-host` → `start-pins-host` (boolean); `webpack-build` /
`turbopack-build` → `default-bundler` (`webpack` | `turbopack`). A detector never
compares a version (a test fails if one does). **Conservative fallback:** a
version-dependent feature with no `when`, or an installed version no condition
covers (a pre-release left out on purpose, a release line the data does not
state), reads **unknown** — never not-exposed.

Each feature has a detector (`analysis/next-exposure.ts`) that reads the project's
files and a **statically parsed** `next.config.{js,mjs,cjs,ts,mts}` — never
executed — and answers:

- **exposed**, with the evidence (file, line, config key);
- **not-exposed**, with the evidence of absence — claimed only when the source
  scan was complete and the config key is a literal;
- **unknown** — a config exported as a function, a value read from the
  environment, a spread, an incomplete scan, several Next apps under one root, a
  file that does not parse, or a condition the detector does not compute. Never a
  default. **A construct is read from the AST, and what the file does not decide is
  unknown**: a middleware or an Edge route that imports anything other than Next,
  React, a builtin or an asset may issue the redirect or set the cookie there
  (`middleware-redirect`, `edge-cookies`); a route handler that returns what an
  imported function returns may be forwarding a fetch (`route-forwards-fetch`);
  server code that imports a third-party package, or a non-client module outside
  `app/` that sends a body, may be the server-side fetch (`server-fetch-with-body`
  — which therefore reads unknown for most apps: dependencies are not inspected).

`all` is not-exposed as soon as one feature is; exposed when all are; otherwise
unknown. The finding gains an `exposure` field (outcome, per-feature evidence,
host conditions, one-sentence reason) and the report an `exposure` summary; **the
verdict, the confirmed cut and exit codes do not change**. The CLI prints the
outcome under each finding and a summary line; the web shows a chip on the list
and the evidence on the finding page.

On the web list, **not-exposed findings are sorted below the others by default**, with a three-way switch
(shown last / only / hidden; API `?notExposed=only|hide`, `?sort=exposure`). It is a view: they stay in every
count and badge, and the confirmed cut does not look at exposure.

Deployment facts are declared, not inferred: `--deployment self-hosted|managed`
(default **self-hosted**, the conservative reading; a project setting on the web).
Only `managed` turns an advisory whose `host` lists `self-hosted` into
not-exposed. `--host-os windows|linux|macos` answers the one advisory that depends
on the host OS; undeclared, it reads unknown. One empirical note behind the image
detector: `/_next/image` is served by default even when the app never uses
`next/image`; `images.unoptimized: true` makes it answer 404 (checked with
`next start` on 16.1.6).

### npm-script contexts: what the build and dev scripts load

The verdicts above answer one question: can the **deployed app** reach the
vulnerable code. A package that only a `package.json` script runs — a CSS build,
a code generator, a dev server — reads `not-reachable` there (it is dev-only, or
the app never loads it), which is true for the runtime and says nothing about the
script. So every script is reported as its own **context**, beside the verdict
and never in it:

- **What a context is.** Each script's command is split on `&&`, `||`, `;`, `|`;
  `npm run x` / `yarn x` follow the named script (cycles cut); `cross-env` and
  `VAR=value` prefixes are skipped; shell no-ops (`rm`, `cp`, `echo`, …) are not
  contexts. `node|tsx|ts-node|babel-node <file>` is a **node-script** context
  rooted at the file; a `node_modules/.bin` command is a **bin** context rooted at
  the tool's bin file, and the packages its configs name by string (a PostCSS
  plugin, a Babel preset, a webpack loader — the same config scan the per-package
  scope uses, per tool) count as loaded by it. Anything else is **opaque**:
  `unknown`, never dropped. `start` is not a context: it is already an
  app-runtime entry.
- **The verdict per context (phase A, no call graph).** The static load closure
  from the context's entry: the package absent from a bounded closure →
  `not-reachable`; loaded → the API- and binding-absence proofs decide, else
  `unknown` naming the script and the file; unbounded → `unknown`. A bin context
  running the package's own command, or loading it from config, is `unknown`. A
  context never says `reachable`.
- **Where it shows.** `report.contexts` lists every context (entry, closure size,
  bounded or not); a finding whose app-runtime verdict is `not-reachable` or
  `unknown` carries `contexts` when some script does not prove the package
  unreachable. The CLI summary prints an **npm scripts** block whatever the
  confirmed cut hides (the advisories a script exposes are exactly the ones it
  hides); the web shows the contexts on the finding page, and the vulnerability
  list carries `scriptExposure`. Verdicts, the confirmed cut and exit codes are
  unchanged.
- **Production scripts.** A script that runs in production — a custom server
  started with `npm run serve` — is not a build step. `--runtime-scripts serve`
  (the project's **Runtime scripts** on the web) makes its entry an app-runtime
  entry point instead of a context. A node-script context that listens on a port,
  or that a `Dockerfile`/`Procfile`/compose file runs, is flagged as looking like a
  server, with that suggestion.
- **Phase B — `--scripts analyze` (opt-in; a project setting on the web).** For
  each script that LOADS a vulnerable package, a forked Jelly pass rooted at the
  script's entry, with the script's own inputs as taint sources: `cli:argv`
  (`process.argv`, parsed command lines), `env` (`process.env`), `fs:read`
  (`readFile*`, `createReadStream`, any `fs` import form) and `stdin`. A context
  can then read `reachable`, with the path from the script's entry and, when
  input reaches the vulnerable argument, the source kinds and a **trust note**
  saying who would have to control them (whoever invokes the script, the build
  environment, the files it reads). `used-in-app` inside a script stays `unknown`;
  `not-reachable` still comes only from the static proofs. A tool running the
  vulnerable package's **own** command (`next build` for a `next` advisory) is
  not analysed and says so (`notAnalysed: "the package's own command"`). A pass
  that dies makes that context `unknown` — never the run's failure. The approx
  budget for script passes is short by default (`--script-approx-timeout`, 30 s):
  scripts do I/O at top level and the interpreter would otherwise run them to its
  full budget. `--fail-on-script-exposure` exits **5** when script input reaches
  a vulnerable call in a script; exit 3 (app runtime) wins when both hold. App
  verdicts, the confirmed cut and exit 3 are untouched.

### Confirmed-exploitable: the default high-precision cut

At scale (many apps × many advisories) triaging the whole over-approximation
ladder is impractical. So the **default output focuses on _confirmed-exploitable_
findings**, **anchored on the data flow**: user input reaches a vulnerable call
in the app's own shipped code.

```
confirmed = taint.status === 'reaches'          // user input reaches the sink's argument
            && (verdict === 'reachable'          // and the sink ships & runs:
                || verdict === 'used-in-app')    //   traced OR framework-invoked (RN onPress/onChangeText/…)
```

Anchoring on taint (not on call-graph `reachable` alone) is deliberate: in React
Native the genuinely exploitable paths are almost always **framework-mediated**
(`used-in-app`), while call-graph `reachable` can be satisfied by guarded/dead
code the analysis cannot prove dead. Requiring only `reachable` would miss the
real exploits and confirm the decoys. The default view also **narrows each
confirmed finding to the tainted call site** (hiding untainted/dead static
matches and any call-graph path that points elsewhere), so you see only the
site the input actually reaches.

- **Taint** and **approximate interpretation** both run by default (see
  [Execution modes](#execution-modes)); taint is what makes a finding confirmable.
  Approx's spurious matches (a vulnerable API it mis-attributes to an unrelated
  receiver) are dropped by a **per-spec sink-shape filter**, so only sinks whose
  call shape matches the rule's API (e.g. `.append` for a form-data rule, not a
  stray `.get`) are reported.
- By default the report (summary **and** JSON) shows only confirmed findings and a
  `"N non-confirmed findings hidden"` note (`suppressedCount` in the JSON);
  **`--all`** reveals everything. The web platform's vulnerability list defaults to
  the same "Confirmed exploitable" cut with a **Show all** toggle (opening on
  **Show all** when nothing in view is confirmed).
- The CI gate (**exit 3**) now fires on `confirmedCount > 0`, and the report keeps
  the full per-verdict `summary` for transparency.
- This is a deliberate trade: it **accepts false negatives** (a reachable finding
  with no identified user-input source is hidden), inverting the tool's usual
  "never miss" stance *for presentation only* — the underlying analysis and
  persistence still keep every finding (`--all` / "Show all" to review them).

## Web platform (server + UI)

Beyond the one-shot CLI, Marabou ships a stateful platform — a Fastify server +
React UI backed by Postgres — for triaging many apps over time:

```bash
cp .env.example .env         # DB + server config (see SETUP.md)
scripts/marabou.sh up        # Postgres + migrations + web build + server
# then open http://127.0.0.1:4000
```

What it adds on top of the CLI:

- **Persisted scans & candidates** — inventory + OSV per project, with a
  vulnerable-package list; pick a package and run **deep analyze** (the per-package,
  forked reachability + taint pass, matching the CLI default).
- **Triage / VEX status** per finding (`under_investigation` / `affected` ("Confirmed") /
  `not_affected` ("False Positive") / `fixed`), derived from per-sink marks — or set
  **manually** by the analyst when there's no taint sink to derive from.
- **Confirmed-exploitable** cut with a **Show all** toggle (same cut as the CLI).
- **Spec-coverage alert** — the advisories OSV found that **no spec can answer**,
  shown above the analysis table (they never reach that table, so the alert cannot
  live inside it). Recomputed live from the current specs, so writing one closes
  the gap without re-scanning. See [Spec coverage](#spec-coverage--the-advisories-nothing-will-analyse).
- **Inspect card** — evidence path with the precise call-site line, the CVE prose
  (`description`), and code context where **minified dependency bundles are
  de-minified** for readability. The entry the code viewer is showing is marked in
  both the trace and the data-flow panel, and the code panel **maximizes** to fill
  the window (Esc restores) without losing the open file or scroll position.
- **Enriched flow graph** (`Flow graph →` on any finding) — four graphs of the same
  region: the **call graph** (function calls only), the **data flow**, the **raw value
  flow** (Jelly's solved graph as it is, for checking the engine), and the
  **dependency graph** (which file imports which, with each `import`/`require` as
  written). The **data flow** is the page's default and shows what was done to the
  data and in what order: every node is one **definition** — the declaration and each
  later assignment separately (`y#1`, `y#2`), a parameter, a call's result, the value
  handed to the vulnerable call — and every edge is the **transformation** between two
  of them, labelled with the operation as written and the flowing operand as `·`
  (`· + "a"`, `` `${·}/q` ``, `decodeURIComponent(·)`, `{ url: · }`, `cfg.url = ·`,
  `return from f(…)`), or with the data operation when nothing is transformed —
  **pass-through** (a copy, or the value handed to a call; the edge's role says
  where, e.g. `arg #1 of client.get(resourcePath, ·)`) and **parameter binding**
  (`arg #0 → param #0 of f(…)`). Edges on this finding's trace are
  numbered (`#1`, `#2`, …) and laid out left to right in that order; an operation with
  several inputs (`z = x + y`) is several edges sharing one number; a read that several
  definitions may reach (a branch, a loop) gets one edge per definition, marked
  *merged*, rather than a guess at one. "Trace" shows the finding's own path;
  "Full history" adds every definition of each variable the trace touches. Jelly's
  value flow records no operation at all, so this layer is re-read from the program
  text along the engine's trace and is presentation only — a step the text cannot
  explain is drawn as plain `value flow`, never dropped. Every edge says whether **Jelly observed** the relation in the JavaScript or
  a **Marabou model asserts** it. Solid grey is observed, dashed teal is modelled, and
  the colour follows the origin **always** — an edge on this finding's path is drawn
  thicker (and animated), never recoloured, so a modelled hop on the path stays teal.
  Selecting a modelled edge shows the technique and the **documented guarantee it
  cites** (e.g. React Native's own `onPress` docs), so the claim can be checked rather
  than trusted. Each call node shows the function's **signature**
  (`loadWithOptions(resourcePath, requestConfig)`) and its exact extent
  (`L12:C3-L20:C2`, start/end line and column), under its package and above its signature; each call edge shows the **call as
  written** (`loadWithOptions("abcd", requestConfig)`) and the **caller with the
  call's exact span** (`in fetchData(id) · L12:C5-L12:C43`), in full — the label box wraps rather than abbreviating, can be enlarged from its corner, and opens the call in the code viewer when clicked; a modelled edge shows the
  construct that asserts it (`onChangeText={handleInput} ⇒ handleInput(text)`).
  Clicking a node marks the function's **whole body** in the code viewer.
  Select a node to **resize** it, and open the graph **full screen** (Esc exits),
  where provenance and code sit in a column beside it that you can widen or
  narrow by dragging its edge (double-click resets it). Where the
  path leaves the call graph through an import, the node says so (**↪ continues via
  import**) and one click opens the dependency graph there. Names are presentation
  only, never part of a function's identity. Filter `All / Jelly / Marabou`, or by
  technique, and switch layers. It opens on **this finding's path plus the
  enrichments** — the full bounded neighbourhood is one click away, but at 150 nodes
  a layered graph buries the handful of edges you came to see. Analyses that
  produced no graph (a dev-only package, the static load proof, or a run predating
  the feature) say so instead of showing an empty canvas; graphs from older analyses
  lack the dependency layer, the data-flow (definition) layer, signatures and call
  text until re-analysed.
- **Workspace summary** on the projects page — every project card added up (projects
  scanned, dependencies and packages with advisories across the latest scans, the four
  verdict tiers, the VEX triage ledger) and a **vulnerability history across all
  projects**: at each scan event, the sum of every project's latest scan, with a table
  view of the same numbers. A project re-scanned but not yet analysed is a gap in the
  analysis rows, never a drop to zero.
- **Scan history management** — keep or **delete** any scan. Deleting one removes
  the deep analyses and findings recorded against it (leaving them behind with no
  scan would make them undateable and undiffable, yet still counted); your
  **triage survives**, since it is keyed on (project, package, advisory) rather
  than on a scan. The confirmation states exactly what will go.
- **Global spec library** (the "internal repository"), seeded from `examples/` on
  first start, plus per-project spec overrides. Each global spec can be **disabled**
  individually at `/specs`: it stays in the library, but no project's deep analysis
  uses it and the deep-analysis spec picker stops offering it (a project's own spec
  of the same package + advisory still applies). A disabled spec no longer covers its
  advisory, so the spec-coverage card reports that advisory as a gap. The spec
  screens carry a **field reference** documenting every schema field, the access-path DSL and the optional
  taint refinements.
- **Per-project settings** that the next analysis picks up, stored on the project
  rather than retyped per run: **`appPackages`** (the private packages that ARE the
  app — a micro-frontend keeps its whole UI, and therefore every taint source,
  behind the dependency boundary), the **approx budget** (`approxTimeoutSec`, the
  web's equivalent of `--approx-timeout`; unset means the 300 s default) and the
  **approx per-module watchdog** (`approxModuleTimeoutSec` / `--approx-module-timeout`;
  unset means Jelly's 120 s, `0` turns it off) and the **points-to bound**
  (`maxIndirections`; unset means 3, `0` means unbounded). A value sent with a
  single analysis still wins over the project's, and leaves it unchanged (this
  applies to the approx budget, the watchdog and the points-to bound — `appPackages`
  is not accepted per analysis).

The server reads its DB/port config from a repo-root `.env` (see
[SETUP.md](SETUP.md#platform-web-server--ui)); `scripts/marabou.sh` and
`docker-compose.yml` share the same file.

### How the `reachable` verdict is computed

Traditional SCA says *"your app depends on lodash 4.17.15, which has
CVE-2021-23337"*. But that CVE is only exploitable if you actually call
`_.template()`. If your app only uses `_.map()`, the vulnerable code is present
but **unreachable** — noise. The `reachable` verdict answers the sharper
question: *is there a chain of calls from the app's entry point to the
library's vulnerable function?*

Marabou answers it with a **two-layer** design: Jelly finds *where* the
vulnerable API is called; Marabou decides *whether* that call site is reachable
from the app's entry points.

**Layer 1 — Jelly locates the vulnerable call sites.** Marabou converts the
specs into Jelly's vulnerability format and invokes Jelly
([`jelly/adapter.ts`](src/reachability/jelly/adapter.ts)) — once per analysed
package under the CLI's default per-package orchestration — requesting these
artifacts (plus `reachable.json` via `--reachable-file`, the loaded
packages/modules, and `dataflow.json` via `--dataflow-json` when the taint pass
will read it):

- `callgraph.json` (`-j`) — the call graph: `files[]`, `functions` (index →
  `"fileIdx:startLine:col:endLine:col"`), and `fun2fun` edges
  `[caller, callee]`.
- `matches.json` (`--matches-file`) — *where* each `apiPattern` matched in the
  code (the call site, e.g. `greeting.js:5`).

A key fact discovered while integrating Jelly: **it reports matches even in dead
/ unreachable code.** So `matches.json` alone does **not** decide reachability —
it only locates the usages. Layer 2 decides.

**Layer 2 — Marabou computes reachability over the call graph**
([`analysis/callgraph.ts`](src/reachability/analysis/callgraph.ts)):

1. **Roots.** For each entry-point file, take its module-scope function (the
   widest span) as a BFS root — `entryFunctionIndices`.
2. **BFS.** From the roots, traverse `fun2fun` (plus the synthetic
   [framework-mediated](#framework-mediated-invocation) edges) and mark every reachable
   function, recording a parent map for path reconstruction — `computeReachable`.
   ```
   root(index.js) → bootstrap → renderGreeting → lodash.template   ✓ reachable
   deadCode (never called)                                    ✗ not in the set
   ```
3. **Enclosing function.** Each `matches.json` entry gives a call-site location;
   `enclosingFunction` finds which call-graph function contains it
   (e.g. `renderGreeting`).
4. **Verdict** ([`analysis/verdict.ts`](src/reachability/analysis/verdict.ts)):
   if the function containing the vulnerable call site is **in the reachable
   set → `reachable`.** Marabou then walks the parent map from the root down to
   the target to build the **evidence path**:
   ```
   ✗ REACHABLE  lodash  GHSA-35jh-r3h4-6jhm (CVE-2021-23337)
      …
      call path (entry ▶ vulnerable API):
        ◆ index.js:8
          └─▶ src/app.js:6
            └─▶ src/greeting.js:5  ● _.template (command injection via template options)
   ```
   That path is the concrete proof that, starting from the app's component
   registration, execution can reach the `_.template` call.

**Why `reachable` is high-signal.** It is a true positive backed by a real
static call chain — fix these first. It discriminates per member (using `_.map`
but not `_.template` does not flag the template CVE), and it does not confuse
*presence* with *reach* (a `_.merge` call inside a never-called function stays
out of the BFS set and is not `reachable`).

## Design principles

- **Shared function identity.** One reusable
  [`FunctionIdentity`](src/core/function-identity.ts) type used by both stages
  (and the future runtime tool).
- **Over-approximation is mandatory.** A false negative is the worst error. Any
  ambiguity (dynamic dispatch/`require`, `eval`, unresolved code) → `unknown` or
  `reachable`, never silently `not-reachable`. See
  [`verdict.ts`](src/core/verdict.ts).
- **JS↔native is a known blind spot.** Paths crossing into native modules (JSI)
  are reported as `unknown`, not as nonexistent.
- **Modularity.** Lockfile parser, OSV client, and (Stage 2) the Jelly adapter
  are isolated, independently testable components. Stage 1 never imports
  Stage 2; Stage 2 reuses Stage 1's lockfile parser (and its per-package
  orchestrator runs the inventory).

## Architecture

```
src/
  core/         shared types (FunctionIdentity, NormalizedDependency, Vulnerability, Verdict, EnrichedFlowGraph, errors)
  inventory/    STAGE 1
    lockfile/   LockfileParser interface; shared graph.ts normalizer; npm (arborist) + yarn (v1 + Berry) + pnpm (v9/v6/v5) parsers
    osv/        OSV.dev client (querybatch + GET /v1/vulns/{id}, deduped + optional cache)
  reachability/ STAGE 2
    spec/       VulnerableFunctionSpec schema/loader + spec->Jelly conversion
    jelly/      Jelly locator + subprocess adapter (+ value-flow artifact flag, in-process runner) + output types
    entrypoints/ per-platform entry detection (RN AppRegistry / web createRoot + meta-frameworks) + app-closure resolver
    analysis/   call-graph reachability model + verdict engine + static load-closure proof
    framework/  framework-mediated invocation: the declarative contract registry + the Babel scan that turns it into synthetic call-graph edges
    taint/      value-flow pass: sources taxonomy, sink resolution, source->sink BFS, bridges (see its own CLAUDE.md)
    per-package/ the CLI's default orchestration: per-package forked passes, merged (shared with the server)
    platform.ts the RN-vs-web seam: selects entry detection + the source taxonomy, nothing else
    dep-graph.ts reverse dependency edges (leaf module) — the caller closure that widens the per-package scope
    confirmed.ts the confirmed-exploitable cut + the presentation filter
    report.ts   the colored human summary
    util/       de-minify (beautify) helpers for readable code context
  server/       platform: Fastify routes, Drizzle/Postgres repo, job queue (deep analyze)
  util/         logger, progress indicator, heap cap / re-exec, concurrency, banner, scan debug log
  cli.ts        commander entrypoint (inventory | gen-specs | reachability | serve)
runtime/        approx-guard.cjs — injected into Jelly's children via NODE_OPTIONS (outside dist/ on purpose)
web/            React UI (Vite) — dashboard, candidates, inspect card, triage
```

## Documentation

| Document | What is in it |
|---|---|
| `README.md` | This file: the user-facing surface — flags, verdicts, exit codes and the analysis model. |
| [`SETUP.md`](SETUP.md) | Install and operations, including the flag table for what Marabou passes to Jelly and the vendored fork. |
| [`sintaxe.txt`](sintaxe.txt) | Syntax and option reference for every CLI command (Portuguese). |

## Development

```bash
npm test          # vitest
npm run typecheck
npm run build
```

## Scope

Supported now: npm (`package-lock.json` v2/v3), yarn (`yarn.lock` classic v1
and Berry v2+) and pnpm (`pnpm-lock.yaml` v9/v6/v5), cross-referenced with OSV.
**Monorepo sub-packages** work: a package with no lockfile of its own walks up to
the nearest ancestor lockfile and is analyzed as that workspace member (pnpm
selects its own `importers` entry; npm/yarn parse the root tree, a sound
over-approximation). **npm aliases and workspace members are resolved rather than
skipped** — skipping them was an inventory false negative, since a CVE in a skipped
package, or in a subtree only reachable through it, was never reported; OSV is
queried under the package's *real* name, so an aliased dependency is checked as
what it actually is.
Out of scope (for now): the runtime Babel tracer, automatic extraction of
vulnerable functions from patches, Metro bundle / Hermes bytecode analysis, and
non-npm ecosystems.

## License

Marabou is released under the [MIT License](LICENSE), copyright 2026 Redway.

The vendored Jelly fork in `vendor/jelly` keeps its own license, BSD-3-Clause,
copyright Anders Møller — see [`vendor/jelly/LICENSE`](vendor/jelly/LICENSE).
