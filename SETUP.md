# SETUP — Marabou

Marabou is a TypeScript/Node CLI. Stage 1 (dependency inventory + OSV) runs with
nothing but Node. Stage 2 (reachability) additionally needs **Jelly**, an
external static analyzer that Marabou invokes as a subprocess.

## Prerequisites

- **Node.js ≥ 22** (`engines.node` in `package.json`). Stage 2 cannot run on less — Jelly and
  its `--approx` interpretation (on by default) require it — and nothing is tested on an older Node.
- npm (any recent version).
- Network access to `https://api.osv.dev` for the OSV cross-reference step.
  Use `--no-osv` to run fully offline (dependency listing only).
- For the **web platform** only: Docker (Postgres via `docker-compose.yml`). The
  CLI itself needs no database.

## Install Marabou

```bash
npm install
npx tsx src/cli.ts inventory <project-path>   # development: runs the source, nothing to rebuild
```

The packaged CLI (`node dist/cli.js`, the `marabou` binary from `npm link`) is compiled by
`npm run build` — and by `scripts/marabou.sh up`/`rebuild`, so a binary installed from this checkout
tracks the server. It is NOT kept in sync by edits: rebuild after every pull before using `dist/`.

```bash
npm run build      # compiles to ./dist
npm link           # optional: exposes the `marabou` binary globally
```

## Running Stage 1 (inventory)

```bash
marabou inventory <project-path>            # JSON report to stdout
marabou inventory <project-path> --summary  # colored human summary (no JSON)
marabou inventory <project-path> -o report.json
marabou inventory <project-path> --no-osv   # offline, no OSV lookups

# Which OSV advisories has NO spec? (they appear in no reachability report)
marabou inventory <project-path> --specs examples --prod-only --summary
marabou inventory <project-path> --specs examples --fail-on-spec-gap   # exit 4 on a gap
```

`--specs` is what enables the **spec-gap check**; without it Stage 1 behaves exactly as
before. `--prod-only` / `--direct-only` narrow that check only — they do not change the
dependency listing. `--fail-on-spec-gap` exits **4**, kept separate from the reachability
gate's **3** and opt-in, because a coverage hole is not a vulnerability and should not start
failing an existing pipeline.

`<project-path>` must contain a supported lockfile:

| Lockfile | Versions | Parser |
| --- | --- | --- |
| `package-lock.json` / `npm-shrinkwrap.json` | lockfileVersion 2 and 3 | `@npmcli/arborist` `loadVirtual` — reads the lockfile **without** installing or hitting the network |
| `yarn.lock` | classic v1 **and** Berry v2+ | `@yarnpkg/lockfile` (v1) / YAML (Berry), graph reconstructed from `package.json` + lock entries |
| `pnpm-lock.yaml` | v9 (separate `snapshots:` map) **and** v6/v5 (deps inline in `packages:`) | reads direct deps from `importers['.']` (or a monorepo member's `importers[<path>]`; root-level deps for v5), strips the peer-dependency `(…)` suffix, unions multiple YAML documents |

Two behaviours worth knowing:

- **Monorepo sub-packages.** A sub-package with no lockfile of its own
  (`<repo>/apps/web`) walks **up** to the nearest ancestor lockfile and passes its
  relative path as the importer. pnpm then selects that member's `importers[<path>]`
  entry, so `apps/web` gets *its* dependencies rather than the root's; npm and yarn
  parse the root tree (a sound over-approximation). The walk-up only proceeds past
  the project when it has a `package.json`. A monorepo **root** usually has no single
  app entry — analyze a sub-package.
- **npm aliases and workspace members in `yarn.lock` are resolved**, not skipped. An alias carries
  a second `@` inside its range (`string-width-cjs@npm:string-width@^4.2.0`), and a
  workspace member is registered as `@acme/web@workspace:packages/web` while the
  consumer declares a plain version. Both used to fall out of the graph silently —
  a false negative in the inventory, since a CVE in a skipped package (or in a
  subtree only reachable through it) was never reported. The **real** package name
  is what Stage 1 queries OSV with, so an aliased dependency is checked under the
  package it actually is. **npm and pnpm aliases** are named by their real package too:
  the npm parser uses Arborist's `packageName` (`node_modules/string-width-cjs` is
  reported as `string-width`), and the pnpm parser reads an alias's value
  (`string-width@4.2.3`, or `/string-width@4.2.3` in v6) as the target's graph key,
  which also keeps its subtree. Both fixed 2026-09-15 (fixtures `npm-alias`,
  `pnpm-v9-alias`, `pnpm-v6-alias`).

---

## Jelly (required for Stage 2 only)

[Jelly](https://github.com/cs-au-dk/jelly) (`cs-au-dk/jelly`) is a static
analyzer for JavaScript/TypeScript that performs call-graph construction and
vulnerability/pattern matching. Marabou delegates call-graph construction to it
rather than reimplementing static analysis.

### Does Jelly need GraalVM / Java?

**No — not for the mode Marabou uses.**

- **Static call-graph analysis** (what Stage 2 uses): pure Node.js. No Java, no
  GraalVM. The vendored fork in `vendor/jelly` is built by a plain `npm install`.
- **Dynamic call graphs** (`jelly -d ...`, via NodeProf instrumentation):
  **would** require GraalVM + NodeProf. Marabou does **not** use this. Runtime
  instrumentation is the job of the *second* tool (the Babel tracer), which is
  out of scope for this project.

So: GraalVM is **not** a prerequisite for Marabou.

### Prerequisite: `node_modules` — only when descending into dependencies

The **engine's default analyzes only the app source** and matches vulnerable APIs
from the import strings, so it needs **no `node_modules`**. The CLI's per-package
orchestration (the default) and `--analyze-packages` DO descend into dependencies
and therefore require `npm install` / `yarn install` first — Jelly resolves library
imports through `node_modules`. In those modes, if `node_modules` is missing `reachability`
**errors out** rather than reporting a misleading "nothing reachable" (every
library would look "not loaded" — a false safe).

(Note: Marabou resolves the app's own local module graph itself — including the
common `index.js` (JS) → `App.tsx` (TS) bootstrap that Jelly's `.js` resolver
won't follow — so the whole app source is analyzed regardless of JS/TS mixing.)

### Installing Jelly — you don't

Jelly ships **inside this repository** as a vendored fork under `vendor/jelly`,
pinned in `package.json` as `"@cs-au-dk/jelly": "file:vendor/jelly"`. A plain
`npm install` builds it; there is nothing separate to install, and the upstream
npm package is deliberately NOT used.

The fork's delta against upstream 0.13.0 is 15 numbered changes.
Four of them are described here; `CLAUDE.md` lists all seven that Marabou relies on
(these three plus pattern-matcher cache scoping, approx scope containment and approx
child-death handling):

1. **An approx sandbox fix.** `Blob`/`File` and `URL.createObjectURL` /
   `revokeObjectURL` — plus `WebSocket`, `Request`, `Response`, `Headers`,
   `FormData`, and `EventSource` / `navigator.sendBeacon` where they exist — are
   added to the globals Jelly stubs with its universal proxy. Without it, `--approx` aborts the process (SIGABRT, not a catchable
   error) on any app that touches those APIs. This used to be applied with
   `patch-package`; the patch and its `postinstall` hook are gone.
2. **`--dataflow-json <file>`** — serializes the solved **value flow**, which
   Jelly otherwise keeps only in the solver's memory and discards when the
   subprocess exits. Marabou's taint pass reads that artifact instead of solving
   a second fixpoint (see *The value-flow artifact* below).
3. **Validation of the `-v` vulnerability file.** Upstream parses it with a bare
   cast that checks nothing at runtime, so a malformed descriptor survives the
   whole analysis and then crashes the serializer — minutes of work discarded for
   a `TypeError`. The fork validates at load time instead, and names the common
   mistake (handing a TAPIR *pattern* file, which belongs to `-p/--patterns`, to
   `-v`). Marabou always generates this file itself, so this is insurance for
   manual runs against the vendored binary.
4. **`--resolution-map <file>`** — Jelly resolves a request the way Node (or the
   TypeScript compiler) does and follows only literal `import`/`require`. A built
   application resolves more. Marabou's load closure computes those resolutions and
   the fork adds them to its own, so the call graph and the load closure agree on
   which files a request reaches.

**`.npmrc` sets `install-links=true`, and that matters.** Without it npm symlinks
the fork, and a symlinked package resolves its own dependency graph — which
silently changes the behaviour of the in-process path. Never edit
`node_modules/@cs-au-dk/jelly`: change `vendor/jelly` and re-run `npm install`.

Marabou locates Jelly via, **in order**:

1. the `--jelly-bin` flag (Stage 2);
2. the `JELLY_BIN` environment variable;
3. the `@cs-au-dk/jelly` package resolved from `node_modules` (run via `node`) —
   this is the step that fires for everyone, since `npm install` puts the
   vendored fork there;
4. `jelly` on `PATH`.

A `--jelly-bin`/`JELLY_BIN` path that does not exist raises a `JellyError` at once;
the `PATH` fallback is only checked when spawned, and if no `jelly` is found there
Marabou raises a `JellyError` with installation instructions instead of failing
obscurely.

### How Marabou invokes Jelly (Stage 2)

Marabou runs Jelly as a subprocess in a temp directory and reads back its JSON
outputs (`jelly/adapter.ts`). The flags it actually passes:

| Flag | Purpose |
| --- | --- |
| `-b <dir>` | Base directory for resolving/relativizing paths — the project root, so emitted paths are stable. |
| `-j <file>` | The call graph as JSON: `files[]`, `functions`/`calls` as spans, `fun2fun`/`call2fun` edges. |
| `-v <file>` + `--matches-file <file>` | The specs converted to Jelly's vulnerability format, and *where* each `apiPattern` matched. |
| `--reachable-file <file>` | The packages/modules Jelly observed as loaded, with versions. |
| `--include-packages <pkg…>` | Descend into these dependencies. Set per package by the per-package orchestration, or from `--analyze-packages`. |
| `--ignore-dependencies` | The engine's app-source-only scope. An explicit `--include-packages` wins over it. |
| `--approx` | Approximate interpretation for hard-to-resolve dynamic code (on by default; see `--approx-timeout`). |
| `--approx-timeout <s>` | Wall-clock budget for the approx phase alone (fork-only); when spent, the run continues to static analysis with the hints collected so far. Passed whenever `--approx` is — both surfaces default it to 300 s. |
| `--approx-module-timeout <s>` | Per-**module** (file) watchdog inside that pass; abandons one wedged file and moves on. Only passed when Marabou is given a value — otherwise Jelly's own 120 s applies. `0` disables it. |
| `--timeout <sec>` / `--max-indirections <n>` | Bound analysis time / the points-to fixpoint; partial graphs are still emitted, and the run is marked *reduced* (`--max-indirections` always; `--timeout` when it actually cuts the run short). |
| `--warnings-unsupported` | Log each unsupported feature with its location — this is what lets Marabou isolate the dynamic **module loads** that gate `not-reachable` from benign dynamic property access. |
| `--resolution-map <file>` | Module resolutions computed by Marabou's load closure (fork-only): aliases, extra `exports`/`imports` conditions, the source of an unbuilt workspace member, and the files a pattern `import()` can name. Added to Jelly's own resolution, never replacing it. Passed when the map is not empty; off with `--no-closure-alignment`. |
| `--dataflow-json <file>` | Serialize the solved value flow (fork-only). Passed when the taint pass will read the artifact instead of solving its own fixpoint. |
| `--obj-spread` | Model `{...obj}` in object literals. Jelly defaults it OFF, and without it the spread source's properties never reach the new object (it logs `SpreadElement in ObjectExpression` instead) — a gap the data-flow pass can only bridge coarsely. **On for every scan.** |
| `--proto` | Model assignment to `__proto__` as a prototype-chain operation rather than hiding it behind Jelly's internal `%[[Prototype]]`. Many curated advisories are prototype-pollution gadgets. **On for every scan.** |
| `--skip-tests` | Inside `node_modules` only: skip `test`/`spec`/`__test__` directories while expanding a directory argument, and skip `*.test.js`/`*.spec.js` files — the latter even when passed explicitly. App files are unaffected; a `node_modules` closure file with such a name (via `--app-packages`) is dropped. Set so a directory argument can never pull a dependency's test suite in. **On for every scan.** |
| `--ignore-unresolved`, `--no-tty`, `--no-print-progress`, `--loglevel info` | Output discipline. The `info` level is required: the `"Analysis errors: N, warnings: M"` line only exists there, and it feeds the diagnostics. |
| `--diagnostics`, `--diagnostics-json <dir>/<runId>.json` | Measurement seam, off unless `MARABOU_JELLY_DIAG=<dir>` is set: Jelly's own diagnostics JSON per run (phase timings, approx counters). |

The `--obj-spread`, `--proto` and `--skip-tests` rows are modeling switches with no Marabou flag of their own. The first
two only ADD value flow, so they cannot produce a false `not-reachable`; they are
unconditional so that pass 1, the shared `--dataflow-json` export and the
in-process solves stay the *same* analysis — the shared placement reads one to
replace the other. Their in-process counterparts are set in
`jelly/in-process.ts` and `taint/analyze.ts`.

### Process model — and why nothing is left behind

Jelly is spawned **detached**, in its own process group. That is deliberate: the
`--approx` interpreter runs in a grandchild that Jelly itself forks, and only a
signal to the whole group (`kill(-pid)`) reaps the tree on a timeout or a cancel.

The cost of that isolation is that the group is NOT part of Marabou's own process
tree — so stopping Marabou does not, by itself, stop Jelly. Three mechanisms close
that gap, one per way a parent can die:

- the CLI and each worker keep a registry of live Jelly groups and reap them on
  `exit` / `SIGINT` / `SIGTERM` / `SIGHUP` (this is what makes Ctrl-C clean);
- a forked analysis worker watches for its IPC channel closing (`disconnect`) —
  the only notice it gets when its parent is killed outright — and aborts, which
  reaps its group;
- the server cancels every in-flight analysis on shutdown, so
  `scripts/marabou.sh down` takes the whole tree with it.

If you ever do find a stray `approx.js` after a crash, it is safe to kill: it is a
sandboxed interpreter with no side effects on your project.

### The value-flow artifact (`--dataflow-json`)

Marabou analyses an app with Jelly **twice**: pass 1 builds the call graph and the
vulnerability matches (which decide the verdict), and a second pass builds the
value-flow graph the taint dimension walks. The second pass exists only because
Jelly's CLI historically had no way to hand over the flow it had already computed
— it lives in the solver and dies with the subprocess.

The fork's `--dataflow-json` closes that gap. It writes a JSON document
(schema **v2**: `version`, `time`, `basedir`, `entries[]`, `files[]`, `functions`,
`variables[]`, `tokens[]`, `subset[]`, `pointsTo[]`, `redirections[]`, plus scope
provenance such as `ignoreDependencies` / `includePackages` / `approx`) that Marabou rebuilds into the same graph
(`src/reachability/taint/backends/jelly-dataflow.ts`), so the second fixpoint is
replaced by a load plus a parse. Three details decide correctness there, each
found by measurement:

- variables are matched to AST nodes by **span *and* node type**, never span
  alone (Jelly synthesizes nodes that carry an enclosing node's location);
- only **representatives** become graph nodes (cycle-eliminated variables are
  not their own node);
- the files are re-parsed with **Jelly's own `parseAndDesugar`**, not a plain
  Babel parse — Jelly desugars before analysing, and a plain parse silently
  loses string-method bridges.

Consuming an artifact is not free: it trades a fixpoint for a JSON document plus
the ASTs of every file it references. That wins when the solve was the expensive
term and loses when it was not; there are measured cases in both directions.

Jelly follows calls *into* dependencies whenever the scope descends, which is what
reachability needs. The detected entry points (RN files calling
`AppRegistry.register*`, or the web platform's route/mount files) are passed as the
entry files — but Marabou hands Jelly the whole **app module closure** to analyze,
not just those files.

### Performance notes

Large dependency trees can be memory-hungry. Marabou launches Jelly's Node child
with the heap cap from `MARABOU_MAX_OLD_SPACE_MB`, falling back to 8 GB when that
is unset. A `--max-old-space-size` in a `NODE_OPTIONS` you set yourself still wins over both:

```bash
# preferred — one setting for the workers AND the Jelly children they spawn
export MARABOU_MAX_OLD_SPACE_MB=12288

# or, to override Jelly's cap directly (NODE_OPTIONS reaches every Node process of the run)
export NODE_OPTIONS=--max-old-space-size=12288
```

Auto-concurrency budgets **the whole job** — the worker and the Jelly subprocess
tree it spawns — so raising the cap correctly *lowers* parallelism instead of
overcommitting the host. Jelly is frequently the bigger of the two: measured
3.8 GB for the Jelly tree with `--approx` against a 3 GB worker budget on the
reference app.

> **If Jelly dies, read which cause Marabou reports** — they need different, partly
> *opposite* fixes:
>
> | Reported cause | What to do |
> |---|---|
> | `ran out of heap` | raise `MARABOU_MAX_OLD_SPACE_MB` |
> | `was stopped while pinned at its heap cap` | it was thrashing GC, not merely slow — raise the **cap** or narrow the scope; a bigger timeout mostly buys more thrashing. Reported both when the memory watchdog stopped it (see below) and when the time budget ran out while it sat there |
> | `exceeded its time budget` (plain) | raise the timeout — memory was not the constraint |
> | `killed by the OS out-of-memory killer` | the whole machine ran out of RAM; a higher cap makes it **worse** — lower `--concurrency` |
> | `aborted in native code` | not a memory problem: `--approx` hit a native assertion in the library code it force-executes |
> | `exited cleanly without producing a call graph` | Jelly stopped part-way without saying why (an `--approx` interpreter death no longer causes this — the fork continues with the hints it has). Check the last module in Jelly's output, and re-run with `--no-approx` to isolate approx |

#### The memory watchdog (`MARABOU_HEAP_PRESSURE`)

A process that is **pinned at its heap ceiling** is spending its time collecting
garbage rather than working, and from the outside it is indistinguishable from one
that is merely slow: V8 prints nothing until it gives up. Left alone it either aborts
minutes later or burns the whole time budget and is then reported as a plain
`timeout` — which sends you to raise a time budget that was never the constraint
(measured on a real run: 10 602 MB against a 10 240 MB cap, reported as a timeout).

So Marabou samples the RSS of the processes it spawns — **the Jelly subprocess and
the analysis worker, on the CLI and the web alike, since both surfaces fork through
the same runner** (Linux only: the RSS is read from `/proc`; elsewhere nothing is sampled
and the watchdog never fires) — and stops one that stays above the pressure threshold
continuously for the sustain window. The result carries `heap-pressure`, with the
peak RSS and the plateau length, instead of `timeout` or `exited without a result`.

It is deliberately hard to trip, because a preemptive kill throws away an analysis:

| Condition | Default | Why |
|---|---|---|
| A heap cap is in effect | required | The threshold is a fraction of a real ceiling, so there has to be one. Jelly always has one (Marabou passes 8 GB by default), so its watchdog is always armed — measured against the cap Jelly really runs with, i.e. a `--max-old-space-size` in your `NODE_OPTIONS` when present, else `MARABOU_MAX_OLD_SPACE_MB`, else 8 GB; the **worker** gets a cap only from `MARABOU_MAX_OLD_SPACE_MB`, so without that variable its watchdog stays **off**. Guessing a threshold from host RAM instead would read "this host is busy" as "this analysis is doomed" |
| RSS above `ratio × cap` | `1.15` | Above 1.0 on purpose: V8's cap bounds the *old space*, while RSS also carries code, stacks and external allocations and runs ~1.25× the heap. RSS at 1.15× the cap implies a heap around 0.92× — V8 is in its final major-GC thrash and the abort is already decided |
| …continuously, for | `90 s` | One sample above the line proves nothing; a transient peak before a successful major GC is normal. Dropping below the line restarts the clock |

```bash
MARABOU_HEAP_PRESSURE=off              # disable the preemptive kill entirely
MARABOU_HEAP_PRESSURE_RATIO=1.3        # trip later (more tolerant)
MARABOU_HEAP_PRESSURE_SUSTAIN_SEC=180  # require a longer plateau
```

Turning it off does **not** turn off the diagnosis: the peak RSS is still recorded,
so a run that dies on its own is still classified with the same evidence.

On Linux, very large analyses may also need a higher `vm.max_map_count`:

```bash
sudo sysctl -w vm.max_map_count=262144
```

#### Bounding the `--approx` interpreter separately (escape hatch)

`--approx` runs in a **grandchild** process: Marabou spawns Jelly, and Jelly forks an
interpreter that loads and executes the app's real dependency tree. That interpreter is
frequently the largest process in the tree — measured at **7.2 GB** on
opencollective-frontend, against 5.6 GB for Jelly itself.

A heap cap set through `NODE_OPTIONS` (or `MARABOU_MAX_OLD_SPACE_MB`) applies to *every*
Node process in the tree, so the interpreter inherits whatever the analysis got. When that
is a problem — the host is running out of RAM, not any single process's heap —
`JELLY_APPROX_MAX_OLD_SPACE_MB` gives the interpreter a cap of its own:

```bash
# bound the interpreter to 4 GB while the analysis keeps its own (larger) cap
JELLY_APPROX_MAX_OLD_SPACE_MB=4096 marabou reachability <project> --specs examples
```

It is read by the vendored Jelly fork and passed to the interpreter as an explicit
`--max-old-space-size` in its `execArgv`, which overrides the inherited `NODE_OPTIONS` value
for that process only. **Unset (the default) changes nothing.**

Where to put it differs by surface, because the two read `.env` differently:

| Surface | How to set it |
|---|---|
| CLI | either. The CLI extracts exactly the two memory keys from `.env` — `MARABOU_MAX_OLD_SPACE_MB` and `JELLY_APPROX_MAX_OLD_SPACE_MB` — and never loads the rest, so no *other* variable in that file reaches the analysis |
| Server (`scripts/marabou.sh`) | either — the script exports every key in `.env` |

(Both surfaces adopt the same policy at startup, from one shared module. The MODE differs
because of where the analysis actually runs: `reachability` holds the shared taint pass in
its own process, and a process cannot raise its own heap cap after start, so it **re-execs**
with the flag; `serve` and the standalone server only *fork* analyses, so they normalize the
value into the environment — where the workers' `--max-old-space-size` and auto-concurrency
read it — without re-exec'ing a listening process.)

> **It costs recall, so it is deliberately opt-in.** When the interpreter hits the cap it
> dies, and the modules it had not reached yet are never interpreted. The analysis then
> **continues** with the hints already collected and still produces a call graph — sound,
> because hints only ever ADD call-graph edges — but recall on dynamic code
> (`require(someVariable)`, dynamic dispatch) is lower. Measured on a run where the
> interpreter was killed part-way: the same 514 modules and 5370 functions, with
> `fun2fun` edges down 6 %.
>
> There is no default value because the measurements do not support one: the only large
> interpreter observed (7.2 GB) was doing *productive* work — that run completed with approx
> intact on every package — so any cap tight enough to matter would trade certain recall for
> a risk that has not been observed. Reach for this when you are actually hitting host OOM,
> and prefer lowering `--concurrency` first.
>
> A run where this fired is visible in the output: Jelly logs
> `Approximate interpretation process died unexpectedly`, and `--diagnostics-json` records
> `approx.died: true`.

### Troubleshooting: "Jelly did not produce a call graph"

OOM only happens in a scope that descends into dependencies. An **exit code of
`null`** with signal `SIGKILL` (and no memory watchdog or timeout involved) means Jelly
was killed by the OS — almost always the **out-of-memory killer** on a large
`node_modules`. `SIGABRT` is V8 aborting on its own heap cap — or, under `--approx`
with no heap message, a native assertion; the cause table above names which. Marabou prints the
tail of Jelly's own output so you can confirm the cause (look for `JavaScript heap
out of memory`). To fix it:

1. **Narrow the scope.** The per-package default already bounds each pass to one
   package plus its production dependency path and the non-dev packages that
   depend on it (its callers). A single whole-app
   `--analyze-packages` over many big packages is what blows up — split it.
   The engine's app-only mode (no dependency descent; a library option — neither CLI
   path selects it, since both descend) matches vulnerable APIs from
   the import strings alone, needs **no `node_modules`**, and caps memory at roughly
   the app's size (measured **~183 MB** on an app that OOM'd past 8 GB). Trade-off:
   reachability inside dependency code isn't traced.
2. Raise the heap: `NODE_OPTIONS="--max-old-space-size=12288"` (and check the machine
   actually has that much free RAM).
3. Bound the run so Jelly emits a partial graph: `--timeout <seconds>` or
   `--max-indirections <n>`.
4. On Linux, raise `vm.max_map_count` as above.

There is deliberately no "analyze all of `node_modules`" mode — it was measured
(it either self-truncates or OOMs) and removed; see *Why there is no full mode* in
the README.

### Troubleshooting: "Analysis worker … exited without a result"

This is a different process from the Jelly subprocess above. The default CLI
orchestration (and the server's deep-analyze) forks **one analysis worker per
vulnerable package**, and the taint pass runs *inside* it — so when V8 hits the
worker's heap cap it aborts the whole worker (`FATAL ERROR: Reached heap limit`
→ `SIGABRT`), which surfaces as a failed analysis rather than a partial result.
On the CLI that failure is confined to the package: every advisory of the package
whose worker died is reported `unknown` (cause `reduced-scope`, the reason quoting
the failure), the package is named on stderr, and the other packages' findings are
still written — the same per-package isolation the server has always had. Only a
worker that cannot be STARTED at all (no loader, no Node) still fails the run.

Node's default cap is derived from the host (~4 GB on a 16 GB machine) and is
**not** enough for a large app: a 1500-file / 100+ entry-point Next.js closure
peaks at ~3.8 GB *without* taint. Raise it with:

```ini
# .env  (server) — or exported in the shell for the CLI
MARABOU_MAX_OLD_SPACE_MB=8192
```

Notes:

- It is applied to each worker as an explicit `--max-old-space-size`; a fork does
  **not** inherit a cap the parent lacks, so passing it explicitly is required.
- Auto-concurrency budgets the configured cap ×1.25 (non-heap RSS) per worker (or
  the Jelly tree's budget, whichever is larger — see "Performance notes"), so
  raising it correctly **lowers** the number of parallel workers instead of
  overcommitting the host (which would trade a diagnosable heap abort for an OS
  OOM kill). The host must really have `cap × workers` free.
- Unset = Node's default for the **analysis-worker fork** (behavior unchanged) —
  distinct from the **Jelly child**, which falls back to 8 GB when the cap is unset
  (see "Performance notes" above). An invalid value warns and is ignored, never fatal.
- Both surfaces read `.env`: the server via `scripts/marabou.sh` (which also puts
  it in the server's own `NODE_OPTIONS`) and, for this key, by itself at startup
  (so `npm run serve` gets it too), and the CLI directly — it looks for
  `.env` in the working directory, then beside the installed package. An explicit
  environment variable (`MARABOU_MAX_OLD_SPACE_MB=… marabou …`) overrides the file.
- Because a process cannot raise its own heap cap after start — and the CLI runs
  the shared taint pass, its memory peak, in the orchestrator process — the CLI
  **re-execs itself** with `--max-old-space-size` when the configured cap is not
  already in effect. argv, stdio and the exit code pass through unchanged, so
  piping the report and the CI exit code still work.

### Residual hazard: a hard-killed Marabou can still orphan Jelly and its approx child

Ctrl-C (and `SIGTERM`/`SIGHUP`) on a running `reachability` **does** stop Jelly now:
Marabou spawns it with `detached: true` (`jelly/adapter.ts`, `spawnJelly`) and reaps
every live Jelly group from its `exit`/signal handlers (see *Process model* above).
What no handler can cover is a Marabou process that is `SIGKILL`ed outright: `exit`
never runs, and in a single whole-app pass (`--analyze-packages`, where Jelly is a
child of the CLI itself rather than of a forked worker) there is no `disconnect` to
notice it either.

Consequence in that case: `jelly/lib/main.js` **and** its forked `approx/approx.js`
child keep running — the approx child has no parent-death detection of its own and
simply blocks on a message that will never come. Observed in practice (before the
reaper existed): an orphan alive **4 hours**, re-parented to `init`, holding 340 MB.

After such a kill:

```bash
pgrep -af 'jelly/lib/main.js|approx/approx.js'
pkill -f 'jelly/lib/main.js'; pkill -f 'approx/approx.js'
```

It matters beyond the idle memory: an orphan still in force-execution contends for
CPU and will silently inflate the timings of any subsequent run.

### Over-approximation reminder (Stage 2)

Marabou is a security tool: a false negative (claiming code is safe when it is
not) is the worst outcome. Wherever Jelly cannot resolve a path — dynamic
`require`, dynamic dispatch, `eval`, or the JS↔native (JSI) boundary — Marabou
will report `unknown` (or `reachable`), never silently `not-reachable`.

---

## Platform (web server) & UI

The CLI is stateless. The **platform** (`marabou serve`) adds a Fastify server,
a React UI, and a Postgres database for triaging many apps over time.

### Configuration — `.env`

Copy the template and adjust as needed. `.env` is gitignored; it is the single
source of truth read by **both** `docker-compose.yml` and `scripts/marabou.sh`:

```bash
cp .env.example .env
```

```ini
POSTGRES_USER=marabou
POSTGRES_PASSWORD=marabou
POSTGRES_DB=marabou
DATABASE_URL=postgres://marabou:marabou@localhost:5432/marabou
HOST=127.0.0.1
PORT=4000
# MARABOU_OSV_CACHE_TTL_HOURS=24
# MARABOU_MAX_OLD_SPACE_MB=8192      # heap cap per analysis worker and its Jelly subprocess (see troubleshooting above)
# JELLY_APPROX_MAX_OLD_SPACE_MB=4096 # separate cap for the --approx interpreter; costs recall
# MARABOU_CONCURRENCY=4              # max concurrent analyses (default: auto from cores & free RAM); from this file only via marabou.sh — the CLI and `npm run serve` read just the two heap keys from .env
# MARABOU_HEAP_PRESSURE=off          # disable the memory watchdog (see troubleshooting above)
```

A value already set in the environment overrides the file (e.g.
`DATABASE_URL=… scripts/marabou.sh up`).

### Running it

`scripts/marabou.sh` orchestrates Postgres + migrations + web build + server:

```bash
scripts/marabou.sh up          # start Postgres, apply migrations, build web/dist (if missing), start server
scripts/marabou.sh restart     # restart the server (keeps Postgres + data)
scripts/marabou.sh rebuild     # rebuild web/dist only
scripts/marabou.sh status      # server + Postgres status
scripts/marabou.sh logs        # tail the server log
scripts/marabou.sh down        # stop the server (keeps Postgres); `down --all` stops Postgres too
scripts/marabou.sh db-up       # only ensure Postgres is running + migrated
scripts/marabou.sh db-down     # only stop Postgres (data volume kept)
scripts/marabou.sh db-backup   # pg_dump to backups/ (keeps the last 20; skipped when the DB is empty)
scripts/marabou.sh db-restore <file>
scripts/marabou.sh specs-sync  # upsert bundled examples/ specs that are missing or changed in the global library (needs the server up)
```

Then open **http://127.0.0.1:4000**.

`up` and `restart` **refuse to start the server on an unsupported Node.js**. The
server spawns Jelly once per package, and Jelly hard-exits on an older Node
(`Error: Node.js >=22.0.0 is required`) — so a server launched from an old-Node
shell looks healthy while every package analysis fails with exit 255 and no call
graph. The script checks `node -v` first, and if Node is missing or too old it
prints the fix (`nvm install 22 && nvm use 22`, then re-run from that shell). The
minimum major is read from `vendor/jelly/package.json`'s `engines.node`, so it
cannot drift from Jelly's real requirement (falling back to 22 if unparseable).

Postgres runs via `docker-compose.yml` on a **named volume** (`marabou_marabou-pgdata`)
so data survives restarts. If the Docker bridge network can't be set up, the script
falls back to a host-network container mounting the **same** named volume (a fallback
on a different/anonymous volume is what could silently wipe the DB — hence the pin).

Migrations (Drizzle, under `drizzle/`) are applied automatically on `up`/`restart`;
a pre-migration backup is taken first (skipped when the DB is empty).

### Direct `serve` (without the script)

```bash
DATABASE_URL=postgres://marabou:marabou@localhost:5432/marabou \
  marabou serve --port 4000
```

You must provide a running Postgres and a valid `DATABASE_URL` yourself, and apply
the migrations (`npm run db:migrate`) — the server does not migrate on its own; the
`scripts/marabou.sh` path does all of this for you.
