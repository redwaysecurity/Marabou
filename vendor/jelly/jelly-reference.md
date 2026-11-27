# Jelly — Complete Feature and Operation-Mode Reference

**Subject:** `@cs-au-dk/jelly` v0.13.0 — a static analyzer for JavaScript/TypeScript Node.js programs.
**Purpose of this document:** a precise, source-grounded reference covering every feature, every operation
mode, and the internal machinery that implements them. Written to be used as a research knowledge base.

All file and line references point into the **upstream** Jelly source tree (`src/...`) at version 0.13.0
(commit `b799ed4`). Line numbers refer to that upstream revision and **may not match the vendored Marabou
fork** (`0.13.0-marabou.1`) this file ships in: 24 source files differ (`analysis/{accesspaths,analyzer,astvisitor,
diagnostics,fragmentstate,globalstate}.ts`, `approx/{approx,diagnostics,patching,processmanager,sandbox}.ts`,
`main.ts`, `misc/{files,scc}.ts`, `natives/nativehelpers.ts`, `options.ts`, `output/graphviz.ts`,
`parsing/parser.ts`, `patternmatching/{patternloader,patternmatcher,vulnerabilitydetector}.ts`, `server.ts`,
`typescript/typeinferrer.ts`, `typings/vulnerabilities.ts`) and three are new
(`output/dataflowfile.ts`, `parsing/astcache.ts`, `typings/dataflow.ts`); line numbers into the other files
still match. Where the fork *behaves* differently, the text below says so with "(fork; upstream: …)". The
maintained, fork-accurate reference is `Docs/jelly-technical-reference.md` in the Marabou repository
(§0.5 tabulates the fork's delta).

---

## Part 0 — Orientation

### 0.1 What Jelly is

Jelly performs three kinds of analysis:

1. **Call graph construction** — which functions may be called from which call sites.
2. **Library usage pattern matching** — TAPIR-style detection of API usage in client code.
3. **Vulnerability exposure analysis** — whether known-vulnerable code is reachable.

The engine underneath all three is a single **flow-insensitive, context-insensitive control-flow and
points-to analysis**: an Andersen-style subset-constraint system solved to a fixpoint, extended with
*access paths* for describing values that originate in non-analyzed library or client code.

The design descends from four published lines of work, cited in `README.md:22-40`:

| Ref | Contribution used by Jelly |
|---|---|
| JAM (ISSTA 2021) | Modular call graph construction for Node.js security scanning |
| TAPIR (OOPSLA 2020) | Detection-pattern language for breaking library changes |
| ACG (ICSE 2013) | Approximate call graphs, field-based/pessimistic modelling ideas |
| Approximate Interpretation (PLDI 2024) | `--approx`: run code in a sandbox to produce hints |
| Indirection-Bounded Call Graph Analysis (ECOOP 2024) | `--max-indirections`: bounded listener rounds |

### 0.2 Distribution facts

From `package.json`:

- npm package `@cs-au-dk/jelly`, license BSD-3-Clause, author Anders Møller.
- Engines: **Node >= 22.0.0**. Enforced at runtime in `main.ts:148-152` with `semver.satisfies`;
  a mismatch prints an error and sets `process.exitCode = -1`.
- Two binaries: `jelly` → `lib/main.js`, `jelly-server` → `lib/server.js`.
- Published files: `lib`, `bin`, `resources`.
- Runtime dependencies: `@babel/core`, `@babel/parser`, `@babel/traverse`, `@babel/types`, three Babel
  plugins (decorators, template-literals, TypeScript), `commander` (CLI), `micromatch` (globs),
  `semver` (version ranges), `stringify2stream` (streaming JSON writes), `typescript` (TS module
  resolution + optional type inference), `winston` (logging).
- `pkg` targets: `node16-linux-x64`, `node16-macos-x64`, `node16-win-x64`, bundling `resources/**`.

### 0.3 Build, install, run

```bash
npm install                 # dependencies
npm run build               # tsc --build tsconfig-build.json  → lib/
npm run build-watch         # incremental watch
npm run clean               # rm -rf lib dist tmp/tsbuildinfo tmp/coverage
node lib/main.js <args>     # run
sudo npm link               # install `jelly` and `jelly-server` on PATH for development
npm run pkg                 # standalone binaries in dist/ (no dynamic call graph support)
npm run build-docker        # docker image `jelly`, includes NodeProf/GraalVM
```

`npm run build` is preceded by `npm run chmod`, which touches and `chmod +x`'s `lib/main.js` and
`lib/server.js` so the shebang works before compilation finishes.

**Docker.** `Dockerfile` is a three-stage build: a Node 22.19.0 stage, a NodeProf/GraalVM stage
(GraalVM `mx` 6.42.0, `labsjdk-ce-17`, nodeprof.js pinned to commit `edc3be9`), and a final Ubuntu 20.04
image with `GRAAL_HOME=/usr/lib/jvm/graalvm`, `NODE_OPTIONS=--max-old-space-size=8192`, and Jelly
installed via `npm ci --omit=dev` + `npm link`. Entrypoint is `node /jelly/lib/main.js`.

`bin/jelly-docker` runs that image with the first argument mounted at `/workspace`, `--network none`,
and (unless Docker is rootless) `--user $(id -u):$(id -g) -e HOME=/tmp`.

### 0.4 Memory and heap

- Heap limit is read from V8 (`misc/memory.ts:26`, `v8.getHeapStatistics().heap_size_limit`) and printed
  in `--help` (`main.ts:136`).
- Raise it with `NODE_OPTIONS=--max-old-space-size=8192`.
- On Linux, `vm.max_map_count` also caps usable memory; `README.md:77-78` suggests
  `sudo sysctl -w vm.max_map_count=524288` on a 64 GB machine.
- `--gc` forces two `gc()` calls before each memory measurement (`misc/memory.ts:12-16`) — "running a
  second time sometimes finds more garbage".

### 0.5 Logging

Everything goes through `misc/logger.ts` (winston); `console.log` is never used in analysis code.
Levels: `debug`, `verbose`, `info` (default), `warn`, `error`, selected with `-l/--loglevel`.
`-f/--logfile` redirects to a file. TTY progress lines are written with `writeStdOutIfActive(...)`
and are suppressed when a logfile is set, when stdout is not a TTY, when `--no-tty` is passed, or when
the level is not exactly `info` (`solver.ts:253`).

---

## Part 1 — Operation Modes

Jelly is not a single analysis with flags; `main()` in `src/main.ts` dispatches to one of **five
mutually exclusive top-level modes**, tested in this exact order. Everything after a matching branch is
skipped.

### 1.1 Mode dispatch order (`main.ts:141-448`)

| Order | Trigger | Mode | Runs static analysis? |
|---|---|---|---|
| 1 | `--compare-callgraphs` | Call graph comparison | No |
| 2 | `-d, --dynamic <file>` | Dynamic call graph construction | No |
| 3 | `--approx-only <file>` | Approximate interpretation only | No |
| 4 | `--typescript-library-usage <file>` | TypeScript library usage extraction | No |
| 5 | *(default)* | Static analysis | Yes |

Four checks surround the dispatch. The first two run before any mode; the last two run after the
`--compare-callgraphs` branch and before `--dynamic`:

- **Node version gate** (`main.ts:148`).
- **`pkg` binary gate** (`main.ts:153-159`): in a `pkg`-built binary, `--dynamic` is rejected, because
  the NodeProf shim cannot be bundled.
- **Mutual exclusion** (`main.ts:171-175`): `--patterns` and `--vulnerabilities` cannot be combined,
  because pattern-match confidence computation requires the relevant libraries to be *external*
  (non-analyzed), which the vulnerability workflow contradicts.
- **`--gc` respawn** (`main.ts:177-188`): if `--gc` is set but `gc` is not a function, Jelly re-executes
  itself via `spawnSync(process.execPath, ["--expose-gc", ...argv])` with inherited stdio and propagates
  the child's exit status.

### 1.2 Mode 1 — Call graph comparison (`--compare-callgraphs`)

```bash
jelly --compare-callgraphs cg1.json cg2.json [--reachability]
```

Requires **exactly two** positional arguments (`main.ts:162-166`), otherwise error + exit code −1.
Delegates to `compareCallGraphs(args[0], args[1], undefined, true, options.reachability)`
(`output/compare.ts:390`). See §12.3 for the metric definitions. This mode never touches the solver.

### 1.3 Mode 2 — Dynamic call graph construction (`-d/--dynamic`)

```bash
jelly tests/micro/classes.js -d cg.json
jelly --npm-test tests/mochatest -d cg.json
```

Implemented at `main.ts:190-259`. Behaviour:

1. Resolve `graalHome` from `--graal-home` or `$GRAAL_HOME`; `node` is `$graalHome/bin/node` if set,
   else plain `node`.
2. If `--test-graal`, probe with `node -e "process.exit(typeof Graal === 'object' ? 0 : -1)"` and abort
   with a diagnostic if the interpreter is not graal-nodejs.
3. Choose the command:
   - `--npm-test <dir>` → `npm test` in that directory with `NODE_ENV=test` (the comment at
     `main.ts:214` notes this is needed because `react-dom/test-utils`' `act` misbehaves in production
     mode); extra positional args are appended.
   - otherwise → `bin/node` shim with the entry file (path made relative to `cwd`) plus remaining args.
     `cwd` is `--basedir` if given, else the entry file's directory.
4. Spawn with `stdio: "inherit"` and environment `JELLY_OUT=<resolved -d path>`, `GRAAL_HOME`, and
   `PATH` prefixed with Jelly's `bin/`.
5. **Collect and merge**: every instrumented process writes `<JELLY_OUT>-<PID>`. `main.ts:245-254` scans
   the output directory, parses each such file as a `CallGraph`, deletes it, and writes
   `merge(cgs)` (`output/merge.ts`) to the requested path via `writeStreamedStringify`.

Extra arguments to the analyzed program go after `--`.

The alternative invocation documented in `README.md:193-199` bypasses `jelly` entirely:

```bash
PATH=$JELLY_HOME/bin:$PATH JELLY_OUT=cg.json node_modules/.bin/mocha
```

### 1.4 Mode 3 — Approximate interpretation only (`--approx-only`)

```bash
jelly --approx-only hints.json tests/helloworld/app.js
```

`main.ts:284-301`. Validates that the target ends in `.json`, constructs a `ProcessManager`
(`approx/processmanager.ts`), calls `p.analyzeFiles(files)`, and — in a `finally` block, so partial
results survive a crash — saves hints, optionally prints/saves approx diagnostics, and stops the child
process. The produced hints file is consumed later with `--approx-load`.

### 1.5 Mode 4 — TypeScript library usage (`--typescript-library-usage`)

`main.ts:303-309`. Constructs a `TypeScriptTypeInferrer` over the entry files and streams
`ts.libraryUsageToJSON(ts.getLibraryUsage())` to the target file. No pointer analysis. The output maps
package names to locations of AST nodes whose inferred type originates from that package
(`typescript/typeinferrer.ts:22-27`).

### 1.6 Mode 5 — Static analysis (default)

`main.ts:311-447`. This is the main path. Sequence:

1. **Extension validation** for `--callgraph-json`, `--dataflow-json` (fork), `--tokens-json`,
   `--diagnostics-json` (all must end in `.json`).
2. **Pattern/vulnerability loading**:
   - `--patterns`: `loadTapirDetectionPatternFiles` → `removeObsoletePatterns` → `convertTapirPatterns`;
     derive `globs` and `props`.
   - `--vulnerabilities`: parse the JSON array of `Vulnerability`, run `validateVulnerabilities` (errors
     are logged and exit with code −1 before any analysis; warnings are logged), build a
     `VulnerabilityDetector`, and union its patterns' globs/props into the same sets. (fork; upstream: no
     validation — the parsed JSON was cast and used directly.)
3. `setDefaultTrackedModules(globs)` and `setPatternProperties(...)` — see §13.1.
4. Create `Solver`, attach the vulnerability detector to `globalState`/`diagnostics`, and run
   `await analyzeFiles(files, solver)`.
5. Optionally construct a `TypeScriptTypeInferrer` if `--typescript`.
6. Collect vulnerability results, then emit every requested output (see §1.7).

**A sub-mode lives inside Mode 5:** `--modules-only`. It still walks the file worklist and parses each
file, but replaces constraint generation with `findModules(ast, ...)` (`analysis/modulefinder.ts`),
which only scans for `require`/`import`/`export` and resolves them. This yields the reachable package
and module sets very cheaply. All post-fixpoint patching is skipped (`analyzer.ts:124`).

### 1.7 Output actions in Mode 5 (`main.ts:359-446`), in execution order

| Option | Action | Implementation |
|---|---|---|
| `--vulnerabilities-full` | Log full vulnerability report | `vulnerabilitydetector.ts:294` |
| `--callstacks-json <f>` | Write `vr.paths` as JSON (fork: `[]` when there are no paths, e.g. without `-v`; upstream threw `ERR_INVALID_ARG_TYPE`) | `main.ts:363` |
| `-m, --callgraph-html <f>` | Cytoscape-style HTML call graph | `output/visualizer.ts` |
| `-a, --dataflow-html <f>` | HTML data-flow graph | `output/visualizer.ts` |
| *(disabled)* `-g` | Graphviz dot | `output/graphviz.ts` (CLI option commented out, `main.ts:69`) |
| `--callgraph` | Log call→function edges | `analysisstatereporter.ts:278` |
| `--tokens` | Log token sets per constraint variable | `analysisstatereporter.ts:290` |
| `--tokens-json <f>` | Stream token sets to JSON | `analysisstatereporter.ts:44` |
| `--largest` | Four "largest" reports | `analysisstatereporter.ts:499-573` |
| `-j, --callgraph-json <f>` | Call graph JSON | `analysisstatereporter.ts:86` |
| `--diagnostics-json <f>` | Diagnostics JSON | `analysisstatereporter.ts:477` |
| `--matches-file <f>` | Vulnerability matches JSON | `output/matchesfile.ts:72` |
| `--reachable-file <f>` | Reachable packages/modules JSON | `output/reachablefile.ts:101` |
| `--dataflow-json <f>` | Value-flow graph JSON (fork) | `output/dataflowfile.ts` (`saveDataFlow`) |
| `--parse-cache <dir>` | Log AST-cache statistics; evict if `parseCacheMaxMB` is set (fork) | `parsing/astcache.ts` (`reportAstCache`, `evictAstCache`) |
| `--modules-only` | Log packages and modules | `analysisstatereporter.ts:487` |
| `-s, --soundness <f>` | Compare against dynamic CG | `output/compare.ts:390` |
| `--patterns` | TAPIR pattern matching report | `patternmatching/tapirpatterns.ts:39` |
| `--api-usage` | API usage of external packages | `patternmatching/apiusage.ts:26` |
| `--api-exported` | Access paths of exported API | `patternmatching/apiexported.ts:29` |
| `--find-access-paths <loc>` | Access paths reaching a location | `apiexported.ts:159` |
| `--higher-order-functions` | Report higher-order functions | `analysisstatereporter.ts:579` |
| `--zeros` | Zero-callee calls, zero-caller functions | `analysisstatereporter.ts:322,431` |
| `--variable-kinds` | Constraint variable kind histogram | `analysisstatereporter.ts:606` |

---

## Part 2 — Complete CLI Option Reference

Declared in `src/main.ts:50-139` (commander); typed and defaulted in `src/options.ts:13-167`.
`setOptions` (`options.ts:186`) copies only *defined* values over the defaults, so a flag left out never
clobbers a programmatic setting — this matters for server mode and tests.

`parsePositiveInt` (`options.ts:176-184`) is used for `--timeout`, `--max-waves`, and
`--max-indirections` (fork: also `--parse-cache-max-mb`, `--approx-loop-limit` and `--approx-timeout`; the
fork adds `parseNonNegativeInt`, which also accepts `0`, for `--approx-module-timeout`). It is deliberately strict: the round-trip check `String(n) !== raw.trim()` rejects
`+5`, `05`, `5.0`, and `5abc`, which bare `parseInt` would silently accept.

### 2.1 Input selection and scoping

| Flag | Default | Meaning |
|---|---|---|
| `-b, --basedir <dir>` | auto-detect | Root for relative paths; module resolution never escapes it |
| `--include-packages <p...>` | undefined | Analyze only these dependency packages |
| `--exclude-packages <p...>` | undefined | Never analyze these packages |
| `--ignore-dependencies` | false | Analyze entry files only |
| `--ignore-unresolved` | false | Do not report unresolvable module errors |
| `--exclude-entries <glob...>` | undefined | Exclude files when a directory is given as entry |
| `--skip-tests` | false | Skip test-looking files/dirs during expansion |
| `--library` | false (true if in `node_modules`) | Treat the program as a library |
| `--max-file-size <bytes>` | undefined | Skip modules larger than this |
| `--tracked-modules <glob...>` | auto | Modules whose usage is tracked via access paths |

**Basedir auto-detection** (`misc/files.ts:203-227`): take the longest common prefix of the entry paths
(directories used as-is, files replaced by their dirname), then `findPackageJson` upward. If the result
sits inside a `node_modules` directory, the *enclosing* `node_modules` directory is used instead. If no
`package.json` is found anywhere, Jelly aborts with "Can't auto-detect basedir".

`resolveBaseDir()` (`options.ts:204`) then makes it absolute and symlink-free via `realpathSync`.

**Entry expansion** (`misc/files.ts:34-101`). Directories are walked recursively with these rules:

- Always skipped sub-directories: `node_modules`, `.git`, `.yarn`.
- Skipped when *not* inside `node_modules`: `out`, `build`, `dist`, `generated`, `compiled`.
- Skipped when inside `node_modules` **and** `--skip-tests`: `test`, `spec`, `__test__`.
- A sub-directory containing its own `package.json` is skipped unless inside `node_modules`.
- Files ordered before directories, then lexicographically, so traversal order is deterministic.
- Included extensions: `.js`, `.es`, `.mjs`, `.cjs` always; `.jsx`, `.ts`, `.tsx`, `.mts`, `.cts` when
  *not* inside `node_modules` or when given explicitly (fork; upstream: only outside `node_modules`);
  Node shebang files only when *not* inside `node_modules`.
- Always excluded: `.d.ts`; plus `.spec.js`/`.test.js` inside `node_modules` when `--skip-tests`.
- Symlinks are dereferenced and de-duplicated through a `visited` set.
- `--exclude-entries` is applied last via `micromatch.not`. `setOptions` rewrites each entry as `**/<p>`
  (`options.ts:195-197`), with an explicit empty-array workaround for a micromatch bug.

**Shebang detection** (`misc/files.ts:106`): read the first 256 bytes, require a `#!` prefix and the
substring `node` before the first newline.

### 2.2 Analysis control

| Flag | Default | Meaning |
|---|---|---|
| `-i, --timeout <s>` | undefined | Abort analysis after N seconds |
| `--max-waves <n>` | undefined | Cap fixpoint waves |
| `--max-indirections <n>` | undefined | Indirection bounding (ECOOP 2024) |
| `--full-indirection-bounding` | false | Also bound `CALL_METHOD`, `READ_BASE`, `READ_BASE_DYNAMIC` |
| `--no-cycle-elimination` | enabled | Disable SCC-based cycle elimination |
| `--no-natives` | enabled | Disable non-essential native models |
| `--eager-propagation` | false | Run `propagate()` after each module instead of after the batch |
| `--no-interops` | enabled | Disable models of module-interop helper functions |
| `--proto` | false | Model assignments to `__proto__` |
| `--obj-spread` | false | Model `{...obj}` |
| `--native-overwrites` | false | Allow overwriting native object properties |
| `--ignore-imprecise-native-calls` | false | Skip native calls whose callee set exceeds 2 tokens |
| `--warnings-unsupported` | false | Print warnings about unsupported features |

### 2.3 Patching heuristics

| Flag | Default | Effect |
|---|---|---|
| `--no-patch-escaping` | enabled | Disable escape-analysis patching |
| `--patch-dynamics` | **false** | Enable dynamic-property-access patching |
| `--patch-method-calls` | **false** | Enable method-call patching |
| `--no-patch-this` | enabled | Disable `this` patching |

Note the asymmetry: escaping and `this` patching are **on** by default; dynamics and method-call
patching are **off**.

### 2.4 Approximate interpretation

| Flag | Meaning |
|---|---|
| `--approx` | Run approximate interpretation interleaved with static analysis |
| `--approx-only <file>` | Only run approximate interpretation; write hints |
| `--approx-load <file>` | Load pre-computed hints, no interpretation |
| `--approx-loop-limit <n>` | (fork) Loop-iteration budget per module (default 2500, upstream's hardcoded `LOOP_COUNT_LIMIT`) |
| `--approx-timeout <s>` | (fork) Cap total interpretation time, then continue with the hints collected so far |
| `--approx-module-timeout <s>` | (fork) Per-module watchdog (default 120, `0` disables); when it fires the child is SIGKILLed and approx is off for all remaining modules |

(fork) The environment variable `JELLY_APPROX_MAX_OLD_SPACE_MB` sets `--max-old-space-size` for the
forked interpreter child only (`approx/processmanager.ts`, `approxExecArgv`).

`--approx` and `--approx-load` both cause `a.approx = new ProcessManager(a)` and
`a.patching = new Patching(...)` in `analyzer.ts:30-34`. Only `--approx` actually executes modules.

### 2.5 Dynamic analysis

| Flag | Meaning |
|---|---|
| `-d, --dynamic <file>` | Generate dynamic call graph (Mode 2) |
| `-n, --graal-home <dir>` | GraalVM home (default `$GRAAL_HOME`) |
| `--npm-test <dir>` | Run `npm test` instead of `node` |
| `--test-graal` | Verify `node` really is graal-nodejs |

### 2.6 Call graph content switches

All four default to **on**; each `--no-*` form omits a class of edges.

| Flag | Omits |
|---|---|
| `--no-callgraph-implicit` | Implicit getter/setter calls (`registerCallEdge` `accessor` kind) |
| `--no-callgraph-native` | Calls to/from known native functions |
| `--no-callgraph-require` | `require`/`import` module-loading edges |
| `--no-callgraph-external` | Heuristic external-callback edges |

Enforced in `fragmentstate.ts:379-381` (`registerCallEdge`), `:410` (`registerCall`), and `:447`
(`registerRequireCall`). Each has a `TODO` noting incompleteness: implicit `valueOf`/`toString` calls are
not yet included; native *functions themselves* are not included, only callbacks from them; and require
edges only work for successfully resolved modules.

### 2.7 Output

| Flag | Output |
|---|---|
| `-j, --callgraph-json <f>` | Call graph JSON (`typings/callgraph.ts` format) |
| `-m, --callgraph-html <f>` | HTML call graph visualization |
| `-a, --dataflow-html <f>` | HTML data-flow graph |
| `--dataflow-json <f>` | (fork) Solved value-flow graph as JSON (`typings/dataflow.ts` schema) |
| `-s, --soundness <f>` | Compare computed CG against a recorded dynamic CG |
| `--reachability` | Add reachability metric to comparison |
| `--callgraph` | Log the call graph |
| `--tokens`, `--tokens-json <f>` | Token sets |
| `--largest` | Largest token sets / subset out-degrees / tokens×edges / most-called functions |
| `--diagnostics`, `--diagnostics-json <f>` | Internal solver statistics |
| `--matches-file <f>` | Vulnerability matches JSON |
| `--reachable-file <f>` | Reachable packages/modules JSON |
| `--callstacks-json <f>` | Vulnerability call stacks |
| `--variable-kinds` | Constraint variable kind histogram |
| `--zeros` | Zero-callee calls and zero-caller functions |
| `--higher-order-functions` | Higher-order function report |
| `--modules-only` | Reachable packages/modules only, no pointer analysis |

### 2.8 Pattern matching and vulnerabilities

| Flag | Meaning |
|---|---|
| `-p, --patterns <f...>` | TAPIR detection pattern files |
| `-v, --vulnerabilities <f>` | Vulnerability descriptors (OSV or npm-audit JSON) |
| `--vulnerabilities-full` | Full vulnerability report |
| `--external-matches` | Enable pattern matches originating in external code |
| `--typescript` | Enable TypeScript type inference (with `-p`) |
| `--api-usage` | Report API usage of external packages (implies `--ignore-dependencies`) |
| `--api-exported` | Report the exported API of modules |
| `--find-access-paths <file:line>` | Access paths that may reach a source location |

### 2.9 Miscellaneous

| Flag | Meaning |
|---|---|
| `-f, --logfile <f>` | Log to file |
| `-l, --loglevel <lvl>` | `debug`/`verbose`/`info`/`warn`/`error` |
| `--no-print-progress` | Suppress progress information |
| `--no-tty` | Suppress TTY solver progress |
| `--gc` | Enable GC for accurate memory reporting (respawns with `--expose-gc`) |
| `--parse-cache <dir>` | (fork) Persistent cache of `parseAndDesugar` output |
| `--parse-cache-max-mb <mb>` | (fork) Intended LRU eviction bound for that cache; currently has no effect from the CLI, because commander stores it as `parseCacheMaxMb` while `options` declares `parseCacheMaxMB` |

### 2.10 Hidden / non-CLI options

These exist in the `options` object but have no CLI flag (they are reachable via server mode or tests):
`callgraphGraphviz`, `graphvizElideFunctions`, `graphvizPackages`, `dependenciesOnly`, `loglevelServer`,
`tty`. The Graphviz CLI flags are commented out at `main.ts:69,75-77`.

---

## Part 3 — The Analysis Pipeline

`analyzeFiles(files, solver)` in `src/analysis/analyzer.ts:25-242` is the single entry point used by
`main.ts`, `server.ts`, and every test.

### 3.1 Setup (`analyzer.ts:26-52`)

1. `new Timer()`; `resolveBaseDir()`.
2. If `--approx` or `--approx-load`: create `ProcessManager`, `Patching`, and `PatchingDiagnostics`.
3. `buildGlobalNatives(solver)` installs the ECMAScript and Node.js models into the global scope and
   returns `globalSpecialNatives`.
4. Each entry file is resolved against `basedir`, added to `entryFiles`, and passed to
   `reachedFile(file, /*entry*/ true)`. The comment at `analyzer.ts:47` notes entry packages must be
   registered *before* `approx.add`, because loaded hints reference module names.
5. If `--approx-load`, parse the hints JSON and feed it to `approx.add(...)`.

### 3.2 The double worklist loop (`analyzer.ts:54-157`)

```
while (pendingFiles nonempty)                    # outer: patching may reach new files
    while (pendingFiles nonempty)                # inner: module analysis
        for file in pendingFiles                 # Worklist generator drains as it iterates
            ...analyze one module...
        await solver.propagate("Analyzing")      # fixpoint
        solver.updateDiagnostics()
    if not modulesOnly:
        escape patching        -> propagate("Escape patching")
        approx patching        -> propagate("Approximate patching")
        heuristic patching     -> propagate("Extra patching")
        solver.updateDiagnostics()
```

`pendingFiles` is a `Worklist<FilePath>` (`misc/worklist.ts`), a singly-linked FIFO whose iterator
dequeues as it yields — so items enqueued *during* iteration are picked up in the same pass.

### 3.3 Per-module processing (`analyzer.ts:56-117`)

For each file pulled off the worklist:

1. `moduleInfo = a.getModuleInfo(file)`.
2. `d.modules++` — a true counter. (fork; upstream: this step also assigned `d.packages =
   a.packageInfos.size`, a snapshot overwritten each iteration, so a package discovered by the very last
   analyzed module whose own modules are all ignored was missing from the printed count. The fork assigns
   `d.packages` and `d.packagesAnalyzed` once, at reporting time — see §17.1.)
3. Progress line `Analyzing module <m> (<n>)` unless `--modules-only` or `--no-print-progress`.
4. `readFileSync(file, "utf8")` — the `TODO` at `analyzer.ts:64` flags the UTF-8 assumption.
5. `parseAndDesugar(str, file, fragmentState)`. On failure the file is pushed to `filesWithParseErrors`
   and skipped.
6. `moduleInfo.loc = ast.program.loc` — this is what makes a module "analyzed"; code elsewhere tests
   `m.loc` to distinguish analyzed from merely-reached modules.
7. Code-size accounting: `d.codeSize`, and either `d.codeSizeMain` (entry package) or
   `d.codeSizeDependencies`.
8. If `--approx` and the module has not already been dynamically visited, `await approx.execute(file)`.
9. Either `findModules(...)` (`--modules-only`, with a timeout check every 16 modules) **or**
   `preprocessAst(ast, moduleInfo)` followed by
   `visit(ast, new Operations(moduleInfo, solver, buildModuleNatives(...)))`.
10. If `--eager-propagation`, propagate immediately and log the time and token delta for this module.
11. `ast.tokens = undefined` to let the parser token array be collected.

### 3.4 Post-fixpoint patching rounds (`analyzer.ts:124-156`)

Each round is timed into a distinct diagnostics counter and followed by its own `propagate` phase:

| Round | Condition | Function | Timer field |
|---|---|---|---|
| Escape analysis | `options.patchEscaping` | `findEscapingObjects(allModules, solver)` | `totalEscapePatchingTime` |
| Approx hints | `--approx` or `--approx-load` | `a.patching.patch(solver)` | `totalApproxPatchingTime` |
| Heuristics | any of `patchDynamics`/`patchMethodCalls`/`patchThis` | in that order | `totalOtherPatchingTime` |

Because patching can add tokens that resolve previously-unresolved `require` calls, the **outer** loop
repeats until no files are pending.

### 3.5 Termination, exceptions, finalization (`analyzer.ts:160-242`)

- After the loops, `reportUnhandledDynamicPropertyWrites()` and `...Reads()` emit warnings.
- `TimeoutException` sets `d.timeout`; `AbortedException` sets `d.aborted`. Any other exception
  propagates. Either way the analysis then reports **partial, unsound** results rather than failing.
- `finally`: stop the approx child process and capture its diagnostics.
- Warnings are emitted for timeout, abort, wave-limit, and indirection-limit.
- `finalizeCallEdges(solver)` collects the final call graph (§3.6).
- Statistics are computed and logged (§17).

### 3.6 `finalizeCallEdges` (`analysis/finalization.ts`)

Two jobs:

1. **Ordinary calls, only when the analysis was cut short** (`d.aborted || d.timeout || waveLimitReached
   || indirectionsLimitReached`): walk every registered call location, take its callee constraint
   variables, and register edges for every `FunctionToken` found. During a normal complete run this is
   unnecessary because edges were registered incrementally by the listeners.
2. **Getter calls** (always): build `base-var × prop → [(node, enclosing)]`, expand each base token
   through its `AncestorsVar` (prototype chain), find `ObjectPropertyVar`s with `accessor === "get"`,
   and for each zero-parameter `FunctionToken` in such a getter register an *accessor* call and call
   edge. Getters are collected from both `f.vars` and `f.redirections.keys()` so cycle-eliminated
   variables are not missed.

Timed into `d.finalizationTime`.

---

## Part 4 — Core Analysis Theory and State

### 4.1 The constraint system

The analysis is an **Andersen-style inclusion (subset) constraint system**:

- **Constraint variables** are the "left-hand sides" — abstractions of program locations that hold
  values (expressions, object properties, function returns, `this`, …).
- **Tokens** are abstract values (functions, allocation sites, native objects, coarse package objects,
  access paths).
- **Base constraints**: `t ∈ ⟦v⟧` (`addTokenConstraint`) and `⟦v1⟧ ⊆ ⟦v2⟧` (`addSubsetConstraint`).
- **Universally quantified (conditional) constraints**: `∀ t ∈ ⟦v⟧: <generate more constraints>`
  (`addForAllTokensConstraint`), which is how calls, property reads/writes, and native models are
  expressed.

The analysis is **flow-insensitive** (no ordering of statements) and **context-insensitive** (one
summary per function; parameters and returns are merged across all call sites). Allocation-site
abstraction gives one token per syntactic allocation expression.

### 4.2 `GlobalState` (`analysis/globalstate.ts`)

Holds everything shared across the whole run and, critically, **all canonicalization**. Pointer equality
of canonical objects is relied on everywhere in the solver.

Canonicalization maps (`globalstate.ts:42-80`):

| Map | Keyed by | For |
|---|---|---|
| `canonicalConstraintVars` | `v.toString()` | generic fallback |
| `canonicalNodeVars` | AST node (WeakMap) | `NodeVar` |
| `canonicalAncestorVars` | token (WeakMap) | `AncestorsVar` |
| `canonicalReturnVar` / `canonicalThisVar` / `canonicalArgumentsVar` | `Function` (WeakMap) | resp. vars |
| `canonicalObjectPropertyVar` | token → prop → accessor | `ObjectPropertyVar` |
| `canonicalTokens` | `t.toString()` | tokens generally |
| `canonicalNativeObjectTokens` | name | module-less `NativeObjectToken` |
| `canonicalUnknown/IgnoredAccessPathToken` | — | the two singleton access-path tokens |
| `canonicalAccessPaths` | `ap.toString()` | access paths |

`canonicalizeVar` assigns each canonical variable a dense `index` and pushes it into `a.vars`;
`canonicalizeToken` does the same into `a.tokens` and computes `t.hash = strHash(t.toString())`. Those
indices are what make the `ArrayMap` family (§4.6) possible, and the hashes feed listener IDs (§6.3).

Other global state: `packageInfos` (keyed `name@version`), `moduleInfosByPath`, `moduleInfos` (keyed by
`ModuleInfo.toString()`), `dummyModuleInfos`, `functionInfos` (keyed by `Function` AST node),
`entryFiles`, `pendingFiles`, `filesWithParseErrors`, `filesAnalyzed`, `timeoutTimer`,
`packageJsonInfos` cache, `tsModuleResolver`, `globalSpecialNatives`, `approx`, `patching`,
`vulnerabilities`.

### 4.3 `FragmentState` (`analysis/fragmentstate.ts`)

Owns the constraint graph itself and all derived analysis facts. Key fields:

**Solution and graph**
- `tokens: ArrayMap<ConstraintVar, RepresentativeVar, Token | Set<Token>>` — *hybrid representation*:
  a singleton set is stored as a bare `Token`, larger sets as an ES `Set`. This is a deliberate memory
  optimization; `addToken` (`:793`) upgrades singleton→Set on the second distinct token.
- `vars: Set<RepresentativeVar>` — all non-redirected variables with tokens, edges, or listeners.
- `redirections: Map<ConstraintVar, ConstraintVar>` — cycle-elimination indirection.
- `subsetEdges` / `reverseSubsetEdges` — `ArrayMapSet`.
- `numberOfTokens`, `numberOfSubsetEdges` — statistics.

**Listeners**
- `tokenListeners` (unbounded) and `tokenListeners2` (indirection-bounded) — `ArrayMapMap` from variable
  to `ListenerID → (t: Token) => void`.
- `arrayEntriesListeners`, `objectPropertiesListeners` — keyed by token.
- `listenersProcessed: Map<ListenerID, Set<Token>>` — dedup of (listener, token) pairs.
- `postponedListenerCalls`, `postponedListenerCalls2` — the two queues drained by `propagate`.

**Object structure**
- `arrayEntries: ArrayMapSet<Token, ArrayToken, string>` — known numeric indices.
- `objectProperties: ArrayMapSet<Token, ObjectPropertyVarObj, string>` — known property names.

**Call graph**
- `functionToFunction`, `callToFunction`, `callToFunctionOrModule`, `callToContainingFunction`,
  `callToCalleeVars`, `callToModule`, `requireGraph`.
- `callLocations`, `nativeCallLocations`, `externalCallLocations`.
- `numberOfFunctionToFunctionEdges`, `numberOfCallToFunctionEdges`.
- `artificialFunctions` — locations that `dyn.ts` synthesizes and that soundness testing must ignore.

**Pattern-matcher support**
- `moduleAccessPaths`, `propertyReadAccessPaths`, `propertyWriteAccessPaths`, `callResultAccessPaths`,
  `componentAccessPaths`, `importDeclRefs`, `callsWithUnusedResult`,
  `callsWithResultMaybeUsedAsPromise`, `invokedExpressions`.

**Patching support**
- `maybeEscaping`, `maybeEscapingToExternal`, `maybeEmptyPropertyReads`, `dynamicPropertyWrites`,
  `maybeEmptyMethodCalls`, `unhandledDynamicPropertyReads`, `unhandledDynamicPropertyWrites`,
  `functionTokens`, `processedReadResultVars`, `functionsWithArguments`, `functionParameters`,
  `externalCallbacksProcessed`.

**Diagnostics**
- `errors`, `warnings`, `warningsUnsupported` — all `Map<Node|undefined, string | Set<string>>` using the
  hybrid-set helpers, so duplicates are suppressed cheaply.

### 4.4 `RepresentativeVar` — the branded type

`fragmentstate.ts:44-74`. A **branded subtype**:

```ts
export type RepresentativeVar = ConstraintVar & { readonly __repr: unique symbol };
```

Obtained only via `f.getRepresentative(v)` or the type guard `f.isRepresentative(v)`. Every solver API
that requires a representative takes `RepresentativeVar`, so passing a redirected variable is a
*compile-time* error. Documented shortcoming: `solver.redirect(v, rep)` invalidates the invariant for
`v`, and TypeScript has no affine types to express that — callers must not reuse `v` afterwards.
This is described in the source as "the main compile-time defense against a whole class of solver bugs";
the test suite additionally checks the invariant at runtime (§18.3).

`getRepresentative` (`:645`) walks the redirection chain, asserts the chain is shorter than 100, and
**path-compresses** every intermediate node it passed.

### 4.5 Package, module, and function info (`analysis/infos.ts`)

| Class | Identity | Notes |
|---|---|---|
| `PackageInfo` | `name@version` | holds `modules`, `directDependencies`, `dir`, `main`, `exports` regex, `isEntry` |
| `ModuleInfo` | `(packageInfo, relativePath)` | `toString()` = `winston@3.18.3:lib/winston/logger.js`; holds `functions`, `loc`, `directDependents`, `isEntry`, `isIncluded`, `hash` |
| `DummyModuleInfo` | require string | for modules that could not be resolved |
| `FunctionInfo` | `(module, loc, name)` | holds nested `functions`, `isDummyConstructor` |

`ModuleInfo.getOfficialName()` returns the package name when the module *is* the package main, else
`<pkg>/<relativePath>` with `/index.js`, `.js`, `.mjs` stripped by `normalizeModuleName`
(`infos.ts:27-31`).

### 4.6 `ArrayMap` family (`misc/arraymap.ts`)

`ArrayMap<KS, K extends Indexed & KS, V>` stores values in a plain array indexed by `k.index`, with the
key domain supplied as a shared array (`a.vars` or `a.tokens`). `ArrayMapSet` and `ArrayMapMap` add
`getSet`/`getMap` auto-vivification. This trades a dense array for hash-map overhead — memory footprint
is a real constraint on large analyses, and these structures plus the hybrid sets in `misc/util.ts` are
used pervasively instead of ad-hoc nested maps.

---

## Part 5 — Constraint Variables, Tokens, Access Paths

### 5.1 Constraint variables (`analysis/constraintvars.ts`)

| Class | `toString()` | Represents |
|---|---|---|
| `NodeVar` | `nodeToString(node)` | value of an AST expression / declared identifier |
| `ObjectPropertyVar` | `[(get)|(set)]obj.prop` | a property of an abstract object |
| `FunctionReturnVar` | `Return[loc]` | all return values of a function |
| `ThisVar` | `This[loc]` | `this` inside a function |
| `ArgumentsVar` | `Arguments[loc]` | the `arguments` object of a function or module |
| `IntermediateVar` | `#label[loc]` | temporary results (e.g. `#import`) |
| `AncestorsVar` | `Ancestors[t]` | reflexive-transitive prototype chain of token `t` |
| `ReadResultVar` | `ReadResult[t.prop]` | cached result of a prototype-chain property read |

`ObjectPropertyVarObj` = `AllocationSiteToken | FunctionToken | NativeObjectToken | PackageObjectToken`
— i.e. every token except `AccessPathToken` (`isObjectPropertyVarObj`, `:84`).

**`ObjectPropertyVar.make` must go through the solver** (`:105-110`): it calls `solver.addObjectProperty`
and, for arrays, `solver.addArrayEntry`, so that property/array-entry listeners fire. The constructor is
private to enforce this. `ConstraintVarProducer.objPropVar` is the canonical entry point
(`constraintvarproducer.ts:104`).

`getKind()` (used by `--variable-kinds`) returns the class name, except `NodeVar`, which returns
`Identifier[<binding kind>]` for identifiers (var/let/const/param/…) and the node type otherwise.

### 5.2 `ConstraintVarProducer` (`analysis/constraintvarproducer.ts`)

The factory used by the AST visitor. Important behaviours:

- `expVar2` (`:61`) unwraps `ParenthesizedExpression`; returns `undefined` for JSX identifiers starting
  with a lowercase letter (HTML tags), for `undefined` when unbound, and for numeric/bigint/null/boolean
  /string literals and unary/binary/update expressions — *"those expressions never evaluate to functions
  or objects and can safely be skipped"*. Note the explicit comment that string literals are currently
  skipped.
- `identVar2` (`:87`) resolves through Babel's scope: a bound identifier maps to a `NodeVar` on its
  **declaration** node; unbound `arguments` maps to the enclosing non-arrow function's `ArgumentsVar`;
  any other unbound name maps to `globalThis.<name>` and is flagged `unbound: true`.
- `Operations.expVar` (`operations.ts:136`) wraps this: for an unbound identifier that is not a native
  global, it adds `@Unknown ∈ ⟦X⟧`, modelling the possibility that unknown code declares that global.

### 5.3 Tokens (`analysis/tokens.ts`)

```
Token
├── FunctionToken           Function[loc]                 function objects
├── AllocationSiteToken     <Kind>[loc]                   objects with an allocation site
│   ├── ObjectToken         Object[loc]
│   ├── PrototypeToken      Prototype[loc]                a function's .prototype object
│   └── ArrayToken          Array[loc]
├── NativeObjectToken       %name[module]                 native/global objects, may carry `invoke`
├── PackageObjectToken      *[pkg]  or  *(Kind)[pkg]      unknown values of a package (coarse fallback)
└── AccessPathToken         @<accesspath>                 values from non-analyzed code
```

`ObjectKind` (`tokens.ts:57`):
`"Object" | "Array" | "Map" | "Set" | "WeakMap" | "WeakSet" | "WeakRef" | "Iterator" | "Generator" |
"RegExp" | "Date" | "Promise" | "PromiseResolve" | "PromiseReject" | "Error" | "Prototype"` plus the
`IteratorKind` refinements `ArrayKeys | ArrayValues | ArrayEntries | SetValues | SetEntries | MapKeys |
MapValues | MapEntries`.

Documented modelling decisions (`tokens.ts:44-56`):
- `Iterator` conflates Iterator, Iterable, IterableIterator and IteratorResult. It has a `value`
  property holding the iterated values and a `next` method returning the abstract object itself.
- `Generator` is a subclass of `Iterator` and covers both sync and async generators.
- `PromiseResolve`/`PromiseReject` represent the `resolve`/`reject` arguments of a promise executor and
  **share the allocation site of their promise**.
- `Prototype` represents prototype objects associated with functions.

Constructor assertions enforce that `Array`, `Object`, and `Prototype` kinds are only created through
their dedicated subclasses (`tokens.ts:69-71`).

`NativeObjectToken` carries an optional `moduleInfo` (module-scoped natives such as `exports`, `module`,
`require`), an optional `invoke: NativeFunctionAnalyzer` (the model of calling it), and a `constr` flag
(may be used with `new`).

`PackageObjectToken` is the **coarse abstraction**: "some unknown value belonging to package P". It is
the fallback when the analysis gives up on tracking individual objects, which makes the package boundary
literally a precision knob.

### 5.4 Access paths (`analysis/accesspaths.ts`)

| Class | Rendering | Meaning |
|---|---|---|
| `ModuleAccessPath` | `<name@version(requireName)>` | `module.exports` of / `require(...)` result for a module |
| `PropertyAccessPath` | `<base>.prop` | property of an access-path value |
| `CallResultAccessPath` | `<caller>()` | result of calling an access-path value |
| `ComponentAccessPath` | `<component><>` | result of instantiating a JSX component |
| `IgnoredAccessPath` | `Ignored` | values from ignored modules (singleton) |
| `UnknownAccessPath` | `Unknown` | wholly unknown values (singleton) |

`ModuleAccessPath` only records the require name when it is non-relative *and* differs from the module's
official name (`accesspaths.ts:27`).

**Access-path abstraction in `Solver.addAccessPath`** (`solver.ts:220-247`) is subtle and central to
pattern matching:

- `abstractProp` is true when the path is a `PropertyAccessPath`, the property is *not* in
  `patternProperties`, and it is not the `default` property of a module access path.
- If the sub-path is `Ignored`, the whole thing collapses to `Ignored`.
- If the sub-path is `Unknown` and the new path is a call result, a component, or an abstracted property,
  it collapses to `Unknown`.
- Otherwise, an abstracted property becomes `base.?`.
- The token is **not** added when the destination is a `NodeVar` on an `AssignmentExpression` — writes
  are recorded separately in `propertyWriteAccessPaths`.
- Non-`Unknown`, non-`Ignored` paths at `NodeVar`s (or at the `#import` `IntermediateVar`) are recorded
  into the four pattern-matcher maps, keyed by the *sub*-path.

This is what keeps access-path growth bounded on real programs: only properties named in the loaded
patterns are tracked precisely; everything else degenerates to `?` or `Unknown`.

---

## Part 6 — The Solver

`src/analysis/solver.ts`.

### 6.1 Constraint API

| Method | Constraint |
|---|---|
| `addTokenConstraint(t, to)` | `t ∈ ⟦to⟧` |
| `addSubsetConstraint(from, to)` | `⟦from⟧ ⊆ ⟦to⟧` |
| `addSubsetEdge(fromRep, toRep)` | low-level edge insertion + immediate token propagation |
| `addAccessPath(ap, to, node?, encl?, subap?)` | access-path token + pattern-matcher bookkeeping |
| `addForAllTokensConstraint(v, key, opts, listener)` | `∀ t ∈ ⟦v⟧: listener(t)` |
| `addForAllAncestorsConstraint(t, key, opts, listener)` | `∀ ancestors a of t (reflexive): listener(a)` |
| `addForAllArrayEntriesConstraint(t, key, n, listener)` | `∀ numeric index i of array t: listener(i)` |
| `addForAllObjectPropertiesConstraint(t, key, n, listener)` | `∀ property p of t: listener(p)` |
| `addInherits(child, parent)` | `parent ∈ ⟦child.[[Prototype]]⟧` (or subset if parent is a var) |
| `addObjectProperty(t, prop)` / `addArrayEntry(a, prop)` | register structure + notify listeners |

`addSubsetEdge` (`:286`) does more than insert an edge: it updates both directions, bumps
`numberOfSubsetEdges`, marks `fromRep` in `nodesWithNewEdges` when cycle elimination is enabled, and
**immediately propagates** the source's existing tokens to the target.

`isIgnoredVar` (`:795`) suppresses constraints on getters/setters of module-less native objects — those
are never real accessors.

### 6.2 `addInherits` and the ancestors mechanism

The prototype chain is modelled as data flow into an internal property:

- `INTERNAL_PROTOTYPE()` is `"__proto__"` when `--proto` is set, else `"%[[Prototype]]"`
  (`natives/ecmascript.ts:71`). Under the default it is treated as an *internal* property and hidden
  from property enumeration (`isInternalProperty`, `:87`).
- `addObjectProperty` (`solver.ts:596`) installs, the first time an object gains an
  `INTERNAL_PROTOTYPE` property, the constraint
  `∀ b ∈ ⟦a.[[Prototype]]⟧: {b} ∪ Ancestors(b) ⊆ Ancestors(a)` under `TokenListener.ANCESTORS` keyed by
  the token `a`. This makes `AncestorsVar` compute the reflexive-transitive closure.
- `addForAllAncestorsConstraint` (`:432`) registers a listener on `Ancestors[t]` **and** immediately
  fires it for `t` itself (reflexivity) and for the built-in prototypes implied by the token's kind:
  `Object.prototype` for objects/prototypes; `Array.prototype`+`Object.prototype` for arrays;
  `Function.prototype`+`Object.prototype` for functions; and the matching `<Kind>.prototype` for
  Promise, Date, RegExp, Error, Map, Set, WeakMap, WeakSet, WeakRef; `PromiseResolve`/`PromiseReject`
  get `Function.prototype`. All allocation-site tokens additionally get `Object.prototype`.

### 6.3 Listener identity — the critical invariant

Every universally-quantified constraint is registered with a `TokenListener` key plus optional
node/token/string components:

```ts
export type ListenerKey = {l: TokenListener, n?: Node, t?: Token, s?: string};
```

`getListenerID` (`solver.ts:328-342`) folds these into a `bigint`:

```
id  = (token.hash) + getNodeHash(node)          // additive
id ^= strHash(s)                                 // xor
id  = (id << 16n) | BigInt(listenerEnumValue)    // enum in the low 16 bits
```

**The contract**: *the listener key must uniquely determine the closure, including its free variables.*
`checkListenerIDCollision` (`:313`) verifies at runtime that a given ID is always associated with the
same key tuple and logs `Error: Hash collision in getListenerID ...` otherwise. This is why
`analysis/listeners.ts` contains one enum constant per registration site, including `_2`/`_3` suffixed
variants (e.g. `NATIVE_INVOKE_CALLBACK2`, `NATIVE_ASSIGN_PROPERTIES3`). **When adding a new universally
quantified constraint, add a new `TokenListener` constant rather than reusing an existing one.**

Duplicate notification is prevented by `listenersProcessed: Map<ListenerID, Set<Token>>` — a listener is
invoked at most once per token (`callTokenListener`, `:403`).

### 6.4 The `TokenListener` enum (`analysis/listeners.ts`)

All 56 constants, grouped by purpose:

**Calls** — `CALL_BASE` (base of a method call), `CALL_METHOD` (callee of a method call),
`CALL_FUNCTION` (callee of a plain call), `CALL_REQUIRE` (callee of a direct `require`),
`CALL_EXTERNAL` (arguments passed to an external function).

**Property reads** — `READ_BASE`, `READ_BASE_DYNAMIC`, `READ_GETTER`, `READ_GETTER_THIS`,
`READ_ANCESTORS`, `READ_ITERATOR_VALUE`.

**Property writes** — `WRITE_BASE`, `WRITE_BASE_DYNAMIC`, `WRITE_SETTER`, `WRITE_SETTER_THIS`,
`WRITE_ANCESTORS`, `WRITE_OBJECT_PATTERN_REST`, `WRITE_OBJECT_PATTERN_REST_PROPERTIES`,
`WRITE_ARRAY_PATTERN_REST`, `WRITE_ARRAY_PATTERN_REST_ARRAY`, `WRITE_REQUIRE_EXTENSIONS`.

**Modules and classes** — `IMPORT_BASE`, `EXPORT_BASE`, `ANCESTORS`, `CLASS_FIELD`, `EXTENDS`,
`OBJECT_SPREAD`.

**Promises** — `CALL_PROMISE_EXECUTOR`, `CALL_PROMISE_RESOLVE`, `CALL_PROMISE_ONFULFILLED`,
`CALL_PROMISE_ONREJECTED`, `CALL_PROMISE_ONFINALLY`, `MAKE_PROMISE_RESOLVE`, `MAKE_PROMISE_REJECT`,
`MAKE_PROMISE_ALL`, `MAKE_PROMISE_ALLSETTLED`, `MAKE_PROMISE_ANY`, `MAKE_PROMISE_RACE`, `AWAIT`.

**JSX** — `JSX_ELEMENT`.

**Natives** — `NATIVE_INVOKE_CALLBACK`, `NATIVE_INVOKE_CALLBACK2`, `NATIVE_INVOKE_CALL_APPLY2`,
`NATIVE_INVOKE_CALL_APPLY3`, `NATIVE_ASSIGN_PROPERTIES`, `NATIVE_ASSIGN_PROPERTIES2`,
`NATIVE_ASSIGN_PROPERTIES3`, `NATIVE_OBJECT_DEFINE_PROPERTY`, `NATIVE_OBJECT_DEFINE_PROPERTIES`,
`NATIVE_ASSIGN_ITERATOR_MAP_VALUE_PAIRS`, `NATIVE_ASSIGN_BASE_ARRAY_ARRAY_VALUE_TO_ARRAY`,
`NATIVE_RETURN_PROTOTYPE_OF`, `NATIVE_SET_PROTOTYPE_OF`, `NATIVE_INVOKE_CALL_NATIVE`,
`NATIVE_INVOKE_APPLY_NATIVE`, `NATIVE_FLATMAP_FLATTEN`.

### 6.5 The fixpoint loop — `propagate(phase)` (`solver.ts:803-943`)

Phases are named: `"Initializing" | "Analyzing" | "Escape patching" | "Approximate patching" |
"Extra patching" | "Testing"`.

The loop runs while any of the three worklists is non-empty:
`unprocessedTokens`, `postponedListenerCalls`, `postponedListenerCalls2`.

Each iteration is a **wave**:

1. **Wave limit check.** If `--max-waves` is exceeded: warn, increment `d.waveLimitReached`, clear
   `unprocessedTokens`, `nodesWithNewEdges`, and `postponedListenerCalls`, and break.
2. **Token propagation.** Two strategies:
   - **With cycle elimination** — triggered only when `numberOfSubsetEdges >= 100`
     (`CYCLE_ELIMINATION_MINIMUM`) **and** `>= 1.2 × prevNumEdges` (`CYCLE_ELIMINATION_FACTOR`).
     Collect the representatives of `nodesWithNewEdges`, run `nuutila` (§6.7) over the subset graph,
     `redirect` each node to its SCC representative, then process tokens for the SCC representatives in
     **reverse topological order** (`for i = reps.length-1 down to 0`), then handle any remaining
     unprocessed tokens outside the sub-graph reachable via new edges. Times are accumulated into
     `totalCycleEliminationTime` and `totalPropagationTime`.
   - **Without** — simply iterate `unprocessedTokens.keys()` calling `processTokens(v)`.
   An assertion after this step guarantees the token worklist is empty and the counter agrees.
3. **Unbounded listener calls.** If `postponedListenerCalls` is non-empty, drain it *including calls
   created during the drain* (the loop iterates the growing array), then reset its length. This is one
   `listenerNotificationRounds` tick.
4. **Bounded listener calls** (only when the unbounded queue is empty). If `--max-indirections` is set
   and the current **round** exceeds it, increment `d.indirectionsLimitReached` and clear all worklists.
   Otherwise snapshot `postponedListenerCalls2` into a local array, clear the queue, and run the
   snapshot — so calls created during this round are deferred to the *next* round. Then `round++` and,
   at verbose level or with `--diagnostics --print-progress`, log
   `Round N completed after ... (call edges, vars, tokens, subsets)`.

`processTokens(v)` (`:744`) pops the pending token list for `v`, propagates it along every outgoing
subset edge, and notifies both listener maps.

**Abort/timeout checkpoints.** `incrementPropagations` checks the timeout and prints diagnostics every
100 propagations; the listener drains check every 100 calls; `checkAbort(throttle=true)` yields to the
event loop with `await setImmediate()` only after 10 000 additional propagations, giving server mode a
chance to process an abort request without slowing the solver.

### 6.6 Indirection bounding (`--max-indirections`)

Reference [5] in the README (ECOOP 2024). Mechanism:

`addForAllTokensConstraintPrivate` (`solver.ts:360-398`) routes a listener into the **bounded** map
`tokenListeners2` instead of `tokenListeners` when `options.maxIndirections !== undefined` and the key is:

- `CALL_FUNCTION`, `WRITE_BASE`, or `WRITE_BASE_DYNAMIC` — always;
- plus `CALL_METHOD`, `READ_BASE`, `READ_BASE_DYNAMIC` when `--full-indirection-bounding`.

Because bounded listener calls are drained one *round* at a time (and only when no unbounded work
remains), the number of rounds directly bounds how many levels of function-call/property-write
indirection the analysis will follow. Exceeding the bound truncates the analysis and sets
`indirectionsLimitReached`, which in turn makes `finalizeCallEdges` do the full sweep described in §3.6.

The known caveat is recorded in the source at `solver.ts:419`:
`// FIXME: no longer ignoring bounded listeners in module phase!!`

### 6.7 Cycle elimination

`nuutila` (`misc/scc.ts`) implements Nuutila and Soisalon-Soininen's SCC algorithm, returning
representatives in reverse topological order and a map from every visited node to its representative.
It is recursive (`TODO: implement without recursion?`).

`Solver.redirect(v, rep)` (`solver.ts:641-739`) is the delicate part. It must replace **every** reference
to `v` in the data structures that are typed as holding representatives:

1. Record `redirections.set(v, rep)`; drop `v` from `nodesWithNewEdges`.
2. `processTokens(v)` — assumes a subset path from `v` to `rep` exists.
3. Delete `v`'s tokens, decrement `numberOfTokens`, and compute `rts` = tokens in `rep` **not** in `v`.
4. Re-point outgoing edges: for each `v → w`, remove `v` from `w`'s reverse set, add `rep → w` if
   absent, and push `rts` to `w`. Adjust `numberOfSubsetEdges`.
5. Re-point incoming edges symmetrically.
6. Remove self-loops `rep → v` / `v → rep`, and drop now-empty edge sets.
7. Move listeners from both `tokenListeners` and `tokenListeners2` to `rep`, invoking each moved listener
   on the tokens in `rts`.
8. Assert `unprocessedTokens` no longer has `v`; delete `v` from `vars`.

`--no-cycle-elimination` disables all of this; the test harness verifies both configurations agree
(§18.3).

### 6.8 Abort and timeout

- `Timer.checkTimeout()` (`misc/timer.ts:24`) throws `TimeoutException` when elapsed nanoseconds exceed
  `options.timeout × 1e9`.
- `Solver.abort` is an optional predicate supplied by the constructor; server mode passes `() => aborting`
  (`server.ts:256`). `checkAbort` throws `AbortedException`.
- Both are caught in `analyzeFiles`, which then reports partial results.

---

## Part 7 — Constraint Generation

### 7.1 Parsing and desugaring (`src/parsing/parser.ts`)

`parseAndDesugar(str, file, fragmentState?)`:

**Parser options** (`parser.ts:41-58`) — deliberately permissive:
`allowImportExportEverywhere`, `allowAwaitOutsideFunction`, `allowReturnOutsideFunction`,
`allowSuperOutsideMethod`, `allowUndeclaredExports`, `errorRecovery: true`, `attachComment: false`,
`createParenthesizedExpressions: true`, `sourceType: "unambiguous"`, `tokens: true` (needed for
locations of artificial initializers for static computed class properties).
Plugins: `typescript`, `exportDefaultFrom`, `decorators` (`decoratorsBeforeExport: false`).

**Retry path** (`parser.ts:61-70`): if the first parse throws, retry with `jsx` added; and for `.jsx`/`.js`
files also add `flow` and *remove* `typescript` — because `jsx` conflicts with TypeScript legacy cast
syntax and `flow` conflicts with `typescript`.

**Transform pipeline** (pre-loaded twice, for the `fragmentState`-defined and undefined cases):

1. `replaceTypeScriptImportExportAssignmentsAndAddConstructors` (custom, `parsing/extras.ts:46`)
2. `@babel/plugin-transform-typescript` with `onlyRemoveTypeImports` and `allowDeclareFields` set to
   whether a fragment state was supplied
3. `@babel/plugin-transform-template-literals` with `loose: true`

Babel's `console.warn` is suppressed during the transform, and `Error.prepareStackTrace` is restored
afterwards because Babel replaces it and `--enable-source-maps` needs the original (`parser.ts:88`).

`TaggedTemplateExpression` reaching the AST visitor is an assertion failure (`astvisitor.ts:846`) —
the template-literals plugin must have handled it.

### 7.2 The custom Babel plugin (`parsing/extras.ts:46-98`)

- `TSExportAssignment` (`export = X`) → `module.exports = X;`
- `TSImportEqualsDeclaration` (`import X = require("m")`) → `var X = require("m");`, with the new
  declaration registered in scope.
- **`Class`**: if a class has no explicit constructor, one is synthesized. Without a superclass it is
  empty; with a superclass it is
  `constructor(p1,p2,p3,p4,p5,...rest) { super(p1,p2,p3,p4,p5,...rest); }` — five named parameters plus a
  rest element. The body carries a leading comment `JELLY_DEFAULT`, which `isDummyConstructor`
  (`extras.ts:100`) detects. This guarantees every class has a constructor node to hang a `FunctionToken`
  and `FunctionInfo` on.

### 7.3 AST preprocessing (`parsing/extras.ts:109-177`)

`preprocessAst(ast, module?)` returns a map of module-parameter identifiers and does four things:

1. **Artificially declares the module parameters** `require`, `module`, `exports`, `__filename`,
   `__dirname` (from `MODULE_PARAMETERS`, `natives/nodejs.ts:173`) in program scope if not already
   bound, each with a synthetic location `{line: 0, column: 0, native: "%nodejs"}`. This is what makes
   `require` recognizable as the real Node `require` at `operations.ts:239`.
2. **Assigns `JELLY_NODE_ID`** — a unique index per AST node.
3. **Synthesizes locations** for desugared nodes that have none, walking up to the nearest located
   ancestor and tagging `nodeIndex` so `locationToString` can still disambiguate.
4. **Aligns locations with `dyn.ts`**: constructors and artificial `super` calls take the *class*
   location (with the super call's end set equal to its start so the two differ); static methods and
   private properties take their key's start location. Finally, each node's `loc.module` is set.

### 7.4 The AST visitor (`analysis/astvisitor.ts`)

`visit(ast, op)` traverses with `@babel/traverse` and generates constraints. Most rules use `exit` —
the comment at `:209` notes a bottom-up visit might be more efficient. Selected rules:

**`ThisExpression`** — in a static block or static field initializer, `this` is the enclosing class's
constructor function token; in a method/constructor, `⟦this_f⟧ ⊆ ⟦this⟧`; at top level, the module's
`%exports` token (the commented-out alternative would have used `globalThis`).

**`Super`** — resolves to the `[[Prototype]]` of: the enclosing object literal (object methods); the
constructor function token (super-constructor call, static method, static field, static block); or the
constructor's prototype token (instance methods).

**`Function` (enter)** — creates the `FunctionToken`, registers a `FunctionInfo` (except constructors,
which are registered by the `Class` rule so they exist early), warns "Dynamic function/method name" when
the name is computed, processes destructuring parameters via `op.assign`, links
`ft.prototype ↔ pt.constructor` for non-arrow functions, and for generators creates the `Generator`
allocation-site token, makes it inherit `(Async)Generator.prototype`, and puts it in the return var.

**`ReturnStatement`** — `⟦E⟧ ⊆ ⟦ret_f⟧`; in a generator, `⟦E⟧ ⊆ ⟦gen.value⟧` instead; in an async
non-generator function, a fresh `Promise` token is created, `⟦E⟧ ⊆ ⟦promise.%PROMISE_FULFILLED_VALUES⟧`,
and the promise itself flows to the return var.

**`FunctionDeclaration` / `FunctionExpression` / `ArrowFunctionExpression`** — bind the token to the
declaration identifier and/or the expression node; arrows additionally wire an expression body into the
return var. `isParentExpressionStatement` guards avoid creating useless variables.

**`AssignmentExpression`** — for `=`, `||=`, `&&=`, `??=`: `op.assign(rightVar, left)` and
`⟦E⟧ ⊆ ⟦(... = E)⟧`. Other compound operators are ignored (they cannot produce objects).

**`ConditionalExpression` / `LogicalExpression` / `SequenceExpression`** — union of branch values; for
`&&` the left operand is deliberately omitted since only functions and objects are tracked.

**`Property`** — object literal `{p: E}` → `⟦E⟧ ⊆ ⟦obj.p⟧`; static class field → property of the
constructor token; instance class field → `∀ t ∈ ⟦this_c⟧: ⟦E⟧ ⊆ ⟦t.p⟧` under `CLASS_FIELD`.
Computed keys warn "Dynamic property name".

**`Method`** — object/class methods, getters, setters are stored as `ObjectPropertyVar`s with accessor
kind `normal`/`get`/`set` on the object literal token, the constructor token (static), or the prototype
token (instance); `this` is bound accordingly. A constructor binds its token to the class identifier.
When the key is computed and `--approx`/`--approx-load` is on, the function token is still created so
patching can find its allocation site.

**`Class`** — locates the constructor (guaranteed to exist by `extras.ts`), registers its `FunctionInfo`
under the class name, binds the constructor token to the class expression/identifier, and for
`extends E` installs an `EXTENDS` listener: every token `w ∈ ⟦E⟧` becomes a prototype parent of the
constructor (static inheritance); for `FunctionToken` parents, `⟦w.prototype⟧` flows into the
constructor's prototype's `[[Prototype]]` (instance inheritance); for `AccessPathToken` parents, an
`@E.prototype` access-path token is used instead.

**`ObjectExpression`** — allocates an `ObjectToken`. `...spread` inside an object literal is only modelled
under `--obj-spread`, via nested `OBJECT_SPREAD` listeners that copy each known property; otherwise a
"SpreadElement in ObjectExpression (use --obj-spread)" unsupported-warning is emitted. The comment at
`:623` explains why it is not rewritten to `Object.assign`: `assign` invokes setters on the target.

**`ArrayExpression`** — allocates an `ArrayToken`. Element indices are tracked precisely only for arrays
of **at most 10 elements**; beyond that, and after any spread element, everything goes into
`ARRAY_UNKNOWN` (`:649`).

**`ImportDeclaration`** — loads the module; namespace specifiers bind the module object directly; named
and default specifiers install an `IMPORT_BASE` listener that reads the corresponding property off each
token (or derives a `PropertyAccessPath` for access-path tokens). Identifier references are recorded in
`importDeclRefs` for the pattern matcher, skipping references without a `JELLY_NODE_ID` (those are
left over from TypeScript type positions).

**`ExportDeclaration`** — handles `export function/class`, `export var` (with full destructuring
support via a recursive `exportDeclared`), `export {x as y}`, `export x from "m"`, `export default E`,
and `export * from "m"` (an `EXPORT_BASE` object-properties listener copying every known property).
`ExportNamespaceSpecifier` (`export * as x from "m"`) is unsupported.

**`ForOfStatement`** — `op.readIteratorValue` into a temporary at the statement node, then `op.assign`
to the l-value. `for await` needs no special handling because the same abstract object represents both
the AsyncGenerator and the iterator.

**`YieldExpression`** — `yield E` → `⟦E⟧ ⊆ ⟦gen.value⟧`; `yield* E` → iterator read into `gen.value`;
and `⟦gen.value⟧ ⊆ ⟦yield E⟧`.

**`AwaitExpression`** → `op.awaitPromise`.

**`RegExpLiteral`** → a `PackageObjectToken` of kind `RegExp` (note: *package*-level, not allocation-site).

**`JSXElement`** → `op.callComponent`.

**`WithStatement`** → unsupported warning. **`CatchClause`** → `TODO`, currently nothing.

**`MemberExpression` / `OptionalMemberExpression` / `JSXMemberExpression`** (`:865`) — skipped when the
node is an assignment target (handled by `assign`) or a call callee (handled by `callFunction`).
Computed reads are recorded for approx patching via `a.patching?.recordDynamicRead`.

### 7.5 `Operations` — the semantic core (`analysis/operations.ts`)

Constructed per module. Holds `packageObjectToken` (the module's package fallback), `exportsObjectToken`
(`%exports[module]`), `globalSpecialNatives`, and `moduleSpecialNatives`.

#### `callFunction(path)` (`:179-345`)

The single most important method. Order of business:

1. Unwrap parenthesized callees; compute `calleeVar`.
2. `registerCall(...)` at the *adjusted* call node (`getAdjustedCallNodePath`), plus pattern-matcher
   bookkeeping: `registerCallWithUnusedResult` when the parent is an expression statement,
   `registerCallWithResultMaybeUsedAsPromise`, and `registerInvokedExpression`.
3. `strings()` — lazily computes the module string(s): a constant first argument, else *require hints*
   from approximate interpretation (`getRequireHints`).
4. **`import(...)` expression**: registered as a native call; each candidate string is loaded into an
   `#import` `IntermediateVar`; a fresh `Promise` token is returned with the import result in its
   fulfilled values. If no strings are available, warn `Unhandled 'import' (no hints found)`.
5. **Direct `require(...)`**: recognized when the callee is the identifier `require` whose binding has
   the synthetic `%nodejs` location. Each candidate string is loaded straight into the result var.
6. **Interop helpers** (`--interops`, default on, `:257-270`): a call to any of
   `__importDefault`, `__importStar` (TypeScript), `_interopRequireDefault`, `_interopRequireWildcard`
   (Babel), `_interop_require_default`, `_interop_require_wildcard` (SWC), `getDefaultExportFromCjs`,
   `_interopDefault`, `_interopNamespace` (Rollup), `__toESM` (esbuild) is modelled as the identity on
   its first argument. Explicit `TODO`s note that `__webpack_require__` is not modelled and that
   recognition by name (rather than by implementation) is unsound and fails on minified code.
7. **The general case.** The listener key is `CALL_METHOD` for member-expression callees,
   `CALL_REQUIRE` for an identifier named `require`, else `CALL_FUNCTION`. A `∀ t ∈ ⟦E0⟧` listener calls
   `callFunctionBound(undefined, t, ...)`.
8. **Method calls** additionally install a `CALL_BASE` listener over the base expression:
   - Known property → `readPropertyFromChain(t, prop)` gives a `ReadResultVar` of callees, on which a
     nested `∀` listener (keyed `{n: callNode, t: baseToken}`) runs `callFunctionBound(t, ft, ...)`.
   - Base is an `AccessPathToken` → add `@E0.p` to the callee var.
   - Unknown property → the base is registered as escaping and `@Unknown` is added to the callee var;
     for `ArrayToken` bases the array's summary var is used as the callee set (with two `TODO`s: reads
     from the prototype chain are ignored, and dynamic reads from arrays are assumed to hit only indices).
   - Special-cases on access-path bases: `prop === "call"` or `"apply"` produces a `CallResultAccessPath`
     on the result; `prop === "bind"` propagates the access-path token itself to the result.

   The comment at `:287` explains the apparent redundancy: `⟦E0.p⟧` is empty for method calls because
   `visitMemberExpression` skips callee positions, so the outer `CALL_FUNCTION`-style constraint only
   fires for unknown properties, derived access paths, and `--patch-method-calls`.

#### `callFunctionBound` (`:347-431`)

Dispatch on the callee token:

- `FunctionToken` → `callFunctionTokenBound`.
- `NativeObjectToken` → register a native call; if `--ignore-imprecise-native-calls` and the callee var
  holds more than two tokens, warn and skip; else invoke `t.invoke(...)` when present and (`!isNew ||
  t.constr`). If the token is `require`, load the candidate module strings.
- `AllocationSiteToken` of kind `PromiseResolve`/`PromiseReject` (non-`new`) → `callPromiseResolve`.
- `AccessPathToken` → register an **external** call; every argument is marked escaping; a
  `CallResultAccessPath` is added to the result; and each argument var gets a `CALL_EXTERNAL` listener
  that runs `invokeExternalCallback`, plus `registerEscapingToExternal`.
- Finally, for `new` on a `FunctionToken`: allocate the instance object `q`, put it in the result and in
  `⟦this_f⟧`, and `addInherits(q, ⟦t.prototype⟧)`.

#### `callFunctionTokenBound` (`:433-499`)

- Registers the call edge.
- Binds arguments to parameters positionally. A `RestElement` parameter collects the remaining arguments
  into a fresh `ArrayToken`.
- If the callee uses `arguments`, materializes an `ArrayToken` at `fun.body`, fills index `i` from
  argument `i`, and binds it to the `ArgumentsVar`.
- `this` binding: for `super(...)` or `super.m(...)`, `⟦this_g⟧ ⊆ ⟦this_f⟧` where `g` is the current
  function (and for `super(...)`, also `⟦ret_f⟧ ⊆ ⟦ret_g⟧`); otherwise the base flows into `this_f`.
- `⟦ret_t⟧ ⊆ ⟦call⟧`, skipped when the call is a bare expression statement.

#### `invokeExternalCallback` (`:504`)

When a function token is passed to external code: register an external call and call edge, and — once
per function token, tracked by `externalCallbacksProcessed` — add `@Unknown` to every identifier
parameter and to `this`.

#### `readProperty` (`:529-574`)

- Known property: `∀ t ∈ ⟦E⟧` under `READ_BASE`. Object-like tokens go through `readPropertyFromChain`;
  `AccessPathToken`s produce `@E.p`.
- Unknown (computed) property: the base is registered as escaping, `@Unknown` flows to the destination,
  and a `READ_BASE_DYNAMIC` listener handles `ArrayToken` bases via the array summary var. Any other
  token registers an *unhandled dynamic property read*.

#### `readPropertyFromChain` (`:581-604`)

Returns a **cached** `ReadResultVar` per `(base, prop)`, guarded by `processedReadResultVars` so the
work is done once. Special cases:

- `array.length` → `undefined` (not tracked).
- `prototype` on a function-typed token → read directly, no chain, no getters ("function objects always
  have `prototype`").
- `--proto` and `prop === "__proto__"` → `readProto` (explicit per-kind prototype injection).
- Otherwise a `READ_ANCESTORS` constraint over the prototype chain, with an optimization: if `prop` is a
  *dummy* (unmodelled) native method of the base's kind, ancestors equal to `Object.prototype` are
  skipped.

#### `readPropertyBound` (`:648-684`)

`⟦t.p⟧ ⊆ ⟦dst⟧`, plus getter handling: `READ_GETTER` pipes each zero-parameter getter's return var into
`dst`, and `READ_GETTER_THIS` binds the base token as the getter's `this`. Getters are skipped for global
natives and for "unlikely getter/setter" property names — `[[Prototype]]`, `prototype`, `toString`, and
array indices (`isUnlikelyGetterSetter`, `:1072`). For array tokens with an index property, the array's
`ARRAY_UNKNOWN` var is also read.

#### `writeProperty` (`:698-769`)

- Refuses to overwrite native methods unless `--native-overwrites` (with `toString` always permitted),
  emitting `Ignoring write to native property ...`.
- `⟦src⟧ ⊆ ⟦base.p⟧` with the given accessor kind.
- If `invokeSetters`, a `WRITE_ANCESTORS` constraint finds setters up the prototype chain;
  `WRITE_SETTER` assigns to the single setter parameter *and registers an accessor call edge*;
  `WRITE_SETTER_THIS` binds `this`.
- Writes to module-scoped natives or `globalThis` are registered as escaping to external.
- Writing to `module.exports` also writes `%exports.default` — the CommonJS/ESM interop shim.
- For `AccessPathToken` bases, a `PropertyAccessPath` write is recorded and the value escapes.

#### `assign` (`:828-962`)

Handles every l-value form: identifiers; member expressions (static property → `WRITE_BASE`;
computed → `registerDynamicPropertyWrite` + `registerEscaping` + `WRITE_BASE_DYNAMIC`, which handles
`ArrayToken` targets and otherwise records an *unhandled dynamic property write*); assignment patterns;
object patterns (including `...rest`, which copies every non-matched known property into a fresh object);
array patterns (including `...rest`, which re-indexes entries by subtracting the offset); TS parameter
properties; type casts; rest elements. `MetaProperty` (e.g. `new.target`) is unsupported.

A special hook: assigning a function to `require.extensions` installs a
`WRITE_REQUIRE_EXTENSIONS` listener that treats the function as an external callback.

#### `loadModule` (`:776-823`)

- **Built-in modules** (`Module.isBuiltin`) are modelled with `@Unknown` — the Node standard library is
  treated as unknown code. Re-exporting from a built-in is unsupported.
- Otherwise `f.loadModule(...)` resolves and registers the file. For an included module, a require-graph
  edge is added and `⟦module_m.exports⟧ ⊆ ⟦require(...)⟧`.
- **Access-path tagging**: if the module matches `options.trackedModules` (micromatch against both its
  official name and the normalized require string) it gets a `ModuleAccessPath`; if it is *not* analyzed
  it gets `IgnoredAccessPath`; otherwise none. For `export * from`, the access path is also added to the
  current module's exports.

#### `readIteratorValue` (`:970-1002`)

Per token kind: arrays → the array summary var; sets → `%SET_VALUES`; maps → a fresh two-element array
token with `%MAP_KEYS`/`%MAP_VALUES` at indices 0 and 1; all iterator/generator kinds → their `value`
property. TypedArray and user-defined iterators are `TODO`.

#### `awaitPromise` (`:1057`)

`AWAIT` listener: `Promise` tokens contribute their `%PROMISE_FULFILLED_VALUES`; every other token
passes through unchanged (modelling `await` on a non-promise).

### 7.6 Module resolution (`misc/files.ts:132-194`, `fragmentstate.ts:851-878`)

`resolveModule(mode, str, file, a)`:

- Absolute paths (`/...`) are rejected outright.
- `.ts/.tsx/.mts/.cts` files use the **TypeScript resolver** (`typescript/moduleresolver.ts`).
- `mode === "commonjs"` uses `module.createRequire(file).resolve(str)`.
- `mode === "module"` uses Jelly's own ESM resolver (`misc/esm.ts`, a from-scratch implementation of the
  Node ESM resolution algorithm with `package.json` and resolve caches), falling back to the CommonJS
  resolver on failure "for Flow and Babel".
- Results are filtered: `.json` skipped, `.node` (binary addons) skipped, `.d.ts` and unrecognized
  extensions skipped, and entry-package files matching `--exclude-entries` skipped silently.
- The final path is `realpathSync`'d.

`FragmentState.loadModule` wraps this with error classification:

- Paths outside `basedir` produce `Skipping module '<str>' at <path> outside basedir` and are dropped.
- Resolution failures are *silent* under `--ignore-unresolved`, `--ignore-dependencies`, or when the
  package is excluded/not included; a **warning** when inside a try block or branch
  (`isInTryBlockOrBranch`) or at an indirect require call; and an **error** otherwise.
- Unresolvable absolute module names become `DummyModuleInfo`s — they never create a `PackageInfo`, so
  they never inflate the package count.

### 7.7 `reachedFile` — package and module registration (`globalstate.ts:273-373`)

The **only** place `packageInfos` is populated (`:305`). Logic:

1. If the file already has a `ModuleInfo`, reuse it.
2. If the require was *local* (`./`, `../`) and a source module is known, the target is expected to be in
   the same package; a `../`-escaping relative path warns and falls through to the general case.
3. General case: `getPackageJsonInfo(file)` (memoized per directory) determines the owning package.
   - New `packagekey` → construct `PackageInfo`, log `Reached package <name@version> at <dir>` at
     verbose level, notify the vulnerability detector.
   - Existing `packagekey` → the same package may have been reached in a *different directory*
     (duplicate npm install); look for the `ModuleInfo` at the equivalent path under the known directory
     and reuse it.
4. New module → decide `ignoreModule`:
   `(!entry && (ignoreDependencies || (!isEntry && includePackages && !includePackages.includes(name))))
   || excludePackages?.includes(name)`, plus the `--max-file-size` check (which logs
   `Ignoring module <file> due to file size ...`).
   Create the `ModuleInfo` (its `isEntry` flag is the `entry` argument), register it, and enqueue the file
   **only if not ignored**. (fork; upstream: the scope guard was `from && (...)` and `isEntry` was
   `from === undefined`, so modules registered by approximate interpretation with no `from`
   (`ProcessManager.add` → `reachedFile(file, false)`) bypassed `--ignore-dependencies`/`--include-packages`
   and were marked as entry modules.)
   Note: the `PackageInfo` is created *before* this decision, so packages excluded via
   `--exclude-packages`/`--include-packages` still count as *reached* (`d.packages`), though not as
   *analyzed* (`d.packagesAnalyzed`). (fork; upstream: they appeared in `Analyzed packages: N`.)
5. Maintain the two dependency graphs: `PackageInfo.directDependencies` (package→package) and
   `ModuleInfo.directDependents` (file→file).

### 7.8 `package.json` interpretation (`misc/packagejson.ts`)

- `findPackageJson` walks up from the file, never escaping `--basedir`, and **ignores a `package.json`
  inside `node_modules` unless its directory is an immediate child of `node_modules` or of an
  `@scope` directory inside it**. This prevents stray `package.json` files in `dist/` or `lib/` from
  being mistaken for package roots.
- `packagekey = ${name}@${version ?? "?"}`. Missing name → `<anonymous>`.
- `main` is normalized through `require.resolve` relative to the package dir.
- **`exports` field** (`:114-152`) is compiled into a single `RegExp`. The traversal handles strings,
  arrays, and conditional objects. `"./"` exposes the entire package (pattern `.*`); a trailing `/` is
  treated as a deprecated directory export (`prefix.*`); `*` matches a single path segment
  (`[^/]*`). Non-relative exports and negative patterns (`null`) warn. The result is used by the escape
  analysis to decide whether a module is externally reachable.
- No `package.json` at all → name `<main>`, key `<unknown>`, dir = `process.cwd()`. All such loose files
  collapse into one synthetic package.

---

## Part 8 — Native Models

### 8.1 Structure (`natives/nativebuilder.ts`)

A `NativeModel` has `name`, optional `init`, and arrays of `variables`, `params`, `functions`, `classes`.
A `NativeClassModel` has `fields`, `staticMethods`, `methods`, an optional `invoke`, and a `hidden` flag.
A `NativeFunctionAnalyzer` receives `NativeFunctionParams`: `{base, path, callArgs, solver, op,
moduleInfo, moduleSpecialNatives, globalSpecialNatives}`.

`buildGlobalNatives(solver)` (`:76-189`) processes `[ecmascriptModels, nodejsModels]` and:

- `defineGlobal` — creates a `NativeObjectToken` and binds it to `globalThis.<name>`, unless hidden.
  Gated by `options.natives`, except that the whole `ecmascript` model and the Node.js `exports`/`module`
  entries are **always** installed (`:94`). So `--no-natives` disables the *Node.js* model and the
  method/static-method tokens, not the ECMAScript core.
- `definePrototypeObject` — `<Name>.prototype` tokens.
- `defineStaticMethod` / `defineMethod` — `<Name>.<m>` and `<Name>.prototype.<m>` tokens carrying their
  `invoke` analyzers. Only under `options.natives`.
- `defineField` is a stub (`TODO: ignored for now`).

`buildModuleNatives(solver, moduleInfo, moduleParams)` (`:195-234`) installs the per-module implicit
parameters and runs each model's `init`.

### 8.2 ECMAScript model (`natives/ecmascript.ts`, 1896 lines — the largest file in the repo)

**Special property names** (`:73-81`) — all prefixed `%` and hidden from enumeration where appropriate:

| Constant | Purpose |
|---|---|
| `%ARRAY_UNKNOWN` | array entries at unknown indices |
| `%ARRAY_ALL` | summary of all array entries (known ∪ unknown) |
| `%MAP_KEYS`, `%MAP_VALUES` | map contents |
| `%SET_VALUES` | set contents |
| `%WEAKMAP_VALUES`, `%WEAKREF_VALUES` | weak collection contents |
| `%PROMISE_FULFILLED_VALUES`, `%PROMISE_REJECTED_VALUES` | promise contents |
| `%[[Prototype]]` | internal prototype (or `__proto__` under `--proto`) |

`isInternalProperty(prop)` returns true for `%ARRAY_ALL` and for `%[[Prototype]]` when `--proto` is off.
`addArrayEntry` and `addObjectProperty` maintain the invariant that both known entries and
`%ARRAY_UNKNOWN` flow into `%ARRAY_ALL` (`solver.ts:548,611`).

**Global variables**: `globalThis`, `Infinity`, `NaN`, `undefined`.
**Global functions**: `decodeURI`, `decodeURIComponent`, `encodeURI`, `encodeURIComponent`, `escape`,
`eval`, `isFinite`, `isNaN`, `parseFloat`, `parseInt`, `unescape`.

**Modelled classes** (50): `AggregateError`, `Array`, `ArrayBuffer`, `Atomics`, `BigInt`,
`BigInt64Array`, `BigUint64Array`, `Boolean`, `DataView`, `Date`, `Error`, `EvalError`,
`FinalizationRegistry`, `Float32Array`, `Float64Array`, `Function`, `Generator` (also used for Iterator /
Iterable / IterableIterator / IteratorResult), `AsyncGenerator`, `Int16Array`, `Int32Array`, `Int8Array`,
`InternalError`, `Intl`, `JSON`, `Map`, `Math`, `Number`, `Object`, `Promise`, `Proxy`, `RangeError`,
`ReferenceError`, `Reflect`, `RegExp`, `Set`, `SharedArrayBuffer`, `String`, `Symbol`, `SyntaxError`,
`TypedArray`, `TypeError`, `Uint16Array`, `Uint32Array`, `Uint8Array`, `Uint8ClampedArray`, `URIError`,
`WeakMap`, `WeakRef`, `WeakSet`, `WebAssembly`.

**`init`** (`:141-153`) makes the package object tokens inherit from the right prototypes:
`*[pkg]` → `Object.prototype`, `*(Array)[pkg]` → `Array.prototype`, and likewise for Date, RegExp, Error.
A `TODO` notes that native object tokens and access-path tokens *should* also inherit from
`Object/Array/Function.prototype` but currently do not.

**`getNativeType(t)`** (`:94-119`) maps a token to an `ObjectKind | "Function" | undefined`.
**`isNativeMethod(t, prop, dummyOnly)`** (`:125`) consults `METHODS`, a map built at the bottom of the
file from every class's method list (`:1893`), where a method maps to its `invoke` or `undefined`.
`dummyOnly` restricts the answer to *unmodelled* methods — this is the optimization used by
`readPropertyFromChain`.

### 8.3 Native helper primitives (`natives/nativehelpers.ts`, 1098 lines upstream, 1105 in the fork)

Reusable modelling building blocks, ~40 exported functions:

- **Value plumbing**: `returnThis`, `returnThisProperty`, `returnThisInPromise`, `returnArgument`,
  `returnToken`, `returnUnknown`, `returnPackageObject`, `returnArrayValue`, `returnShuffledArray`,
  `returnShuffledInplace`, `returnIterator`, `returnPromiseIterator`, `returnResolvedPromise`,
  `returnPrototypeOf`, `setPrototypeOf`.
- **Allocation**: `newObject`, `newArray`, `newSpecialObject(kind)`, `newPackageObject(kind)`.
- **Assignment**: `assignParameterToThisProperty`, `assignParameterToArrayValue`,
  `assignParameterToThisArrayValue`, `assignIteratorValuesToProperty`, `assignIteratorValuesToArrayValue`,
  `assignIteratorMapValuePairs`, `assignBaseArrayValueToArray`, `assignBaseArrayArrayValueToArray`,
  `assignProperties`.
- **Property definition**: `prepareDefineProperty`, `prepareDefineProperties`, `defineProperties`,
  `defineGetterSetter`.
- **Calls**: `invokeCallback(kind, p, argIndex, listenerKey)`, `invokeCallbackBound`,
  `invokeCallApply(kind, p)`, `functionBind`, `generatorCall`, `callPromiseExecutor`,
  `callPromiseResolve`.
- **Diagnostics**: `warnNativeUsed`.

`CallbackKind` enumerates the callback-taking natives that are modelled precisely:
`Array.prototype.{forEach, every, filter, find, findIndex, flatMap, map, reduce, reduceRight, some, sort}`,
`Map.prototype.forEach`, `Set.prototype.forEach`,
`Promise.prototype.{then$onFulfilled, then$onRejected, catch$onRejected, finally$onFinally}`,
`queueMicrotask`, `setImmediate`, `setInterval`, `setTimeout`.

For the four timer/microtask kinds, `invokeCallback` binds the native call's extra arguments to the
callback's parameters: none for `queueMicrotask`, from argument index 2 for `setTimeout`/`setInterval`
(after the delay), and from index 1 for `setImmediate`. (fork; upstream: sliced from index 2 for
`setImmediate` too, so `setImmediate(cb, a, b)` dropped `a` and bound `b` to `cb`'s first parameter —
pinned by `tests/setimmediate/`.)

`CallApplyKind` covers `Function.prototype.call` and `Function.prototype.apply`.

### 8.4 Node.js model (`natives/nodejs.ts`)

Deliberately thin — the Node standard library is largely treated as unknown code.

**`init`** wires the module scaffolding:
`%exports ∈ ⟦module.exports⟧`, `%exports ∈ ⟦%exports.default⟧`, an `ArrayToken` for the module wrapper's
`arguments` with `[0]=exports, [1]=require, [2]=module`, and `%require.extensions`.

**Params**: `require`, `module`, `exports`, `__filename`, `__dirname`.
**Variables**: `console`, `global` (aliased to `globalThis`), `performance`, `process` — all `TODO`.
**Functions**: `atob`, `btoa`, `clearImmediate`, `clearInterval`, `clearTimeout`, `queueMicrotask`,
`setImmediate`, `setInterval`, `setTimeout` (the last four invoke their callback), `structuredClone`
(`TODO`).
**Classes** (all `TODO`, structure only): `AbortController`, `AbortSignal`, `BroadcastChannel`, `Buffer`,
`DOMException`, `Event`, `EventTarget`, `MessageChannel`, `MessageEvent`, `MessagePort`, `TextDecoder`,
`TextEncoder`, `URL`, `URLSearchParams`.

---

## Part 9 — Escape Analysis and Patching

### 9.1 Escape analysis (`analysis/escaping.ts`)

`findEscapingObjects(modules, solver)` finds objects reachable from outside the analyzed fragment and
injects `@Unknown` where external code could supply values.

**Round 1 — seeding.** For each module in an *entry* package that is either inside `node_modules` or
analyzed with `--library`, and whose relative path passes the package's compiled `exports` regex, the
worklist is seeded with `module.exports`. Transitively, properties of exports objects are followed to
collect the reachable **function** tokens. (Note: objects assigned to `exports` are *not* themselves
considered escaping unless also returned by an escaping function or passed to external code.)

**Round 2 — propagation.** Starting from those functions plus everything in `f.maybeEscaping`:

- `ObjectToken`s reached are recorded as escaping.
- For each escaping `FunctionToken`: its return values are added to the worklist, and `@Unknown` is added
  to every identifier parameter and to `this`.
- Every non-internal property of an escaping object is itself escaping, and gets `@Unknown` —
  **unless** `SKIP_RESOLVED_READS` (a compile-time constant, currently `true`) and the corresponding
  `ReadResultVar` has already been processed with a non-empty points-to set. That guard avoids
  destroying precision for properties whose reads already resolved concretely.

Known gap (`escaping.ts:70`): *arguments to non-modelled native functions should probably also be
considered escaped* — currently they are not.

### 9.2 `patchDynamics` (`--patch-dynamics`, `patching/patchdynamics.ts`)

Targets property reads and method calls whose result is empty **because** some dynamic property write
targeted the same base object.

1. Collect `dyns` = all tokens flowing into any base of a dynamic property write.
2. Filter `f.maybeEmptyPropertyReads`: keep entries whose base contains no token in `dyns`. For the rest,
   discard those that already resolved (non-empty read result, or non-empty method callee set, or an
   access-path token in the base — which already produces a call).
3. Patching is **delayed** past the filtering step "to prevent interference between adding tokens and
   deciding whether to patch".
4. For each survivor: add `@Unknown` to the base, and for reads also add the package object token to the
   result.

Returns whether anything was patched. A commented-out extension (`:63-75`) would additionally pipe
`%exports[m].p` for every module in the package into the base.

### 9.3 `patchMethodCalls` (`--patch-method-calls`, `patching/patchmethodcalls.ts`)

For method calls whose base resolved to nothing but access paths, guess the callee from *all* functions
in the program with the same method name.

- Builds `prop → [ObjectPropertyVar]` over `f.vars ∪ f.redirections.keys()`, excluding native object
  bases, package objects of exotic kinds (only `Object`, `Array`, `Prototype` kept), and an `IGNORED`
  set of ~40 `String`/`RegExp`/`Number` method names (`charAt`, `concat`, `includes`, `indexOf`, `match`,
  `replace`, `slice`, `split`, `test`, `exec`, `toFixed`, `write`, …).
- For each empty-base method call, gathers the candidate `FunctionToken`/`AccessPathToken`s for that
  property name, **capped at `PATCH_LIMIT = 25`** — if the cap is hit the candidate set is *cleared*
  entirely rather than truncated, i.e. no patch at all.
- If candidates exist, they are added to the callee var. If not, a fallback fires: any function-valued
  *argument* of the call gets an external call edge, on the theory that the unknown method probably
  invokes its callback.
- Logs `Patched method calls with empty base: N, not patched: M` at verbose level.

### 9.4 `patchThis` (`--patch-this`, default **on**, `patching/patchthis.ts`)

Gives `this` a value in functions that are never observed being instantiated.

Candidates: function declarations, function expressions, and class constructors whose `ThisVar` is empty
but *is* used (has listeners or outgoing subset edges).

Candidates are then **removed** when they are known to be a superclass or to own methods, because in that
case the subclass/instance instantiation will supply `this`:

- ES6: if constructor `ft` has `[[Prototype]]` pointing at another function token `pt`, then `pt` is
  removed (a subclass exists).
- Old-style: `<Child>.prototype.[[Prototype]] === <Parent>.prototype` removes the parent constructor.
- Old-style: any non-`constructor` property of a prototype object holding a function token removes the
  owning constructor (it has methods, so it is a real constructor and gets instantiated elsewhere).

For the survivors, a fresh `ObjectToken` at the function node is added to `⟦this_f⟧` and made to inherit
`⟦f.prototype⟧`.

---

## Part 10 — Approximate Interpretation (`--approx`)

Reference [4] (PLDI 2024). The idea: actually *run* the code in a heavily sandboxed, proxy-everything
interpreter, record what dynamic property accesses and dynamic requires resolved to, and feed those
observations back into the static analysis as **hints**.

### 10.1 Process architecture

- **Parent** (`approx/processmanager.ts`) forks `lib/approx/approx.js` with the serialized options as
  `argv[2]` and `stdio: "inherit"`. Communication is by Node IPC messages: `RequestType = {file}` and
  `ResponseType = {hints, numForced, numForcedExceptions, moduleException, numStaticFunctions,
  staticModuleLoads, totalCodeSize}` (`typings/hints.ts`).
- **Child** (`approx/approx.ts`, 1053 lines) instruments and executes modules.
- **Hooks thread** (`approx/hooks.ts`) is registered via `Module.register("./hooks.js", ...)` with a
  `MessageChannel`; it intercepts **ESM** resolution and loading. CJS loading is intercepted in the child
  by overriding `Module.prototype._compile`. TTY does not work from the hooks thread, so it posts log
  messages back over the port (`hooks.ts:149`).
- (fork) The child is forked with `execArgv: approxExecArgv()`, which adds `--max-old-space-size` when
  `JELLY_APPROX_MAX_OLD_SPACE_MB` is set. `ProcessManager` also registers `exit` and `error` handlers:
  if the child dies (outside a requested `stop()`), the in-flight `execute()` promise is settled, an error
  naming the signal/exit code is logged, and every later `execute()` returns immediately — the static
  analysis continues with the hints already collected. (upstream: only a `message` handler; a dead child
  left the promise unsettled and Jelly exited 0 without output.)

`ProcessManager.analyzeFiles` (`:113-147`) drives its own worklist: it skips already-visited modules and
unsupported extensions (accepting `.js .jsx .es .mjs .cjs .ts .tsx .mts .cts` plus extension-less shebang
files), executes each module, and then enqueues every *statically* resolvable require/import discovered
in the ASTs of that module and of modules reached dynamically.

`checkFile` (`approx/transform.ts:120`) throws if the target is inside Jelly's own `node_modules` or
`lib` — instrumenting the analyzer's own runtime would be catastrophic.

### 10.2 Instrumentation (`approx/transform.ts`)

`approxTransform(code, name, mode, log)` parses with the same `parseAndDesugar`, runs `preprocessAst`,
and applies a Babel plugin that rewrites the program. All injected globals are prefixed `_J$`
(`PREFIX`), and `SPECIALS` lists the reserved names: `start pw dpr alloc init method comp new enter
catch loop eval cr freeze`.

Rewrites:

| Source construct | Becomes |
|---|---|
| Program prologue (CJS) | `const _J$mod = "<file>"; module = _J$start(_J$mod, module); _J$freeze(require.extensions)` |
| Program prologue (ESM) | `_J$start(_J$mod)` plus synthesized `require`, `module`, `exports`, `__filename`, `__dirname` |
| Object / class expression | `(_J$init(), _J$alloc(_J$mod, LOC, VAL, true, CLS))` |
| Function / array expression | `_J$alloc(_J$mod, LOC, VAL)` |
| Function declaration | `_J$alloc(...)` hoisted to the top of the enclosing body |
| Class declaration | `_J$init()` before, `_J$alloc(...)` after |
| `base.prop = val` | `_J$pw(_J$mod, LOC, BASE, PROP, VAL, DYN)` |
| Computed property read | `_J$dpr(_J$mod, LOC, BASE, PROP)` |
| `new F(...)` | `_J$new(_J$mod, LOC, FUN, ARGS)` |
| `f(...)` | `_J$fun(_J$mod, LOC, FUN, OPTCALL, ARGS)` |
| `b.m(...)` | `_J$method(_J$mod, LOC, BASE, PROP, DYN, OPTMEMBER, OPTCALL, ARGS)` |
| `eval(s)` | argument wrapped in `_J$eval(_J$mod, LOC, STR)` |
| dynamic `require(s)`/`import(s)` | argument wrapped in `_J$require(_J$mod, LOC, STR)` |
| property/method key | wrapped in `_J$comp(_J$mod, LOC, VAL, KIND, STATIC, DYN)` |
| function body prologue | `_J$enter(_J$mod, LOC)` and `_J$this(_J$mod, LOC, NEWTARGET)` |
| `catch` body prologue | `_J$catch(id)` |
| loop body | `{ _J$loop(); BODY }` |
| `super(...)` | `_J$this(_J$mod, CONSTRUCTOR_LOC, SUPER)` |

Static `require("literal")` calls are *not* rewritten; they are collected into `staticRequires` and
reported back as metadata. Sources longer than 1 MB are emitted `compact`.

Documented gaps: no hints for `super[...]`, `x.#f` (private names), `x.f ??= ...`, `require` aliases, or
object-pattern destructuring.

### 10.3 Sandbox (`approx/sandbox.ts`)

`patchGlobalBuiltins()` is called at the very end of `approx.ts`. It:

- Replaces timers and `fetch` with no-ops or immediate-callback stubs
  (`setTimeout`/`setInterval` invoke the callback synchronously).
- Neuters `process.{on,send,chdir,exit,reallyExit,abort,dlopen,kill,openStdin,binding,_linkedBinding,
  removeAllListeners,removeListener,off}` with `theProxy`; `process.nextTick` invokes immediately;
  `stdin`/`stdout`/`stderr` become proxies.
- Empties every `console` method; `Error.captureStackTrace`, `Atomics.wait(Async)`, and `Module.register`
  are neutralized.
- **Overrides `Module._load`** so that any built-in module *not* in `WHITELISTED` returns a mock. The
  whitelist is: `events buffer assert assert/strict constants crypto string_decoder util util/types path
  url tty sys`.
- Defines typical test-framework globals (`describe`, `it`, `before*`, `after*`, `test`, `define`,
  `expect`) so test files can be executed.
- Defines `Worker`, `window`, `document` as proxies.
- (fork) Also replaces `Blob`, `File`, `URL.createObjectURL`/`revokeObjectURL`, `WebSocket`, `Request`,
  `Response`, `Headers`, `FormData`, and (when present) `EventSource` and `navigator.sendBeacon` with
  `theProxy`. (upstream: not stubbed, which can abort the process natively or perform real I/O.)
- **Freezes** ~35 built-in constructors and their prototypes, `Function`, `Function.prototype.{apply,
  bind,call}`, the special globals, `Module._extensions`, `Module`, `Module.prototype`, and `process`.
  `Error` and `console` are deliberately *not* frozen (the parser writes to `Error.prepareStackTrace`
  and `console.warn`).

**Treat the sandbox/proxy boundary as security-relevant: it executes the analyzed code.**

### 10.4 Proxies (`approx/proxy.ts`)

`theProxy` wraps an empty function with a handler that:

- returns `10` for `length` on `theArgumentsProxy` (the number of mock arguments at forced execution) and
  `1` for other lengths;
- implements `Symbol.toPrimitive` (`0` / `""` / `"0"`) and `Symbol.iterator` (yields `theProxy` three
  times);
- returns the real value for non-writable non-configurable properties, `theProxy` otherwise;
- returns `false` from `set` — the comment notes that returning `true` makes some native functions loop
  forever;
- returns `true` from `has`, `theProxy` from `apply`/`construct`, `false` from `defineProperty` and
  `setPrototypeOf`, `true` from `deleteProperty` and `isExtensible`.

Variants: `makeBaseProxy(target)` (falls back to the real value when the property exists),
`stdlibProxy(obj)` (functions become `theProxy`, data properties pass through), and
`makeModuleProxy(target)` (only `constructor` is proxied).

### 10.5 Execution control

Two hard limits in `approx.ts`:

- `LOOP_COUNT_LIMIT` — total loop-body entries; exceeding it throws `ApproxError("Loop limit
  reached")`. (fork: `options.approxLoopLimit`, set by `--approx-loop-limit`, default 2500; upstream:
  hardcoded `2500`.)
- `STACK_SIZE_LIMIT = 50` — approximate call depth; exceeding it throws `ApproxError("Maximum stack size
  exceeded")`.

`handleException` swallows every exception (returning `theProxy`) **except** `ApproxError`, `RangeError`,
and `Error: Cannot find module`, so abort, stack-overflow, and module-load failures propagate.

**Forced execution** (`approx.ts:916-955`): after a module's top level finishes, every function or class
discovered but never entered is invoked with `theArgumentsProxy` (and `makeBaseProxy(base)` as `this`).
Generators get one `next()` call; returned promises are raced against a 100 ms timer. Exceptions are
counted, not propagated. This is the mechanism that reaches code the module's top level never runs.

Uncaught exceptions are logged as `Unexpected exception (insufficient sandboxing?)` — by design they
should not happen.

(fork) Two parent-side budgets in `ProcessManager.execute`: a per-module watchdog
(`--approx-module-timeout`, default 120 s, `0` disables) that SIGKILLs a live-but-unresponsive child and
disables approx for all remaining modules, and a phase budget (`--approx-timeout`) after which remaining
modules are skipped. The per-module budget is clamped to what is left of the phase budget. Neither is
covered by `--timeout`.

### 10.6 Hints (`approx/hints.ts`, `typings/hints.ts`)

Four hint kinds, all keyed by a `LocationJSON` of the form `<module index>:<line>:<col>:<line>:<col>`:

| Kind | Fields | Used for |
|---|---|---|
| `ReadHint` | `loc`, `prop?`, `valLoc`, `valType` | dynamic property reads |
| `WriteHint` | `type` (`normal`/`get`/`set`), `loc`, `baseLoc`, `baseType`, `prop`, `valLoc`, `valType` | dynamic property writes |
| `RequireHint` | `loc`, `str` | dynamic `require`/`import` strings |
| `EvalHint` | `loc`, `str` | `eval`/`Function` code strings |

`AllocType` is `"Object" | "Prototype" | "Function" | "Class" | "Array"`.
`baseLoc` of `"<module index>:-1:-1:-1:-1"` denotes the module exports object.

`Hints` also records the set of **visited functions** and the list of module names (file paths in the
child, logical module names after the manager rewrites them in `ProcessManager.add`, `:174-185`).
`add()` re-indexes module references when merging hint sets. Duplicate hints are suppressed by
structural equality.

### 10.7 Patching from hints (`approx/patching.ts`)

`Patching` maintains `allocToToken: Map<"<loc>:<type>", Set<ObjectPropertyVarObj>>`, populated during
static analysis by `registerAllocationSite` (called from every `Operations.new*Token` method and for the
module exports token). `PromiseResolve`/`PromiseReject` tokens are skipped. (fork: a key may map to several
tokens — the five `AllocType` buckets merge e.g. Promise and Error into `"Object"` — and a hint is applied
to every candidate, counted in `ambiguousTokenResolutions`/`ambiguousTokenKeys`; upstream: one token per
key, the last one kept, with a logged "token conflict" error.)

`patch(solver)`:

1. Cross-check coverage: report modules analyzed dynamically but not statically (`modulesNotAnalyzed`),
   statically but not dynamically (`modulesNotInHints`), and functions analyzed statically but never
   visited dynamically (`functionsNotVisited`, ignoring dummy constructors).
2. **Read patching**: for each recorded dynamic read node, look up hints at that location, resolve
   `valLoc:valType` to a token, and add it to the read's destination variable. Success removes the node
   from `unhandledDynamicPropertyReads` and increments `patchedReads`.
3. **Write patching**: resolve both `baseLoc:baseType` and `valLoc:valType`, form the
   `ObjectPropertyVar(baseToken, prop, type)`, and add the value token. Success clears the corresponding
   entries in `unhandledDynamicPropertyWrites`.
4. Unresolvable tokens increment `tokensNotFound`; unused hints increment `unusedHints` (only computed
   when diagnostics are enabled).

Four module-level switches (`patching.ts:20-23`) control behaviour at compile time:
`APPROX_READ = true`, `APPROX_WRITE = true`, `APPROX_ONLY_EMPTY = false` (when true, only patch variables
whose points-to set is empty), `APPROX_DEVEL = false` (raises diagnostic log levels to `warn`).

Require hints are consumed separately, at constraint-generation time, by
`Operations.getRequireHints` → `strings()` (§7.5).

### 10.8 Approx diagnostics

`ProcessManager.getDiagnostics()` reports: `time`, `visitedPackages`, `codeSize`, `modulesAnalyzed`,
`modulesVisited`, `moduleExceptions`, `forceExecutedFunctions`, `staticFunctions`,
`staticFunctionsVisited`, `exceptions`, `readHints`, `writeHints`, `requireHints`, `evalHints` (fork: plus
`died`, `budgetSpent`, `moduleTimeouts`, `modulesSkippedOutOfTime`).

`Patching.printDiagnostics` reports tokens added, reads/writes patched and remaining unpatched, module
and function coverage gaps, tokens not found, and unused hints.

---

## Part 11 — Dynamic Call Graph Construction

### 11.1 Toolchain

Dynamic call graphs are produced by **NodeProf** on **GraalVM**, using the Jalangi-style analysis API.
`typings/jalangi.ts` declares the interface. Installation (README lines 165-177) requires `mx`, a
labsjdk, and a build of `nodeprof.js`. The Docker image bundles all of it.

### 11.2 `bin/node` — the instrumentation shim

A bash script that:

- requires `GRAAL_HOME`, `$GRAAL_HOME/bin/node`, `$GRAAL_HOME/tools/nodeprof/jalangi.js`, and
  `lib/dynamic/dyn.js`;
- strips `--use_strict` (jalangi.js violates strict mode);
- passes through `-r/--require` and other dash-prefixed node options;
- **bails out entirely** on `-e/--eval` (nothing can be traced);
- finally execs
  `$GRAAL_HOME/bin/node <node opts> --jvm --experimental-options --nodeprof jalangi.js --analysis dyn.js
  --exec-path $JELLY_BIN/node <args>`.

### 11.3 `dyn.ts` — the analysis

Runs inside the instrumented process. Key behaviours:

- Requires `JELLY_BIN` and `JELLY_OUT`; output goes to `$JELLY_OUT-<PID>`.
- `JELLY_BASEDIR` (defaulting to the initial `cwd`) makes output paths consistent across child processes
  spawned from different working directories.
- **Propagates instrumentation to children** by wrapping `child_process.spawn`/`spawnSync` to prepend
  `$JELLY_BIN` to `PATH` and set `NODE`/`npm_node_execpath` to the shim.
- **Skips instrumentation** for commands where the real work happens in child processes:
  `npm`, `npm-cli.js`, `grunt`, `rollup`, `browserify`, `webpack`, `terser`, `rimraf`, `eslint`,
  `tslint`, `jslint`, `jshint`, `stylelint`, `prettier`, `xo`, `standard`, `tsc`, `tsd`, `nyc`.
- **Jest detection**: if the entry looks like a jest binary, `--runInBand` is injected so tests do not run
  in worker processes.
- Classifies functions as `App`, `Lib`, or `Test` (`isPathInTestPackage`, `sources.ts`) and records
  whether each was ever entered from app-level code (`observedAsApp`); only such functions are emitted.
- Ignores functions defined in `eval` contexts and in files transformed at run time.
- Tracks `Function.prototype.bind` results back to the bound function (`binds` WeakMap) and keeps
  `pendingCalls` for functions not yet entered.
- **Source-map aware** (`dynamic/sourcemaps.ts`): `decodeAndSetSourceMap` / `getSourceObject`.
- **Excludes** internal sources (unless they are real `file://` sources — ESM modules are sometimes
  mis-marked) and a hard-coded list of tooling packages: `ts-node`, `@cspotcode/source-map-support`,
  `@jridgewell/resolve-uri`, `@jridgewell/sourcemap-codec`, `tslib`, `typescript`, `source-map`,
  `source-map-support`, `jest-cli`, `@jest/`, `ts-jest`, `jest-*`.
- On `process.exit`, writes the call graph JSON directly (streaming `fs.writeSync`), with `entries`,
  `time`, `files`, `functions`, `calls`, `fun2fun`, `call2fun`.

Not modelled (all `TODO`, `dyn.ts:395-432`): implicit getter/setter calls at property reads/writes, and
implicit `valueOf`/`toString` calls at unary/binary operators.

### 11.4 Regenerating test oracles

`tests/regenerate-dynamic-callgraphs.sh` re-runs itself inside the `jelly:latest` Docker image (which has
NodeProf/GraalVM) to regenerate the `tests/**/*.json` dynamic call graphs.
`tests/approx/generate-approx.sh [file.js]` regenerates `tests/approx/hints-*.json`.

---

## Part 12 — Call Graph Output, Comparison, and Merging

### 12.1 The JSON format (`typings/callgraph.ts`)

```jsonc
{
  "entries": ["rel/path/to/entry.js"],      // relative to basedir
  "ignoreDependencies": true,               // optional
  "includePackages": [...], "excludePackages": [...],
  "time": "<UTC string>",
  "files": ["rel/path/a.js", ...],          // position = file index
  "functions": { "0": "0:1:1:20:2", ... },  // index -> LocationJSON
  "calls":     { "7": "0:5:3:5:14", ... },  // index -> LocationJSON
  "fun2fun":   [[0, 3], ...],
  "call2fun":  [[7, 3], ...],
  "ignore":    ["0:9:1:9:1", ...]           // artificial functions to skip when comparing
}
```

`LocationJSON` is `"<file index>:<start line>:<start col>:<end line>:<end col>"` with **1-indexed
columns** (`makeLocStr`, `analysisstatereporter.ts:79`). Function and call indices share one numbering
space in `saveCallGraph` (calls start at `functionIndices.size`) but are separate arrays in
`callGraphToJSON`.

The header comment warns explicitly that three classes of edges may or may not be present depending on
how the graph was produced: implicit getter/setter and `toString`/`valueOf` calls, calls to/from native
functions including `eval` and event handlers, and `require`/import edges.

Both writers include `requireGraph` edges in `fun2fun` when `--callgraph-require` is on, and skip
`call2fun` edges to `DummyModuleInfo`s or to modules that were never analyzed.

### 12.2 Merging (`output/merge.ts`)

`merge(callgraphs)` deduplicates entries, files, function locations, and call locations, remaps every
index, and deduplicates edges via `Map` keyed on `"u,v"`. Used by Mode 2 to combine the per-PID outputs
of an instrumented run. The result's `time` is taken from the first input.

### 12.3 Comparison (`output/compare.ts`)

`compareCallGraphs(file1, file2, cg2?, compareBothWays, compareReachability)` treats `file1` as
**actual** (typically the dynamic graph) and `file2` as **predicted** (typically the static graph).

**FileFilter** (`:12-78`) computes the comparison scope: intersect `files`, intersect `includePackages`,
union `excludePackages`, and OR `ignoreDependencies`. `isIncluded(file)` then excludes files under
`node_modules/<pkg>/` that are not in the include set or are in the exclude set.

**Location matching** (`:95-161`). This is subtle, and the source explains why: `dyn.ts` sometimes reports
incorrect *end* locations for functions and incorrect *start* locations for calls with parenthesized base
expressions, while Babel sometimes omits location information for tokens in a function declaration (e.g.
brackets in `["foo"]() {...}`). Therefore two objects match if their **start locations are equal *or*
their end locations are equal**, producing many-to-many maps in both directions.

**Metrics reported**:

1. Missing entries, files, functions, and calls (both directions when `compareBothWays`).
2. `Function->function edges in A that are also in B: n/m (p%)` and the same for `Call->function`, in
   both directions.
3. **Per-call average precision and recall** (`compareCallSiteEdges`, `:236-272`), following
   Sridharan's ICSE-2013 methodology and `callgraphjs/evaluate.js`: for each call site in cg1, precision
   is `|s1 ∩ s2| / |s2|` (1 if `s2` is empty) and recall is `|s1 ∩ s2| / |s1|`; the two are averaged over
   call sites.
4. **Reachability** (`--reachability`, `computeReachableFunctions`, `:287-378`): identifies each file's
   module-entry function as the function starting at 1:1 with the longest span, treats every
   non-`node_modules` module as a root, computes the transitive closure over `fun2fun` in cg2, and
   reports how many of cg1's functions are reachable there. It additionally reports individual missed
   edges whose source is reachable but whose target is not — "could increase reachability recall".

`ignore` locations from either graph are excluded everywhere.

### 12.4 Other outputs

- **`--tokens-json`** (`analysisstatereporter.ts:44`) streams `[{var, tokens: [...]}, ..., {var, rep: i}]`
  where redirected variables reference their representative's array index.
- **`--largest`** produces four reports: largest subset out-degrees (excluding native object properties),
  largest token sets, largest `tokens × edges` products, and the twenty most-called functions.
- **`--variable-kinds`** produces a histogram of constraint-variable kinds with, for each kind, the
  number that have listeners, that are subset sources, and that are subset targets.
- **`--zeros`** lists call sites with zero callees (excluding known-native and external call sites) and
  functions with zero callers.
- **`--higher-order-functions`** lists functions with function-valued parameters or returns, annotated
  `(args+returns)`.
- **HTML visualization** (`output/visualizer.ts`) emits a `VisualizerGraphs` structure of nodes
  (`kind: "package" | "module" | "function" | "variable"`, with `parent` pointers, `callWeight`,
  `tokenWeight`, `isEntry`, `isReachable`) and edges (`kind: "call" | "require" | "data"`), inlined into
  `resources/visualizer.html`. The `parent` pointers are what make the rendered graph collapsible:
  functions nest inside modules, modules inside packages. Vulnerability sources and targets are attached
  per package/module/function when available. `output/tostringwithcode.ts` adds source snippets.
- **Graphviz** (`output/graphviz.ts`) exists but its CLI options are commented out.
- **`--reachable-file`** (`output/reachablefile.ts`) writes `{packages: [...], modules: [...]}`.
  Packages include those *excluded from deep analysis* — the header comment explains that a vulnerability
  in a scope-excluded package can still be reachable via imports. Modules cover non-entry packages plus
  dummy (unresolved) modules, the latter without a `package` field. Versions of `""` normalize to absent.
- **`--matches-file`** (`output/matchesfile.ts`) writes `{ [vulnId]: ["file:l:c:l:c", ...] }`, seeding an
  empty array for every submitted id so consumers can distinguish "analyzed, zero matches" from "never
  submitted". Columns are converted to 1-indexed on output.

---

## Part 13 — Pattern Matching (TAPIR)

### 13.1 Tracked modules and pattern properties

Two global switches shape how much access-path detail is retained:

- `options.trackedModules` (`setDefaultTrackedModules`, `options.ts:220`) defaults to the globs extracted
  from the loaded patterns; with `--api-usage` it defaults to `["**"]`; otherwise it stays undefined and
  **no** module access paths are created.
- `patternProperties` (`setPatternProperties`, `options.ts:234`) is the set of property names appearing
  in patterns. Properties outside it are abstracted to `?` in access paths (§5.4). With `--api-usage` it
  is set to `undefined`, disabling abstraction entirely.

### 13.2 Pattern file loading (`patternmatching/patternloader.ts`)

`loadTapirDetectionPatternFiles(files)` → `removeObsoletePatterns(...)` → `convertTapirPatterns(...)`,
producing `Array<DetectionPattern | undefined>` (undefined marks a parse error, reported per pattern).
`getGlobs` and `getProperties` extract the module globs and property names needed by §13.1.

Input formats (`typings/tapir.ts`): the legacy `PatternWrapper` (`{pattern, id, question?, ...}`) and the
newer `SemanticPatch` (`{version, semanticPatch: {detectionPattern, ...}, semanticPatchId,
breakingChangeId, enabled, comment}`).

### 13.3 The detection-pattern language (`patternmatching/patternparser.ts`, `patterns.ts`)

`parseDetectionPattern(str, canonicalizer)` is a hand-written recursive-descent parser that **throws the
character offset** on failure (so callers can print a caret). It is also runnable standalone:
`node lib/patternmatching/patternparser.js '<pattern>'` parses and unparses.

**Five detection-pattern forms:**

| Syntax | Class | Modifiers |
|---|---|---|
| `import[d] <glob>` | `ImportDetectionPattern` | `d` = only default imports |
| `read[o] <ap>[ base:T]` | `ReadDetectionPattern` | `o` = only when not invoked |
| `write <ap>[ value:T][ base:T]` | `WriteDetectionPattern` | — |
| `call[r\|promise\|notnew] <ap> <filters>` | `CallDetectionPattern` | `r` = result used; `promise` = used as promise; `notnew` = non-`new` only |
| `component <ap> <filters>` | `ComponentDetectionPattern` | — |

`call` and `component` patterns match the *entire call expression* but are written in terms of the
function being called, so the parser wraps the access path in a `CallResultAccessPathPattern` /
`ComponentAccessPathPattern` (`patternparser.ts:378,392`).

**Access path pattern grammar:**

| Form | Class | Meaning |
|---|---|---|
| `<glob>` | `ImportAccessPathPattern` | module matching the glob |
| `p.x` or `p.{x,y}` | `PropertyAccessPathPattern` | property (disjunction of names) |
| `p()` | `CallResultAccessPathPattern` | call result |
| `p<>` | `ComponentAccessPathPattern` | JSX component instantiation |
| `{p,q}` | `DisjunctionAccessPathPattern` | union |
| `(p\q)` | `ExclusionAccessPathPattern` | difference |
| `p**` | `WildcardAccessPathPattern` | transitive closure |
| `p?` | `PotentiallyUnknownAccessPathPattern` | matches even if the value is `@Unknown` |
| `p…` | `AbbreviatedPathPattern` | elided prefix (produced by API-usage abbreviation, §13.6) |

**Filters:**

- `NumArgsCallFilter` — written `[min,max]`, either bound omissible.
- `TypeFilter` — `<selector>:<types>` where the selector is `base` or an argument index, optionally
  followed by `.prop.prop`, and `<types>` is a single type or `{t1,t2}`.

**Types** (`patterns.ts:280-324`): simple types `undefined boolean string number array empty-array object
null function any` (with `function<n>` fixing the arity); value types (`"str"`, numbers, `true`, `false`);
or a TypeScript type name. Exactly one of the three must be present (asserted). `any` is intended only
for access-path selectors.

### 13.4 Matching (`patternmatching/patternmatcher.ts`, 766 lines upstream, 798 in the fork)

`PatternMatcher(fragmentState, typer?)` caches glob→module lookups, access-path-pattern matches (with a
separate cache for write patterns), and the `findUnknowns` result. (fork: the two access-path-pattern
caches are keyed by the pattern alone but results depend on the `moduleFilter`, so they are now scoped to
the filter they were populated under — a call with a different filter clears both. upstream: not scoped,
so descriptors sharing a pattern string could inherit each other's filtered matches.)

`findGlobMatches(glob)` walks `f.moduleAccessPaths`, matching against both the module's official name and
its require name. If a matched module was actually *analyzed* and `--patterns` is on, it logs
`Error: Pattern contains analyzed module <m> (see --ignore-dependencies)` — patterns must refer to
external code for confidence computation to be meaningful.

**Confidence.** Matches come at two levels, `"high"` and `"low"` (`confidenceLevels`, `:97`). A match is
high-confidence exactly when it has no uncertainties (`isHigh`, `tapirpatterns.ts:64`).

**Uncertainty kinds** (`:72-77`):

| Kind | Raised when |
|---|---|
| `"accessPath"` | the access-path match itself is uncertain (low level) |
| `{type: "type", exp, kind, typesToMatch}` | a base/argument/value type filter evaluates to `Maybe` |
| `{type: "numArg", exp, numMinArgs, numMaxArgs}` | the argument count cannot be determined |
| `"maybePromiseMatch"` | uncertain whether the call result is used as a promise |

`generateQuestion(u)` turns an uncertainty into a human-readable question for triage.

**`findDetectionPatternMatches(d, diagnostics?, moduleFilter?)`** (`:520`) dispatches per pattern class:

- **import** — excludes member expressions (`E.default`) and bare identifiers; honours `onlyDefault` via
  `isDefaultImport`.
- **read** — honours `notInvoked` by checking `invokedExpressions`; applies the base filter *only when the
  access-path match is uncertain* (if the path match is certain, the filter is redundant); a `False` type
  result drops the match, `Maybe` adds an uncertainty. Identifier matches from imports additionally
  expand to every recorded use of that identifier (`importDeclRefs`).
- **write** — requires an `AssignmentExpression` with a member-expression target; applies the value filter
  to `exp.right` and the base filter to `exp.left.object`.
- **call** — applies `onlyReturnChanged` (via `callsWithUnusedResult`), `onlyNonNewCalls`, and
  `onlyWhenUsedAsPromise` (via `callsWithResultMaybeUsedAsPromise`, which also raises
  `maybePromiseMatch`); then evaluates every filter, skipping base type filters when the path match is
  already certain.
- **component** — same filter treatment as `call`.

Type checking is delegated to `expressionMatchesType` (`patternmatching/typematcher.ts`), which uses the
AST-level heuristics in `astpatterns.ts` (`getSimpleType`, `getValueType`, `getNumberOfFunctionParams`,
`followProps`) and, when `--typescript` is enabled, the TypeScript checker. All three return `Ternary`
(`True`/`False`/`Maybe`). `astpatterns.ts:38` records the known imprecision: unlike TAPIR, Jelly does not
follow an identifier to its single definition, and "even better, use proper flow analysis!".

`--external-matches` (`fragmentstate.ts:495`) enables `registerEscapingToExternal`, which lets the matcher
also report matches on values that flowed into non-analyzed code
(`findEscapingAccessPathsToExternal`).

### 13.5 Reporting (`patternmatching/tapirpatterns.ts`)

`tapirPatternMatch(tapirPatterns, patterns, solver, typer?, expected?)` logs one line per match with its
confidence and each uncertainty's question, and returns thirteen counters: `matches`, `matchesLow`,
`expectedMatches`, `unexpectedMatches`, `misses`, `expectedLow`, `expectedHigh`, `unexpectedLow`,
`unexpectedHigh`, `matchesTapirFalsePositives`, `missesTapirFalsePositives`, `missesParseErrors`,
`missesFileNotAnalyzed`.

When `expected` is supplied (benchmark mode), matches are cross-referenced against a ground-truth list by
pattern id, file suffix, version, and line/loc — with a regex comparison for `loc` because "Babel parser
tab width is apparently hardwired to 1". Entries whose `questions` contain a `"no"` answer of a
non-transformation type are counted as **TAPIR false positives**.

Pattern matching honours the analysis timeout: a `TimeoutException` is caught, logged, and recorded in
diagnostics rather than propagated.

### 13.6 API usage (`--api-usage`, `patternmatching/apiusage.ts`)

Computes the access-path patterns through which the analyzed code uses **external** modules. Because
`--api-usage` implies `--ignore-dependencies`, every dependency is external by construction.

Starting from `f.moduleAccessPaths`, it iteratively expands into property reads, property writes, calls,
and components using the four recorded maps. Results are grouped by `PatternType`
(`import | read | write | call | component`).

**Abbreviation** (`:54-81`) keeps patterns readable: chains longer than three levels are shortened using
`AbbreviatedPathPattern` (rendered `…`), with distinct rules for call-result links —
`m…()d → m…d`, `m…b()d → m…d`, `mab()d → ma…d`, `mabcd → ma…cd`.

Reads that occur in the *callee* position of a call are excluded from the output (they are already
reported as calls). `convertAPIUsageToJSON` emits
`{import|read|write|call|component: {"<pattern>": [{filename, start, end}, ...]}}`.

### 13.7 Exported API (`--api-exported`, `--find-access-paths`)

`getAPIExported(f)` (`apiexported.ts:29`) computes, for every reachable token, the set of access-path
patterns through which external clients could obtain it. It seeds from every module's `module.exports`
and iterates over object properties and function return values, capped at `MAX_ACCESS_PATHS = 10` per
token, and skipping a path when a prefix is already recorded.

`--find-access-paths <file:line>` (`reportAccessPaths`, `:159`) locates the innermost function containing
that line, computes the set of functions and modules that may reach it (backwards over
`functionToFunction` and `requireGraph`), and prints both the reaching functions (nearest first, with
their successors toward the target) and the sorted access paths through which those functions are
externally reachable.

---

## Part 14 — Vulnerability Exposure Analysis

### 14.1 Input format (`typings/vulnerabilities.ts`)

A `Vulnerability` is either `{osv: OpenSourceVulnerability}` or `{npm: NpmAuditVulnerability}`,
optionally augmented with **one** of:

- `loc: {filename, [start: {line, column}, end: {line, column}]}` — a code location, or
- `patterns: Array<string>` — TAPIR detection patterns.

`getVulnerabilityId(v)` returns `v.osv.id` or `v.npm.url` (typically a GHSA advisory URL). (fork: it
returns `<unknown-vulnerability>` instead of throwing on a malformed descriptor.)

(fork) `validateVulnerabilities(loaded, file)` checks the file at load time in both `main.ts` and
`server.ts`: it must be an array of objects, each with an `osv` object carrying a non-empty `id` or an
`npm` object carrying a non-empty `url`; a TAPIR pattern descriptor passed to `-v` is reported as such.
Those are errors. A descriptor with no `patterns` and no `loc` (package-level matching only) produces one
aggregated warning. Upstream performed no validation.

### 14.2 Version matching (`checkPackageMatchesVulnerability`, `vulnerabilitydetector.ts:370`)

Follows the OSV evaluation algorithm. For OSV entries: match the package name, accept immediately when
the package version is unknown, accept on an exact `versions` hit, else evaluate `ranges`. Within a
range, `limit` events establish an upper bound (`*` or `version < limit`), and the `introduced`/`fixed`/
`last_affected` events are folded left-to-right into a boolean (assuming they are already sorted).
For npm-audit entries: `semver.satisfies(version, range)`.

### 14.3 Detection during analysis

The detector is wired into `GlobalState` and receives three callbacks as the analysis proceeds:

- `reachedPackage(p)` — logs `Detected vulnerable package ...`.
- `reachedModule(m)` — a vulnerability with no `filename` matches *every* module of the package; one with
  a `filename` but no range additionally marks the module's top-level function.
- `reachedFunction(f)` — exact `start`/`end` line/column match.

These three consider only **location**-based descriptors; pattern-based ones are handled afterwards.

### 14.4 `collectAllVulnerabilityResults` (`:447`)

1. `patternMatch(...)` — run every vulnerability's detection patterns through the `PatternMatcher`, with a
   `moduleFilter` that restricts matches to modules whose package actually matches the vulnerability's
   version range. (fork: one filter is built per vulnerability; upstream: one per pattern.)
2. Fold pattern matches into the function/module/package match maps.
3. `findPackagesThatMayDependOnVulnerablePackages` — backwards closure over
   `PackageInfo.directDependencies`, ignoring dependents of entry packages.
4. `findModulesThatMayDependOnVulnerableModules` — backwards closure over `ModuleInfo.directDependents`.
5. `findFunctionsThatMayReachVulnerableFunctions` — backwards closure over `functionToFunction` **and**
   `requireGraph`, ignoring call edges into entry packages.
6. `findCallsThatMayReachVulnerableFunctions` — lifts the function result to call sites via
   `callToFunctionOrModule`.
7. If `--callstacks-json`, build per-vulnerability call graphs and extract paths (§14.5).
8. Populate ~16 diagnostics counters, each in both an all-packages and an entry-package-only variant.

All backwards closures share `propagateBackwards` (`:271`), a simple worklist that avoids re-adding
already-recorded vulnerabilities.

### 14.5 Call stacks (`--callstacks-json`)

`findVulnerabilityCallGraphs` (`:504`) builds, per vulnerability, a graph whose nodes are call sites,
searching **backwards** from the vulnerability's targets via a reversed `callToFunctionOrModule`. Nodes in
entry packages become **sources**. Edge weight is `Math.sqrt(number of callees at that call site)` — a
heuristic penalty for imprecise call sites (`TODO: how to choose edge weights?`).

`findVulnerabilityPaths` (`:570`) adds a common sink node and runs **Yen's k-shortest-paths algorithm**
(`misc/paths.ts`, `yen`) from each source, bounded by `MAX_PATHS_PER_SOURCE = 5` and
`MAX_SOURCES = 5`. Each returned stack entry carries the package name, the source location, and a
`confidence` of `1 / max(1, weight)`.

The output type is `VulnerabilityPaths` (`typings/callstack.ts`) with `analysisLevel: "function-level"`.

(fork) Without `-v` there is no detector, so `vr` is `{}`: `main.ts` writes `vr.paths ?? []` (an empty
list), and the `Vulnerability collection` diagnostics line is printed in `main.ts` right after the
collection runs, only when a detector exists (fork row 15; it used to read 0 ms from `analyzer.ts`). (upstream: `writeFileSync` threw `ERR_INVALID_ARG_TYPE` on the undefined
`vr.paths`, and `--diagnostics` threw a `TypeError` on `d.vulnerabilities!`.)

### 14.6 Reporting

`reportResults` (`--vulnerabilities-full`) prints four categories of warning, all filtered to entry
packages at `info` level and to dependency packages at `debug` level:

```
Entry packages that depend on package with vulnerability: N
Entry package modules that depend on module with vulnerability: N
Entry package functions that may reach function with vulnerability: N
Entry package function call site that may reach function vulnerability: N
```

followed by the call stacks, each frame annotated with its confidence. Two `TODO`s note that the results
are not yet stored in a structured file beyond `--matches-file`/`--callstacks-json`, and that SARIF output
is not implemented.

---

## Part 15 — TypeScript Support

Three distinct roles:

1. **Stripping** — every `.ts`/`.tsx` file is parsed with the `typescript` Babel plugin and desugared by
   `@babel/plugin-transform-typescript`, plus Jelly's own rewrite of `export =` / `import =`
   (§7.1, §7.2).
2. **Module resolution** — `typescript/moduleresolver.ts` (`TSModuleResolver`) caches `tsconfig.json`
   lookups and resolves specifiers from `.ts/.tsx/.mts/.cts` files (`misc/files.ts:136`). It is also used
   by the approximate-interpretation ESM hook (`approx/hooks.ts:49`).
3. **Type inference** (`--typescript`, `--typescript-library-usage`) — `typescript/typeinferrer.ts`
   builds a real `ts.Program`. If a `tsconfig.json` exists **inside basedir** it is used; otherwise a
   default program is created with `target: ES5`, `module: CommonJS`, `allowJs`, `checkJs`.
   `getTypeAtLocation` backs the `TypeFilter` evaluation in pattern matching, and `getLibraryUsage`
   produces the `{files, packages}` JSON of Mode 4.

---

## Part 16 — Server Mode

`jelly-server` (`src/server.ts`) offers the same analyses over a line-oriented JSON protocol.

### 16.1 Transport

- **Requests** arrive on **stdin**, one JSON object per line.
- **Responses** are written to **stdout** with the two-line header
  `Content-Length: <bytes>\r\n\r\n` followed by the payload and a trailing `\r\n`.
- Responses are asynchronous; correlate via `request_seq`.
- Server options: `-f/--logfile` (default `$TMPDIR/jelly-<pid>.log`), `-l/--loglevel` (default `error`),
  `-r/--loglevel-server` (default `info`). Analysis log levels `debug`/`verbose` are downgraded to `info`
  to keep internal analysis chatter out of server logs (`server.ts:87`).
- `rl.on("close")` and `SIGINT` both exit cleanly.

### 16.2 Commands (`typings/ipc.ts`, handlers at `server.ts:193-410`)

| Command | Arguments | Response | Notes |
|---|---|---|---|
| `options` | `Partial<typeof options>` | simple | also loads vulnerability patterns if `vulnerabilities` set (fork: validated first; an invalid file yields an error response) |
| `expandpaths` | paths | `Array<string>` | runs `expand()` |
| `files` | file list | simple | also auto-detects and resolves basedir |
| `analyze` | — | simple | sets tracked modules/pattern properties, then `analyzeFiles` |
| `abort` | — | simple | sets the abort flag polled by the solver |
| `clear` | — | simple | drops analysis data, runs `gc()` if available |
| `reset` | — | simple | `clear` + `resetOptions()` |
| `typescript` | — | simple | builds a `TypeScriptTypeInferrer` |
| `diagnostics` | — | `AnalysisDiagnostics` | valid during *or* after analysis |
| `callgraph` | — | `CallGraph` | |
| `htmlcallgraph` | — | simple | requires `options.callgraphHtml` |
| `htmldataflowgraph` | — | simple | requires `options.dataflowHtml` |
| `reachablepackages` | — | `[{name, version?}]` | |
| `tslibraryusage` | — | `LibraryUsageJSON` | requires prior `typescript` |
| `apiusage` | — | `AccessPathPatternToLocations` | requires `options.apiUsage` set *before* analyze |
| `patternfiles` | file list | simple | loads TAPIR patterns from files |
| `patterns` | `SemanticPatch[]` | simple | loads TAPIR patterns inline |
| `patternmatch` | — | `PatternMatchesJSON` | requires patterns + completed analysis |
| `exit` | — | — | `process.exit(0)` |

Guard rails: commands that mutate configuration refuse while `analyzing`; result commands refuse when no
solver exists. Unknown commands and unparseable input produce error responses.

**Maintenance note:** `server.ts` must be kept in sync with `main.ts` when adding options or validation.
Two `TODO`s flag current drift: the `--patterns`/`--vulnerabilities` mutual exclusion is *not* checked in
server mode (`main.ts:171`), and the vulnerability detector is not consulted when computing globs/props in
the `options` handler (`server.ts:205`).

---

## Part 17 — Diagnostics

### 17.1 The standard summary block (`analyzer.ts:207-218`)

```
Analyzed packages: P (reached: R), modules: M, functions: F, code size main: XKB, dependencies: YKB
Call edges function->function: A, call->function: B
Calls with zero or one callee: n/t (p%), multiple: n/t (p%), native or external: n/t (p%)
Functions with zero callers: n/F (p%), reachable functions: n/F (p%)
Analysis time: Tms, memory usage: MMB (without --gc)
Analysis errors: E, warnings: W (show all with --warnings-unsupported)
```

Reading these:

- **packages** (fork) — `P` (`d.packagesAnalyzed`, computed by `countAnalyzedPackages`) = packages with at
  least one analyzed (included) module; `R` (`d.packages` = `packageInfos.size`) = distinct `name@version`
  strings for which at least one file was reached by module resolution or approximate interpretation.
  The `(reached: R)` suffix is printed only when `R > P`. Both are assigned once, just before this
  block. Duplicate installs of the same version collapse; different versions do not; unresolvable imports
  contribute nothing; packages excluded by `--exclude-packages`/`--include-packages` count in `R` only.
  (upstream: a single `Analyzed packages: ${d.packages}` — the reached count — sampled in the module loop.)
- **modules** = source files parsed, one per file. `modules` and `packages` are two levels of the same
  hierarchy (package → module → function), not two views of one number.
- **native or external** counts call sites with zero *analyzed* callees that may nonetheless call a known
  native function, an external function, or either.
- **reachable functions** is computed from the entry modules over `functionToFunction ∪ requireGraph`.

### 17.2 `--diagnostics` extras (`analyzer.ts:219-239`)

```
Propagations: N, listener notification rounds: N
Fixpoint wave limit reached: N times                     (only with --max-waves)
Constraint vars: V (Vtotal), tokens: T, subset edges: S, max tokens: N, max subset out: N, redirections: N
Listeners (notifications) token: L (N), bounded: L (N), array: L (N), obj: L (N)
Canonicalize vars: N (calls), tokens: N (calls), access paths: N (calls)
Propagation: Tms, listeners: Tms, finalization: Tms
Patching time escape: Tms, approx: Tms, other: Tms
Cycle elimination: Tms, runs: N, nodes removed: N        (unless --no-cycle-elimination)
<approx diagnostics>                                      (with --approx)
<patching diagnostics>                                    (with --approx or --approx-load)
Vulnerability collection: Tms                             (with --callstacks-json or --vulnerabilities-full; fork: and -v)
```

### 17.3 `AnalysisDiagnostics` fields (`analysis/diagnostics.ts`)

Sizes: `packages`, `packagesAnalyzed` (fork), `modules`, `functions`, `vars`, `listeners`, `tokens`, `subsetEdges`, `uniqueTokens`,
`codeSize`, `codeSizeMain`, `codeSizeDependencies`, `maxMemoryUsage`.

Call graph: `functionToFunctionEdges`, `callToFunctionEdges`, `totalCallSites`, `callsWithUniqueCallee`,
`callsWithMultipleCallees`, `callsWithNoCallee`, `nativeOnlyCalls`, `externalOnlyCalls`,
`nativeOrExternalCalls`, `functionsWithZeroCallers`, `reachableFunctions`.

Solver: `propagations`, `unprocessedTokensSize`, `wave`, `round`, `listenerNotificationRounds`,
`tokenListenerNotifications`, `tokenListener2Notifications`, `arrayEntriesListenerNotifications`,
`objectPropertiesListenerNotifications`, `waveLimitReached`, `indirectionsLimitReached`,
`totalCycleEliminationTime`, `totalCycleEliminationRuns`, `totalPropagationTime`, `totalListenerCallTime`.

Phases: `analysisTime`, `finalizationTime`, `patternMatchingTime`, `totalEscapePatchingTime`,
`totalApproxPatchingTime`, `totalOtherPatchingTime`.

Status: `aborted`, `timeout`, `errors`, `warnings`, `unhandledDynamicPropertyWrites`,
`unhandledDynamicPropertyReads`, `lastPrintDiagnosticsTime`.

Nested: `vulnerabilities?: VulnerabilityDiagnostics`, `approx?: ApproxDiagnostics`,
`patching?: PatchingDiagnostics`.

### 17.4 Message classes

- `f.error(msg, node?)` — real analysis errors (unresolved modules, unexpected AST shapes).
- `f.warn(msg, node?)` — recoverable problems (conditionally loaded module unresolved, module outside
  basedir, wave limit reached).
- `f.warnUnsupported(node, msg?)` — unsupported language or library features; **suppressed unless
  `--warnings-unsupported`**, but always counted.

All three deduplicate via the hybrid-set helper `addMapHybridSet`.

### 17.5 Debugging recipes

```bash
NODE_OPTIONS=--enable-source-maps  jelly ...   # source-mapped stack traces
NODE_OPTIONS=--max-old-space-size=8192 jelly ...
jelly -l debug ...        # every constraint added, every token propagated
jelly -l verbose ...      # per-wave/round progress, reached packages, escaping objects
jelly --diagnostics ...   # solver statistics block
jelly --modules-only <entry>   # list reached packages/modules without pointer analysis
```

---

## Part 18 — Testing Infrastructure

### 18.1 Layout

```
tests/
  approx/         approximate-interpretation tests + hints-*.json oracles
  dynamic/        dynamic call graph tests
  helloworld/     minimal app with real dependencies
  interop/        module-interop helper tests
  micro/          focused micro-benchmarks: 124 top-level source files, 91 .json dynamic CG oracles, 9 sub-directories
  mochatest/      mocha-based dynamic CG test
  npm-packages/   real npm packages
  output/         output-format tests
  unit/           unit tests
  vulnerabilities/ vulnerability descriptors and expectations
  install.sh, regenerate-dynamic-callgraphs.sh
```

(fork) Additional directories: `approxblob/` (Blob/File sandbox case), `approxhang/` (per-module
watchdog), `dataflow/` (`--dataflow-json` fixtures), `parsecache/` (AST cache), `scopecount/` (the
"Analyzed packages" figure), `tokenbucket/` (several tokens per allocation site), `setimmediate/` (timer callback arguments).

`npm run tests-install` (`tests/install.sh`) runs `npm ci` in `tests/{helloworld,mochatest,vulnerabilities,
npm-packages}`. **This is required before `npm test`.**

### 18.2 `jest.config.js` — why `maxWorkers: 1`

```js
{ preset: "ts-jest", testEnvironment: "node", maxWorkers: 1,
  setupFilesAfterEnv: ["jest-expect-message"], coverageProvider: "v8",
  coverageDirectory: "tmp/coverage", roots: ["tests"], testMatch: ["**/*.test.ts"] }
```

`maxWorkers: 1` is **not optional**: `src/options.ts` exports a mutable module-level `options` singleton
that tests overwrite via `resetOptions()` + `Object.assign`. Parallel workers would race on it.

### 18.3 `runTest` (`src/testing/runtest.ts`)

Registers a `describe` block that runs the analysis **once** in `beforeAll` and then asserts. Accepted
expectations:

| Group | Assertions |
|---|---|
| analysis facts | `functionInfos`, `moduleInfos`, `packageInfos`, `numberOfFunctionToFunctionEdges`, `numberOfCallToFunctionEdges`, `oneCalleeCalls` |
| soundness | `funFound`/`funTotal`, `callFound`/`callTotal`, `reachableFound`/`reachableTotal` against a recorded dynamic call graph |
| patterns | `matches.total`, `matches.low` |
| API usage | `apiUsageAccessPathPatternsAtNodes` |
| vulnerabilities | `vulnerabilitiesMatches` |
| structure | `hasEdges: [[from, to], ...]`, `containsTokens: [[varSubstring, size], ...]` |

**Soundness defaults to full**: unless the test says otherwise, `fun2funFound` must equal
`fun2funTotal`, and likewise for calls and reachability (`runtest.ts:137-140`).

**Cycle-elimination regression** (only when `options.cycleElimination`), two tests:

1. *Data structure invariants* — every variable in `tokens`, in both edge maps, and in `tokenListeners`
   must be a representative; every redirected variable must be absent from `f.vars`.
2. *Results equivalence* — re-run the whole analysis with `cycleElimination: false` and assert
   `expect(solver2).toMatchAnalysisResults(solver)` (custom matcher in `src/testing/compare.ts`).

### 18.4 Interpreting golden-value churn

Expected counts are **golden values**. Any change to the analysis shifts them across many `tests/micro`
entries; updating those numbers is normal. But a change in the **soundness** numbers
(`funFound`/`callFound`/`reachableFound` versus their totals) means precision or recall actually moved —
that is a real result, not a bookkeeping update.

Run a subset with `npm test -- -t tests/helloworld` (regex over describe/test names).

---

## Part 19 — Soundness, Precision, and Known Limitations

### 19.1 Deliberate unsoundness

The README states outright that Jelly "models the main parts of the ECMAScript language and standard
library (**intentionally not fully soundly!**)" and "(for now) treats the Node.js standard library as
unknown code". Concretely:

- **Node built-ins** resolve to `@Unknown` (`operations.ts:785`). No models for `fs`, `http`, `child_process`, …
- **Dynamic property access** is modelled only for arrays; every other case records an *unhandled dynamic
  property read/write* and relies on `@Unknown`, on `--patch-dynamics`, or on approximate interpretation.
- **Arrays**: precise indices only up to 10 elements; anything larger or after a spread collapses into
  `%ARRAY_UNKNOWN`. Dynamic reads from arrays assume only index properties are read. Prototype-chain
  reads are ignored for dynamic array access.
- **Interop helpers** are recognized **by name**, which is unsound in general and fails on minified code
  (`operations.ts:273`). `__webpack_require__` is not modelled.
- **`--obj-spread` and `--proto` are off by default** — object spread and `__proto__` assignment are
  unmodelled unless requested.
- **Native property writes** are refused unless `--native-overwrites`.
- **`--no-natives`** disables the Node.js model and all native method tokens.
- **Getter/setter heuristics**: getters and setters are skipped for global natives and for property names
  in the "unlikely getter/setter" set (`[[Prototype]]`, `prototype`, `toString`, array indices).
- **Only zero-parameter getters and one-parameter setters** are treated as accessors.
- **Own vs. inherited properties**: `addForAllObjectPropertiesConstraint` documents that Jelly cannot
  distinguish own properties; all properties ever read are treated as own properties, even when the read
  happened on a descendant.
- **Escape analysis** does not treat arguments to non-modelled native functions as escaping.
- **String literals are not tracked** as values (`constraintvarproducer.ts:74`).
- **`CatchClause` is unhandled**; exception flow is not modelled beyond `registerEscaping` at `throw`.
- **`ExportNamespaceSpecifier`**, **`MetaProperty`** (`new.target`), **spread in call arguments**, and
  **`with`** are unsupported.
- **`export *`** only re-exports explicitly known properties.
- **Rest/object patterns** copy only explicit properties, not unknown computed ones.

### 19.2 Sources of imprecision

- Flow- and context-insensitivity: one summary per function; all call sites merge.
- `PackageObjectToken` is a whole-package fallback value.
- `@Unknown` access-path tokens propagate freely once introduced.
- `--patch-method-calls` deliberately over-approximates by name (capped at 25 candidates).
- `--patch-dynamics` injects `@Unknown` plus a package object into empty reads.
- Cycle elimination merges variables, which is sound but coarsens *variable-level* reporting (the test
  harness verifies token-level results are unchanged).

### 19.3 Early termination

Four mechanisms produce **partial, unsound** results, all of which are reported and all of which trigger
the `finalizeCallEdges` full sweep:

| Mechanism | Diagnostic | Log line |
|---|---|---|
| `--timeout` | `d.timeout` | `Time limit reached, analysis aborted` |
| server `abort` | `d.aborted` | `Received abort signal, analysis aborted` |
| `--max-waves` | `d.waveLimitReached` | `Warning: Wave limit reached, analysis terminated early` |
| `--max-indirections` | `d.indirectionsLimitReached` | `Warning: Indirection limit reached, analysis terminated early` |

### 19.4 Scaling guidance

From `README.md:80-82` and the options themselves:

- Analyzing all dependencies can take a very long time. Use `--max-indirections` or `--timeout` for
  partial results, and `--include-packages`/`--exclude-packages` to narrow scope.
- `--ignore-dependencies` reduces the analysis to the entry files (and drops the analyzed package count
  to the entry package; fork: resolved dependencies still show up as `(reached: R)`).
- `--max-file-size` skips generated bundles and minified megafiles.
- `--modules-only` gives the reachable-module set at a fraction of the cost.
- `--skip-tests` avoids test directories inside dependencies.

### 19.5 `// TODO:` comments

The authors use `// TODO:` liberally to mark known unsoundness and open questions. **They are
informative, not necessarily actionable** — a `TODO` is documentation of a modelling decision as often as
it is a work item. This document quotes many of them precisely because they define the analysis's
boundaries.

---

## Part 20 — Conventions for Working on the Code

- **`tsconfig.json` is fully strict**, including `noUnusedLocals` and `noImplicitReturns`;
  `composite: true` with build info in `tmp/`.
- **Logging** goes through `src/misc/logger.ts` (winston), never `console.log`. Long-running phases call
  `writeStdOutIfActive(...)` for TTY progress.
- **New CLI options** must be declared in three places: `main.ts` (commander), the `options` type *and*
  defaults in `options.ts`, and — if server-relevant — `server.ts`.
- **New universally quantified constraints** must add a new `TokenListener` constant; never reuse one.
- **Do not cast around `RepresentativeVar`.** Obtain representatives via `f.getRepresentative(v)` or the
  `f.isRepresentative(v)` guard.
- **`ObjectPropertyVar.make` must go through the solver** so property and array-entry listeners fire; use
  `ConstraintVarProducer.objPropVar`.
- **Prefer the map/set helpers** in `misc/util.ts` and `misc/arraymap.ts` (`mapGetSet`, `mapGetMap`,
  `mapGetArray`, hybrid sets, `ArrayMap*`) over ad-hoc nested-map code — memory footprint is a real
  constraint on large analyses.
- **The approx sandbox/proxy boundary is security-relevant**: it executes the analyzed code.

---

## Part 21 — Source File Index

Line counts are for the vendored fork; where a file differs from upstream `b799ed4`, the upstream count
is given in parentheses.

### `src/analysis/` — the analysis engine

| File | Lines | Role |
|---|---|---|
| `analyzer.ts` | 287 (242) | `analyzeFiles` — the pipeline |
| `solver.ts` | 959 | constraint API, listeners, `propagate`, cycle elimination |
| `globalstate.ts` | 417 (398) | canonicalization, package/module/function registry, `reachedFile` |
| `fragmentstate.ts` | 879 | the constraint graph and all derived facts; `RepresentativeVar` |
| `operations.ts` | 1081 | semantic models of calls, property access, assignment, modules |
| `astvisitor.ts` | 875 | AST traversal → constraints |
| `constraintvars.ts` | 234 | constraint variable classes |
| `constraintvarproducer.ts` | 166 | canonical factory for constraint variables |
| `tokens.ts` | 158 | abstract value classes and `ObjectKind` |
| `accesspaths.ts` | 88 | access path classes |
| `listeners.ts` | 61 | the `TokenListener` enum |
| `infos.ts` | 118 | `PackageInfo`, `ModuleInfo`, `DummyModuleInfo`, `FunctionInfo` |
| `escaping.ts` | 120 | escape analysis |
| `finalization.ts` | 80 | final call edge collection, getter calls |
| `modulefinder.ts` | 55 | `--modules-only` scanner |
| `diagnostics.ts` | 146 (113) | `AnalysisDiagnostics` |

### `src/natives/` — standard library models

| File | Lines | Role |
|---|---|---|
| `ecmascript.ts` | 1896 | ECMAScript model; special property constants; `METHODS` |
| `nativehelpers.ts` | 1105 (1098) | reusable modelling primitives |
| `nativebuilder.ts` | 234 | model assembly; `SpecialNativeObjects` |
| `nodejs.ts` | 172 | Node.js model; `MODULE_PARAMETERS` |

### `src/parsing/`, `src/patching/`, `src/approx/`, `src/dynamic/`

| File | Lines | Role |
|---|---|---|
| `parsing/parser.ts` | 111 (99) | Babel parse + desugar (fork: consults the AST cache) |
| `parsing/astcache.ts` | 222 (fork, new) | `--parse-cache` persistent AST cache |
| `parsing/extras.ts` | 177 | TS `export=`/`import=` rewrite, default constructors, AST preprocessing |
| `patching/patchdynamics.ts` | 84 | dynamic-write-driven read patching |
| `patching/patchmethodcalls.ts` | 89 | name-based method call patching |
| `patching/patchthis.ts` | 81 | `this` patching |
| `approx/approx.ts` | 1053 | the instrumented interpreter (child process) |
| `approx/transform.ts` | 534 | instrumentation Babel plugin |
| `approx/processmanager.ts` | 537 (241) | parent-side process manager |
| `approx/sandbox.ts` | 118 (87) | global builtin sandboxing |
| `approx/proxy.ts` | 134 | the universal proxies |
| `approx/hooks.ts` | 151 | ESM resolve/load hooks |
| `approx/hints.ts` | 144 | hint storage and merging |
| `approx/patching.ts` | 371 (317) | hint → constraint patching |
| `approx/diagnostics.ts` | 196 (132) | approx and patching diagnostics types |
| `dynamic/dyn.ts` | 525 | NodeProf/Jalangi analysis |
| `dynamic/sourcemaps.ts` | 106 | source map decoding |
| `dynamic/sources.ts` | — | source classification helpers |

### `src/patternmatching/`

| File | Lines | Role |
|---|---|---|
| `patternmatcher.ts` | 798 (766) | detection pattern and access-path matching |
| `vulnerabilitydetector.ts` | 626 (621) | vulnerability matching, reachability, call stacks |
| `patternparser.ts` | 398 | detection-pattern parser |
| `patterns.ts` | 324 | pattern and type AST |
| `apiexported.ts` | 195 | exported API access paths |
| `apiusage.ts` | 184 | external API usage |
| `tapirpatterns.ts` | 177 | TAPIR benchmark driver and reporting |
| `astpatterns.ts` | 116 | AST-level type heuristics |
| `typematcher.ts` | — | `expressionMatchesType` |
| `patternloader.ts` | — | pattern file loading, globs, properties |
| `diagnostics.ts` | 102 | `VulnerabilityDiagnostics` |

### `src/output/`, `src/typescript/`, `src/typings/`, `src/misc/`, `src/testing/`

| File | Lines | Role |
|---|---|---|
| `output/analysisstatereporter.ts` | 629 | call graph JSON, token dumps, all `--report`-style output |
| `output/compare.ts` | 459 | call graph comparison, precision/recall/reachability |
| `output/visualizer.ts` | 477 | HTML call graph and data-flow graph |
| `output/merge.ts` | 111 | call graph merging |
| `output/reachablefile.ts` | 120 | `--reachable-file` |
| `output/matchesfile.ts` | 109 | `--matches-file` |
| `output/dataflowfile.ts` | 448 (fork, new) | `--dataflow-json` serializer |
| `output/graphviz.ts` | 104 | dot output (CLI disabled) |
| `output/tostringwithcode.ts` | — | source snippets for the visualizer |
| `typescript/typeinferrer.ts` | 241 | TS program, type queries, library usage |
| `typescript/moduleresolver.ts` | — | cached TS module resolution |
| `typings/callgraph.ts` | 78 | call graph JSON schema |
| `typings/ipc.ts` | 233 | server protocol |
| `typings/hints.ts` | 114 | approx hint schema |
| `typings/jalangi.ts` | 352 | NodeProf/Jalangi API |
| `typings/tapir.ts` | 97 | TAPIR pattern/benchmark schema |
| `typings/vulnerabilities.ts` | 144 (61) | OSV / npm-audit schema (fork: plus `validateVulnerabilities`) |
| `typings/dataflow.ts` | 283 (fork, new) | `--dataflow-json` schema |
| `typings/callstack.ts` | — | vulnerability call stack schema |
| `misc/util.ts` | 572 | locations, hybrid sets, map helpers, `strHash`, `Ternary` |
| `misc/esm.ts` | 551 | from-scratch ESM resolution |
| `misc/files.ts` | 304 | entry expansion, module resolution, basedir detection |
| `misc/paths.ts` | 266 | Yen's k-shortest-paths |
| `misc/asthelpers.ts` | 358 | AST queries used throughout the analysis |
| `misc/packagejson.ts` | 159 | `package.json` parsing, `packagekey`, `exports` regex |
| `misc/arraymap.ts` | — | index-based maps |
| `misc/scc.ts` | 76 | Nuutila SCC |
| `misc/worklist.ts` | 44 | FIFO worklist with draining iterator |
| `misc/timer.ts` | 35 | timing, `TimeoutException` |
| `misc/memory.ts` | 27 | heap usage and limit |
| `misc/logger.ts` | — | winston setup, TTY helpers |
| `testing/runtest.ts` | 245 | jest harness |
| `testing/compare.ts` | 335 | `toMatchAnalysisResults` matcher |
| `testing/runner.ts`, `testing/fetch.ts` | — | benchmark runner support |

---

## Part 22 — Glossary

**Access path** — a symbolic description of how a value can be obtained from a module interface, e.g.
`<lodash@4.17.21>.get()`. Used to describe values crossing the analyzed/non-analyzed boundary.

**Allocation-site abstraction** — one abstract object per syntactic allocation expression.

**Bounded listener** — a universally quantified constraint whose notifications are deferred to the next
*round*, enabling indirection bounding.

**Canonicalization** — interning constraint variables, tokens, and access paths so pointer equality is
semantic equality.

**Constraint variable** — a location that holds a set of tokens; the left-hand side of `⊆` constraints.

**Escaping object** — an object reachable from outside the analyzed fragment (via exports, external
calls, or returns from escaping functions).

**Entry package / entry module** — the package or module containing the entry files (`isEntry`).

**Fragment** — a unit of analysis state; in the current implementation a single `FragmentState` covers
the whole run.

**Hint** — an observation from approximate interpretation (read, write, require, or eval) fed back into
the static analysis.

**Ignored module** — a module reached by resolution but excluded from analysis by
`--ignore-dependencies`, `--include-packages`, `--exclude-packages`, or `--max-file-size`.

**Indirection bounding** — capping the number of bounded-listener rounds, thereby bounding how many
levels of call/write indirection are followed.

**Listener ID** — the `bigint` fingerprint of a `(TokenListener, node?, token?, string?)` key; must
uniquely determine the registered closure.

**Package object token** — `*[pkg]`, the coarse "some unknown value of package P" abstraction.

**Representative** — the surviving variable after cycle elimination merges an SCC; typed
`RepresentativeVar`.

**Round** — one drain of the bounded-listener queue inside `propagate`.

**Token** — an abstract value.

**Tracked module** — a module whose interface is described with access paths (per
`--tracked-modules` / pattern globs).

**Uncertainty** — a recorded reason a pattern match is low-confidence.

**Wave** — one iteration of the `propagate` fixpoint loop.

---

## Appendix A — Worked Example

```bash
jelly -j cg.json -m cg.html node_modules/winston
```

1. `autoDetectBaseDir(["node_modules/winston"])` → the enclosing `node_modules` directory.
2. `expand` walks `node_modules/winston`, yielding its `.js` files as entry files.
3. `buildGlobalNatives` installs the ECMAScript and Node.js models.
4. Each entry file is `reachedFile(..., entry=true)`, creating `PackageInfo("winston", "3.18.3", ...)`.
5. The worklist drains: each file is parsed, desugared, preprocessed, and visited; `require`/`import`
   resolution enqueues more files across `winston`'s dependency tree.
6. `propagate("Analyzing")` reaches a fixpoint.
7. Escape analysis, then `patchThis`, then another `propagate`; the outer loop repeats if new files
   appeared.
8. `finalizeCallEdges` adds getter calls.
9. Summary line reports e.g. `Analyzed packages: 76, modules: 333, ...` — 333 files across 76 distinct
   `name@version` identities, averaging ~4.4 files per package. (That figure was produced by upstream,
   where it counted packages *reached*; the fork prints `Analyzed packages: P (reached: R)`, see §17.1.)
10. `cg.json` is written in the `typings/callgraph.ts` format; `cg.html` embeds the collapsible
    package → module → function graph.

To see exactly which packages were reached, without paying for the pointer analysis:

```bash
jelly --modules-only node_modules/winston
```

At the end, every reached package and its modules are printed under `Packages and modules:`
(`analysisstatereporter.ts:487`); diffing those names against a `node_modules` listing shows concretely
which installed packages were never imported from the entry files. (The verbose
`Reached package <name@version> at <dir>` log at `globalstate.ts:307` is suppressed under
`--modules-only`; use `-l verbose` without it to see those lines.)

## Appendix B — Option Interaction Cheat Sheet

| If you set… | Then… |
|---|---|
| `--api-usage` | `--ignore-dependencies` is forced on; `patternProperties` is disabled; `trackedModules` defaults to `**` |
| `--patterns` | `trackedModules` defaults to the patterns' globs; analyzed modules matching a pattern glob raise an error |
| `--patterns` + `--vulnerabilities` | rejected (`main.ts:171`) |
| `--vulnerabilities` | patterns from vulnerability descriptors are unioned into globs and properties |
| `--gc` without `--expose-gc` | Jelly respawns itself |
| `--dynamic` in a `pkg` binary | rejected |
| `--full-indirection-bounding` without `--max-indirections` | no effect (the bounding check is gated on `maxIndirections !== undefined`) |
| `--max-waves` / `--max-indirections` / `--timeout` / server abort | partial results; `finalizeCallEdges` does a full callee sweep |
| `--no-natives` | Node.js model and all native method tokens dropped; ECMAScript globals and `exports`/`module` remain |
| `--proto` | `INTERNAL_PROTOTYPE()` becomes the visible property `__proto__` and stops being an internal property |
| `--modules-only` | no constraint generation, no patching, no pointer analysis |
| `--library` | escape analysis considers entry-package modules even outside `node_modules`; entry expansion treats everything as if inside `node_modules` |
| `--external-matches` | `registerEscapingToExternal` starts recording, enabling matches on values that left the analyzed code |
