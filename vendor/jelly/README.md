# Jelly

[![License](https://img.shields.io/github/license/cs-au-dk/jelly)](LICENSE)
[![npm version](https://img.shields.io/npm/v/@cs-au-dk/jelly)](https://www.npmjs.com/package/@cs-au-dk/jelly)

#### Copyright © 2023-2026 Anders Møller & Oskar Haarklou Veileborg

> **This is the Marabou fork of Jelly** (`0.13.0-marabou.1`), vendored at `vendor/jelly` in the Marabou
> repository and consumed as `"@cs-au-dk/jelly": "file:vendor/jelly"`. On top of upstream v0.13.0
> (commit `b799ed4`) it adds, among others, `--dataflow-json` (documented below), `--parse-cache`, the
> approx budget flags (`--approx-loop-limit`, `--approx-timeout`, `--approx-module-timeout`),
> vulnerability-file validation, pattern-matcher cache scoping and several approximate-interpretation
> fixes. The delta against upstream is tabulated in `Docs/jelly-technical-reference.md` §0.5 of the
> Marabou repository. Apart from this note, the install remark below, the "Value-flow graph output"
> section and a corrected `bin` path, this README is the upstream text.

Jelly is a static analyzer for performing

* *call graphs construction*,
* *library usage pattern matching*, and
* *vulnerability exposure analysis*

for JavaScript (and TypeScript) programs that use the Node.js platform.

The analyzer design is based on ideas from JAM [1], TAPIR [2] and ACG [3] with support for approximate interpretation [4]
and indirection-bounding [5].
Its core is a flow-insensitive control-flow and points-to analysis, together with access paths for tracking library usage.
It models the main parts of the ECMAScript language and standard library (intentionally not fully soundly!),
and (for now) treats the Node.js standard library as unknown code.

[1] Benjamin Barslev Nielsen, Martin Toldam Torp, Anders Møller:
[Modular call graph construction for security scanning of Node.js applications](https://dl.acm.org/doi/10.1145/3460319.3464836).
Proc. ISSTA 2021: 29-41

[2] Anders Møller, Benjamin Barslev Nielsen, Martin Toldam Torp:
[Detecting locations in JavaScript programs affected by breaking library changes](https://dl.acm.org/doi/10.1145/3428255).
Proc. ACM Program. Lang. 4(OOPSLA): 187:1-187:25 (2020)

[3] Asger Feldthaus, Max Schäfer, Manu Sridharan, Julian Dolby, Frank Tip:
[Efficient construction of approximate call graphs for JavaScript IDE services](https://ieeexplore.ieee.org/document/6606621/).
Proc. ICSE 2013: 752-761

[4] Mathias Rud Laursen, Wenyuan Xu, Anders Møller:
[Reducing Static Analysis Unsoundness with Approximate Interpretation](https://dl.acm.org/doi/10.1145/3656424).
Proc. ACM Program. Lang. 8(PLDI): 194:1-194:24 (2024)

[5] Madhurima Chakraborty, Aakash Gnanakumar, Manu Sridharan, Anders Møller:
[Indirection-Bounded Call Graph Analysis](https://doi.org/10.4230/LIPIcs.ECOOP.2024.10)
Proc. ECOOP 2024: 27:1-27:27

## Installing

```bash
npm install -g @cs-au-dk/jelly
```

(This installs upstream Jelly from npm, not this fork. The fork is built from source — see
[How to build](#how-to-build) — and requires Node.js >= 22.)

Other options are described below at [How to build](#how-to-build).

## Usage

See the full usage:
```bash
jelly --help
```

When running the Jelly static analyzer, one or more entry files are given as input.
Directories are expanded (using heuristics to skip certain files and directories, see [files.ts](src/misc/files.ts)).
All files reachable from entry files are analyzed, except
if option `--ignore-dependencies` is used, in which case only entry files are analyzed,
and only files within the base directory (auto-detected or specified using option `--basedir` or `-b`) are included.

As an example, generate a call graph for the `winston` package and all its dependencies, both in JSON format and for HTML visualization:
```bash
jelly -j cg.json -m cg.html node_modules/winston
```

Viewing `cg.html` in a browser:

![call graph visualization](misc/winston-cg.png)

### Value-flow graph output

In addition to the call graph, the value-flow graph computed by the analysis can be
written to a JSON file:
```bash
jelly --dataflow-json dataflow.json app.js
```

The format is documented in [dataflow.ts](src/typings/dataflow.ts). It serializes the
solution of the constraint system:

* `pointsTo` — the tokens (abstract values) that may flow into each constraint variable (`t ∈ v`)
* `subset` — the subset constraints between constraint variables (`v1 ⊆ v2`)
* `variables` / `tokens` — the constraint variables and tokens, with source locations,
  enclosing functions, property names and access paths
* `redirections` — constraint variables merged during solving, with their representative

`basedir` records the analysis root — absolute and symlink-free, exactly as `resolveBaseDir()`
normalizes it. Every path in the artifact (`files`, `entries`) is stored RELATIVE to that root, so
the artifact stays relocatable: a consumer reading a copy of the tree at a different path resolves
against its own root and ignores the field. It is provenance, not a precondition for interpretation,
and it is what lets a consumer re-attach AST nodes without being told the root out of band.

The `files` and `functions` tables are built in the same order as in the call graph JSON,
so indices refer to the same files and functions in both artifacts from a single run.
The call graph and the value-flow graph are kept separate on purpose: a call edge relates
a caller to a callee, whereas a value-flow edge relates a constraint variable to another
constraint variable. A call may induce value flow, but the two are not interchangeable.

The output records whether the run was narrowed (`ignoreDependencies`, `includePackages`,
`excludePackages`) or used approximate interpretation (`approx`), since these affect how
much can be read into the absence of an edge. As the analysis is flow-insensitive and its
ECMAScript model is deliberately not fully sound, every entry means "may flow", never
"does flow", and the absence of an entry is not proof that no such flow exists.

Both `pointsTo` and `subset` are serialized because they answer different questions and a consumer
needs both: `subset` is the flow relation, while `pointsTo` records which variables hold values at
all — including variables with no subset edge, which would otherwise be invisible. Note that a
consumer wanting to relate a variable back to source syntax must parse its files the way the
analysis did, with `parseAndDesugar` rather than a plain parse: the analysis anchors constraint
variables to the DESUGARED tree (implicit class constructors added, TypeScript assertions erased,
template literals rewritten to concatenation), so a plain parse yields a different tree shape at
exactly those places.

Note that this graph is considerably larger than the call graph — on a 1384-file
application, 49MB versus 2.5MB, adding around 20% to analysis time. The option is entirely
opt-in: without it, no data-flow serialization work is performed.

To set the heap limit, prefix commands by, for example:
```bash
NODE_OPTIONS=--max-old-space-size=8192
```

On Linux, the `vm.max_map_count` system setting also affects how much memory can be used. If changing `--max-old-space-size` in the Node.js options doesn't help,
try running `sysctl vm.max_map_count` to see the current setting. On a machine with, for example, 64GB RAM, you can change the limit with `sudo sysctl -w vm.max_map_count=524288`.

Note that analyzing with all dependencies (i.e., not using `--ignore-dependencies`) can take a long time.
The options `--max-indirections` or `--timeout` can be used to terminate the analysis early to provide partial (unsound) results.  
Specific packages can also be included or excluded using `--include-packages` or `--exclude-packages`.

## How to build

Install dependencies:
```bash
npm install
```

Compile TypeScript code:
```bash
npm run build
```

After compilation, Jelly can be run like this:
```bash
node lib/main.js
```

Build binary executables (optional), placed in `dist/`:
```bash
sudo npm install -g pkg
npm run pkg
```
Note that the binary executables do not support dynamic call graph construction.

##  Docker

Build Docker image (including support for dynamic call graph construction):
```bash
npm run build-docker
```

Run Jelly in Docker with the directory specified as first argument as current working directory:
```bash
./bin/jelly-docker . tests/helloworld/app.js --callgraph-html cg.html
```

## Server-mode

Jelly can be run in server-mode as an alternative to the command-line interface:
```bash
jelly-server
```
or
```bash
node lib/server.js
```
See also the instructions above for how to build binary executables.

Requests to the server are sent on stdin using the JSON format described in `src/typings/ipc.ts`.
Responses are returned (asynchronously) on stdout with the two-line header (including the empty line)
```
Content-Length: <bytes>

```
with `\r\n` linebreaks.

## Approximate interpretation

To enable static analysis with approximate interpretation (see reference [4] above), use option `--approx`:
```bash
jelly --approx tests/helloworld/app.js
```
(This example assumes you have first installed test dependencies by running `npm run tests-install`.)
Alternatively, you can run approximate interpretation and static analysis separately using options `--approx-only` and `--approx-load`:
```bash
jelly --approx-only hints.json tests/helloworld/app.js
jelly --approx-load hints.json tests/helloworld/app.js
```

## Indirection bounding

To enable indirection bounding (see reference [5] above), use option `--max-indirections`:
```bash
jelly --max-indirections 2 tests/helloworld/app.js
```

## Dynamic call graph construction

Jelly supports dynamic call graph construction via [NodeProf](https://github.com/Haiyang-Sun/nodeprof.js/),
which can be used for measuring recall (or unsoundness) of the static analysis.

Install NodeProf (see also the information about Docker above):
```bash
sudo dnf install g++ libstdc++-static
mkdir -p ~/tools; cd ~/tools
git clone --depth 1 --branch 6.0.4 https://github.com/graalvm/mx.git
export PATH=$PATH:$HOME/tools/mx
mx -y fetch-jdk --java-distribution labsjdk-ce-17
export JAVA_HOME=$HOME/.mx/jdks/labsjdk-ce-17-jvmci-22.2-b01
git clone --depth 1 https://github.com/Haiyang-Sun/nodeprof.js.git
cd nodeprof.js
mx sforceimports
mx --dy /compiler build
```

As an example, run `tests/micro/classes.js` or `tests/helloworld/app.js` with instrumentation for call graph construction:
```bash
export GRAAL_HOME=$HOME/tools/graal/sdk/latest_graalvm_home

jelly tests/micro/classes.js -d cg.json
jelly tests/helloworld/app.js -d cg.json
```
Extra arguments to the JavaScript program can be added after `--`.

It is also possible to run `npm test` with instrumentation:
```bash
jelly --npm-test tests/mochatest -d cg.json
```

Another approach is to add `$JELLY_HOME/bin` (which contains the `node` wrapper script) to `PATH` and set `JELLY_OUT`, for example to run Mocha directly:
```bash
cd tests/mochatest
PATH=$JELLY_HOME/bin:$PATH JELLY_OUT=cg.json node_modules/.bin/mocha
```
where `JELLY_HOME` is the home directory of Jelly.
This results in a file `cg.json-<PID>` for each instrumented file that is executed.

Call graphs (generated either statically or dynamically) can be compared for precision and recall:
```bash
jelly --compare-callgraphs cg1.json cg2.json
```

## For developers

Compile TypeScript code in watch mode:
```bash
npm run build-watch
```

Install as scripts (`jelly` and `jelly-server`) for development:
```bash
sudo npm link
```

Install dependencies for tests:
```bash
npm run tests-install
```

Run all tests:
```bash
npm test
```

Run individual tests (specified by regex), for example:
```bash
npm test -- -t tests/helloworld
```

To enable source map transformation of stack traces, prefix commands by:
```bash
NODE_OPTIONS=--enable-source-maps
```
