# analysis/ — the static load closure and its browser-bundle rules

Loaded when working under `src/reachability/analysis/`. The user-facing account is the README section
"The static load closure: what it reads and what it assumes"; the reasoning and the bundler
documentation it cites are in the design note `DESIGN-option-C.md` (kept outside the repo, under the
corpus-run directory of 2026-12-10). This file holds what a change here must not break.

## Modules

- `load-closure.ts#computeLoadClosure` — the BFS. `bounded` is false on any unresolved import or
  unreadable load. Returns `loadedPackages`, `dynamicLoadBlockers`, `frameworkRuntimeWhy` (every
  force-add with its reason), `bundledDynamic`, `copiedPackages`, `externalUrlLoads`,
  `bundleRuleOff` (why a browser rule did NOT apply — goes into the `unknown` reason) and
  `boundedNote` (what a bounded closure assumed — goes into every static-load `not-reachable`
  reason, engine path and both fast paths).
- `import-extract.ts#extractImports` — one Babel parse per file: `statics`, `externalDynamic`
  (`expr` | `pattern` | `amd` | `runtime` | `unreadable`), `localDynamicSites`, `contexts`,
  `workers`, `urlPackageSpecifiers`, `blobWorkerWrappers`, `runtimeLoaderOnly`, `externalUrls`,
  `runtimeLocal`. An unparsable file falls back to a regex scan and is opaque.
- `bundle-scope.ts` — `detectBundleScope` (the per-run browser-only test) and `detectBundlers`
  (which bundlers have documented behaviour: webpack 5 by INSTALLED version, Rollup, Vite ≤ 7,
  esbuild).
- `worker-wrappers.ts` — the blob-URL worker wrapper check (every use passes
  `new URL(literal, import.meta.url)`), matched by RESOLVED file through `importEdges`.
- `../entrypoints/bundler-aliases.ts#loadBundlerAliases` — the static bundler-config reader, never
  executes a config: aliases (`complete`/`why`), `rewrites`, `strings`, `dynamicIncludes`,
  `entries` (`entriesComplete`), `copies` (`copiesComplete`).

## Rules that must hold

- **Every browser rule is gated on the same per-run test** and only ever narrows a walk or discounts
  a blocker; wherever Node may run the code, behaviour is the pre-2026-12 one (package walk,
  unbounded). A new condition for "Node runs this" goes in `detectBundleScope`, with a test naming
  which condition catches which app shape (`bundle-scope.test.ts`).
- **Erased imports are not Node imports** unless a config keeps them (`KEEP_IMPORTS_RE`); plain
  `react-dom/server` is not a Node import (only the `.node` / `.bun` / `.edge` / `static.node`
  entries are).
- **Entries.** Web detection adds the config's declared entries; an explicit `--entry` that omits
  one warns and the closure still follows it. `entriesComplete === false` (computed entry, missing
  file, glob on an esbuild command line, no entry at all) turns option C off.
- **Option C** (`bundledDynamicMode`): browser-only AND supported bundler AND aliases complete AND
  entries complete AND no `dynamicIncludes`. `expr` adds nothing; `pattern` walks the directory its
  complete-package prefix names; an incomplete prefix, a URL, a spread keep the file a blocker.
- **Served files** (`runtimeLoaderMode`): option C's mode AND `copiesComplete`. `runtime` sites,
  opaque worker URLs (`runtimeLoaderOnly`) and failed wrappers add nothing. Copy sources are seeded
  into the queue on EVERY web scan (it only adds edges); declared served directories
  (`opts.servedDirs` ← `--served-dir` / `projects.served_dirs`) on every scan, and a
  `node_modules/<pkg>/…` path spelled in a script or page there loads that package.
- **A literal external URL** is recorded and reported; it never bounds or unbounds.
- **Conditions are unioned**, for `exports` and for the `#imports` map: the closure does not know
  which condition the build picks.
- **Leaves** are decided only after no JS resolved and after the workspace source fallback
  (`dist/esm/x` → `src/x`); a types-only `types` entry beside a JS `main` follows the JS.
- Adding an edge is always safe. Removing one needs the soundness argument written down (the design
  note) and a fixture that fails without the guard.
- **`alignment` is an OUTPUT, never an input.** `computeLoadClosure` returns what the call graph
  needs (`ClosureAlignment`: `imports` = resolutions Node would not make — alias, `#`/`exports`
  condition, workspace source fallback —, `sites` = pattern `import()`/`require()` call → files,
  `files` = walked app files, `roots` = scripts started by URL / copied / served, `wrappers` =
  accepted blob-URL wrappers with their importers). The engine extends Jelly's file list and
  entries with it AFTER the closure ran on the app's own files; nothing in the closure, the
  static-load proof or the absence proofs reads it back. What it may over-state is harmless there
  (an extra root or edge); what it leaves out (a pattern with no fixed file name on Node, more
  than `MAX_PACKAGE_ROOTS` package files) only costs a traced path, never a `not-reachable`.
- **`react-server`-only builds are walked, and mapped only where the condition can be selected**
  (`react-server-condition.ts`): `resolveBare` tags the files only that export condition names
  (`serverOnly`); the map skips them unless the project or workspace manifest depends on a
  server-components package, a script or bundler-config string spells the condition, or the
  bundler config is incomplete. Unknown keeps them. The closure's own answer never reads this.
- **A class that extends `Worker`/`SharedWorker`** starts a worker with `super(url)`: a blob built
  from its parameter makes it a wrapper, anything else is an opaque local load.

## Known residuals (documented, not modelled)

A backend in another language serving directories beyond the build output (unless declared with
`--served-dir`); copies made by a
Dockerfile or CI step; a package's code inlined in another package's bundle; mangled property names
(API-absence); CDN code.
