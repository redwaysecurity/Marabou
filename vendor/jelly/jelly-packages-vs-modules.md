# Jelly: packages vs. modules

Notes on interpreting the summary line Jelly prints after an analysis, e.g. for

```bash
jelly -j cg.json -m cg.html node_modules/winston
```

which reported **76 packages** and **333 modules**.

All file/line references are to the vendored Jelly fork's source tree (`vendor/jelly/src`).

> **Fork note (Marabou).** The 76 above was produced by upstream 0.13.0, whose summary printed one number,
> `Analyzed packages: ${d.packages}` — in fact the count of packages *reached*. The fork prints
> `Analyzed packages: N (reached: M)`: `N` is packages with at least one analyzed (included) module, `M` is
> packages reached, and the suffix appears only when `M > N`. See the reporting chain below and
> `Docs/jelly-technical-reference.md` §0.5.3 in the Marabou repository.

---

## Short version

A **package** is an npm package identity (`name@version`). A **module** is a single source file inside
one of those packages. They are two levels of the same hierarchy, not two ways of counting the same
thing. Jelly nests them three deep: **package → module → function**.

So the two numbers say: *333 files, spread across 76 distinct packages* — averaging ~4.4 files per
package. `winston` alone contributes a couple dozen files (`lib/winston/logger.js`,
`transports/console.js`, `create-logger.js`, …), all counted individually as modules but collectively as
one package.

---

## The two concepts

### `ModuleInfo` = one source file

`src/analysis/infos.ts:36`. Its identity is the pair *(owning package, path relative to that package's
root)*, and its `toString()` is exactly that:

```
winston@3.18.3:lib/winston/logger.js
```

### `PackageInfo` = one npm package

`src/analysis/infos.ts:7`. It holds `modules: Map<string, ModuleInfo>` — all the files belonging to it.
Its identity is `name@version`.

---

## Why 333 is not the number of dependencies

`d.modules++` (`src/analysis/analyzer.ts:60`) fires once per **file** pulled off the worklist and parsed.
Nothing in that counter has anything to do with dependency count.

If a `node_modules` directory listing happens to also come to 333, that is a coincidence — the two
quantities measure genuinely different things. A quick way to see it: `winston`'s own `lib/` directory
holds more than one `.js` file, and each one is a separate module in Jelly.

---

## Where the number of packages comes from

### The reporting chain

**1. The log line** — `src/analysis/analyzer.ts:226-227`:

```ts
const reachedSuffix = d.packages > d.packagesAnalyzed ? ` (reached: ${d.packages})` : "";
logger.info(`Analyzed packages: ${d.packagesAnalyzed}${reachedSuffix}, modules: ${d.modules}, ...`)
```

**2. `d.packages` and `d.packagesAnalyzed`** — `src/analysis/analyzer.ts:213-214`, once, after the
analysis is done:

```ts
d.packages = a.packageInfos.size;
d.packagesAnalyzed = countAnalyzedPackages(a);
```

`d.packages` is not an incremental counter (unlike `d.modules++` on line 60): it is the size of the map.
`countAnalyzedPackages` (`analyzer.ts:274`) counts the packages in that map with at least one module whose
`isIncluded` flag is set. (fork; upstream: `d.packages` was re-sampled inside the module loop, once per
analyzed module, and was the only number printed.)

**3. The map** — `src/analysis/globalstate.ts:85`: `packageInfos: Map<string, PackageInfo>`, keyed by
`packagekey`.

**4. Where entries are created** — the only place is `reachedFile`,
`src/analysis/globalstate.ts:294-309`:

```ts
const p = getOrSet(this.packageJsonInfos, dirname(tofile), () => getPackageJsonInfo(tofile));
packageInfo = this.packageInfos.get(p.packagekey);
if (!packageInfo) {
    packageInfo = new PackageInfo(p.name, p.version, p.main, p.dir, p.exports, entry);
    this.packageInfos.set(p.packagekey, packageInfo);
}
```

**5. The key** — `src/misc/packagejson.ts:104`: `packagekey = ${name}@${version ?? "?"}`, taken from the
nearest `package.json` found by walking up the directory tree (`findPackageJson`,
`src/misc/packagejson.ts:47`), with a special rule that a `package.json` inside `node_modules` only counts
if it sits at a package root. If no `package.json` is found at all, the key is `"<unknown>"` and the name
`"<main>"` (`src/misc/packagejson.ts:152-155`).

### Why it diverges from a directory count

(Points 1-3 apply to both `N` and `M`.)

1. **Only what's reachable counts.** Packages are registered inside `reachedFile`, which is called by
   module resolution. A package physically present in `node_modules` but never `require`d/`import`ed from
   the entry files is never seen. This is usually the biggest gap — the project-root `node_modules`
   contains everything installed for *every* dependency of *every* package, while the entry point here was
   just `winston`.
2. **Duplicate installs collapse.** npm often installs the same `name@version` in several places
   (`node_modules/x` and `node_modules/y/node_modules/x`). Since the key is `name@version` and not the
   directory path, both map to one `PackageInfo` — `src/analysis/globalstate.ts:312-315` explicitly
   detects "same package, other directory" and reuses the existing `ModuleInfo`.
3. **Different versions do not collapse.** Two versions of the same package are two packages, since the
   version is part of the key. (Covered by `tests/micro/twoversions`.)

### Further caveats

- The `PackageInfo` is created **before** the decision to ignore a module (`ignoreModule`,
  `src/analysis/globalstate.ts:340`). Packages excluded via `--exclude-packages` / `--include-packages`
  therefore still appear in the *reached* count `M`, but not in the *analyzed* count `N`. (fork; upstream:
  they appeared in the single printed number.)
- (fork; upstream only) Upstream refreshed `d.packages` at the start of each file's processing, so a
  package discovered by the very last analyzed module whose own modules are all ignored was missing from
  the printed number. The fork reads the map once at reporting time, so this no longer happens.
- With `--ignore-dependencies` the analyzed count `N` drops to the entry package(s) only; dependencies
  that were resolved are still reached, so `(reached: M)` may be printed.

---

## Why the distinction exists

It is not just bookkeeping — both the analysis and the output rely on it:

- **Aggregation in `cg.html`.** The visualizer emits nodes of `kind: "package" | "module" | "function"`
  with `parent` pointers (`src/output/visualizer.ts:155-197`), so the rendered graph is collapsible:
  functions nest inside their module, modules inside their package. That is the grouping visible in the
  HTML output.
- **Analysis precision.** `PackageObjectToken` (`src/analysis/tokens.ts:131`) is a coarse abstraction
  representing "some unknown value belonging to package P" — the fallback when Jelly gives up on tracking
  individual objects. The package boundary is literally a precision knob.
- **Scoping flags.** `--include-packages` / `--exclude-packages` filter at package granularity;
  `--ignore-dependencies` restricts the analysis to the entry files (every non-entry module is
  ignored, even one inside the entry package).
- **Two dependency graphs.** `PackageInfo.directDependencies` (package → package) and
  `ModuleInfo.directDependents` (file → file) are maintained separately in `reachedFile`
  (`src/analysis/globalstate.ts:376-390`) — coarse and fine views of the same import structure.

---

## Listing the packages actually reached

```bash
jelly --modules-only node_modules/winston
```

`--modules-only` skips the pointer analysis and just walks module resolution, so it is fast; at the end it
prints every reached package (and its modules) under `Packages and modules:`
(`AnalysisStateReporter.reportReachablePackagesAndModules`, `src/output/analysisstatereporter.ts:487`).
Without `--modules-only`, `-l verbose` makes `src/analysis/globalstate.ts:307` log
`Reached package <name@version> at <dir>` once per package (that log is suppressed under `--modules-only`).
Diffing those names against a `node_modules` listing shows concretely which ones were not reachable.
