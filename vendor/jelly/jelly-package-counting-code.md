# Jelly: the code that counts packages

A walkthrough of every piece of code involved in producing the `Analyzed packages: N (reached: M)` figure
that Jelly prints at the end of an analysis, e.g. for:

```bash
jelly -j cg.json -m cg.html node_modules/winston
```

For the conceptual difference between packages and modules, see
[`jelly-packages-vs-modules.md`](./jelly-packages-vs-modules.md). This document is the code trace.

> **Fork note (Marabou).** This trace describes the vendored fork (`0.13.0-marabou.1`). Upstream 0.13.0
> printed a single `Analyzed packages: ${d.packages}`, where `d.packages` was a snapshot of the number of
> packages REACHED, sampled once per analyzed module. The fork reports two quantities, both computed once
> at reporting time: `d.packagesAnalyzed` (packages with at least one included module) and `d.packages`
> (packages reached). See `Docs/jelly-technical-reference.md` §0.5.3 in the Marabou repository.

**One-sentence definitions of the numbers:** `N` (`d.packagesAnalyzed`) is the count of distinct
`name@version` packages that contributed at least one module the analysis actually included; `M`
(`d.packages`) is the count of distinct `name@version` strings for which at least one source file was
reached by module resolution (or approximate interpretation) starting from the entry files. The
`(reached: M)` suffix is printed only when `M > N`.

---

## 1. Where the number is printed

`src/analysis/analyzer.ts:226-227`

```ts
const reachedSuffix = d.packages > d.packagesAnalyzed ? ` (reached: ${d.packages})` : "";
logger.info(`Analyzed packages: ${d.packagesAnalyzed}${reachedSuffix}, modules: ${d.modules}, functions: ${a.functionInfos.size}, code size main: ${Math.ceil(d.codeSizeMain / 1024)}KB, dependencies: ${Math.ceil(d.codeSizeDependencies / 1024)}KB`);
```

`d` is the `AnalysisDiagnostics` object owned by the solver, `a` is the `GlobalState`. The line runs once,
after the fixpoint has been reached and the call edges finalized, and only when the log level is at least
`info`, `--modules-only` is off and there is at least one entry file (`analyzer.ts:201`).

---

## 2. Where the values are assigned

`src/analysis/analyzer.ts:213-214`, immediately before the log line:

```ts
d.packages = a.packageInfos.size;
d.packagesAnalyzed = countAnalyzedPackages(a);
```

`countAnalyzedPackages` (`src/analysis/analyzer.ts:274-283`) walks `packageInfos` and counts packages
having at least one `ModuleInfo` with `isIncluded` set:

```ts
for (const p of a.packageInfos.values())
    for (const m of p.modules.values())
        if (m.isIncluded) {
            n++;
            break;
        }
```

`d.modules`, by contrast, is still a counter incremented once per file taken off the worklist
(`analyzer.ts:60`, `d.modules++`). `pendingFiles` is a queue of source files waiting to be analyzed, and it
grows while the loop runs, because resolving a `require`/`import` inside one file enqueues the file it
points to.

(fork; upstream: `d.packages = a.packageInfos.size` was assigned inside the worklist loop, once per analyzed
module before the file was parsed, so packages first reached while traversing the last analyzed module —
typically ones the scope excluded — were missing from the printed number, and that number counted
*reached* packages under the label "Analyzed". Both are fixed in the fork: the comment at
`analyzer.ts:61-66` explains the removal.)

---

## 3. The fields holding the values

`src/analysis/diagnostics.ts` (`AnalysisDiagnostics`): `packages` (reached, line 21), `packagesAnalyzed`
(analyzed, line 39), `modules` (line 41), each with a doc comment explaining the distinction.

A plain mutable counter object. The same instance is reachable as `solver.diagnostics` and is what
`--diagnostics` prints and `--diagnostics-json` serializes.

---

## 4. The map being measured

`src/analysis/globalstate.ts:82-85`

```ts
/**
 * Map from "name@version" to package info, "<main>" is used for entry files if no package.json is found.
 */
readonly packageInfos: Map<string, PackageInfo> = new Map;
```

The doc comment states the identity rule directly: the key is `name@version`. **Not** a directory path.
This single fact explains most of the surprises in the resulting number (see §7).

---

## 5. The only place entries are inserted

`src/analysis/globalstate.ts:294-316`, inside `reachedFile()`:

```ts
if (!packageInfo) {
    // module in other package
    const p = getOrSet(this.packageJsonInfos, dirname(tofile), () => getPackageJsonInfo(tofile));
    rel = relative(p.dir, tofile);

    // find or create PackageInfo
    packageInfo = this.packageInfos.get(p.packagekey);
    if (!packageInfo) {

        // package has not been reached before (also not in another directory)
        packageInfo = new PackageInfo(p.name, p.version, p.main, p.dir, p.exports, entry);
        this.packageInfos.set(p.packagekey, packageInfo);
        if (!options.modulesOnly && !options.approxOnly && options.printProgress && logger.isVerboseEnabled())
            logger.verbose(`Reached package ${packageInfo} at ${p.dir}`);
        this.vulnerabilities?.reachedPackage(packageInfo);

    } else {

        // package has been reached before, but maybe in another directory, so look for ModuleInfo there
        otherfile = resolve(packageInfo.dir, rel);
        moduleInfo = this.moduleInfosByPath.get(otherfile);
    }
}
```

Reading it step by step:

1. `getPackageJsonInfo(tofile)` determines which package the file belongs to (§6). The result is memoized
   per directory in `packageJsonInfos`, so the filesystem walk happens once per directory, not once per
   file.
2. `rel` becomes the file's path relative to the package root — this is what identifies the module
   *within* the package.
3. If `packagekey` is already in the map, **nothing is inserted**; the existing `PackageInfo` is reused.
   The `else` branch then looks for the same relative path under the already-known package directory
   (`otherfile`), which is how Jelly recognizes "this is a duplicate install of a package I already have"
   and reuses the existing `ModuleInfo` too.
4. Only when the key is absent is a new `PackageInfo` constructed and inserted — the single line that can
   ever make the count go up.

Verify there is no other insertion point:

```bash
grep -rn "packageInfos.set" src/
# src/analysis/globalstate.ts:305 — the only hit
```

### Who calls `reachedFile`

```bash
grep -rn "reachedFile(" src/
```

- `src/analysis/analyzer.ts:47` — once per entry file, with `entry = true`.
- `src/analysis/fragmentstate.ts:874` — the important one: called from `requireModule` after a
  `require`/`import` has been successfully resolved to a real file path.
- `src/approx/processmanager.ts:251,276,467` — the same thing during approximate interpretation
  (`--approx`), fed by what the instrumented child process actually loaded at runtime. (fork: the call at
  `:467`, `ProcessManager.add`, passes no `from`; the scope filter is now keyed on `entry`, so such
  modules obey `--ignore-dependencies`/`--include-packages` — upstream exempted them. They still create a
  `PackageInfo`, i.e. they still count as *reached*.)

The consequence: a package enters the map **only if module resolution succeeded for one of its files**.
Note the sibling branch at `fragmentstate.ts:875-877` — when a module name cannot be resolved (typically
because it was never installed), Jelly creates a `DummyModuleInfo` instead, and **no `PackageInfo` is
created**. Unresolvable imports do not inflate the count.

---

## 6. The key that decides package identity

`src/misc/packagejson.ts:104`

```ts
packagekey = `${name}@${version ?? "?"}`;
```

`name` and `version` are read from the nearest enclosing `package.json`, located by `findPackageJson`
(`src/misc/packagejson.ts:47`), which walks up the directory tree from the file. Two rules matter there:

```ts
if (options.basedir && !dir.startsWith(options.basedir))
    return undefined;
...
if (existsSync(packageJson)) { // ignore package.json if inside node_modules but not at package root
    let ok = true;
    if (dir.includes("node_modules")) {
        const b = basename(parentDir);
        ok = b === "node_modules" || (b.startsWith("@") && basename(dirname(parentDir)) === "node_modules");
    }
```

- the search never escapes `--basedir`;
- a `package.json` found inside `node_modules` only counts if its directory is an immediate child of
  `node_modules` (or of a `@scope` directory inside it). This prevents stray nested `package.json` files —
  common in `dist/` or `lib/` subfolders — from being mistaken for package roots.

The fallback when no `package.json` is found at all (`src/misc/packagejson.ts:152-156`):

```ts
} else {
    name = "<main>";
    packagekey = "<unknown>";
    dir = process.cwd();
}
```

So loose files analyzed outside any package all collapse into a single synthetic package named `<main>`.

---

## 7. Consequences for the number you see

Everything below follows mechanically from the code above:

| Behaviour | Cause |
|---|---|
| Only *reachable* packages count (in either number) | Insertion happens in `reachedFile`, driven by module resolution (§5) |
| Duplicate installs of the same version count once | Key is `name@version`, not directory (§4, §6) |
| Two versions of one package count twice | Version is part of the key (§6) |
| Uninstalled/unresolvable imports count zero | `DummyModuleInfo` path, no `PackageInfo` (§5) |
| Packages excluded by `--exclude-packages`/`--include-packages` count as *reached* (`M`) but not as *analyzed* (`N`) | `PackageInfo` is created at `globalstate.ts:304`, *before* the `ignoreModule` decision at `globalstate.ts:340`; `countAnalyzedPackages` only counts included modules (§2). (fork; upstream: they counted in the single printed number) |
| `--ignore-dependencies` yields `N` = the entry package(s), `M` possibly larger | Only entry files are included (`!entry && options.ignoreDependencies`, `globalstate.ts:340`); dependencies are still reached and registered |
| Loose files with no `package.json` merge into one | `packagekey = "<unknown>"` (§6) |

---

## 8. Inspecting it yourself

`src/analysis/globalstate.ts:307` logs each package the first time it is reached, at verbose level — but
only when `--modules-only` and `--approx-only` are off and progress printing is on (`globalstate.ts:306`):

```bash
jelly -l verbose node_modules/winston
```

Alternatively, `--modules-only` skips the pointer analysis entirely and only walks module resolution — fast
— and at the end prints every reached package with its modules under a `Packages and modules:` header
(`main.ts:448`, `AnalysisStateReporter.reportReachablePackagesAndModules` in
`src/output/analysisstatereporter.ts:487`). It does *not* print the `Analyzed packages` summary line.
