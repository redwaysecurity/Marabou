import { promises as fs } from 'node:fs';
import { builtinModules, createRequire } from 'node:module';
import path from 'node:path';
import { logger } from '../../util/logger.js';
import { canonicalPath, canonicalPaths } from '../../util/paths.js';
import { loadAliasConfig, resolveAlias, resolveWithExtensions, SOURCE_EXT } from '../entrypoints/resolve.js';
import { findWorkspaceRoot, isWorkspacePackageDir, resolveWorkspaceSourceEntry } from '../entrypoints/workspace-source.js';
import { extractImports, parseModule, traverse, type ExtractedImports } from './import-extract.js';
import type { Platform } from '../platform.js';
import { detectBundlers, detectBundleScope, type BundleScope } from './bundle-scope.js';
import { reactServerCondition, reactServerOnlyTargets } from './react-server-condition.js';
import { wrapperUseIn } from './worker-wrappers.js';
import { bundlerAliasTargets, loadBundlerAliases, type BundlerAliases } from '../entrypoints/bundler-aliases.js';
import { ApiUsageCollector, type ApiProbe, type ApiUsageIndex } from './api-usage-probe.js';

const NODE_MODULES = `${path.sep}node_modules${path.sep}`;

/**
 * Node built-in modules (`fs`, `http`, `node:stream`, …). They resolve to native
 * code, never an npm package, so they are load-graph LEAVES — following them is
 * pointless and treating them as "unresolved" would wrongly unbind the closure.
 */
const BUILTINS = new Set<string>([...builtinModules, ...builtinModules.map((m) => `node:${m}`)]);
function isBuiltin(spec: string): boolean {
  return spec.startsWith('node:') || BUILTINS.has(spec);
}

/**
 * A SOUND, static over-approximation of "which packages can be loaded at runtime
 * from the app's entry points". Built by walking the app's real
 * `import`/`require` graph (the same thing Metro would bundle) DOWN into
 * `node_modules` — unlike {@link resolveAppModuleClosure}, which stops at the
 * `node_modules` boundary.
 *
 * Why this exists: in a reduced-scope analysis (the per-package `include-packages`
 * scope both surfaces use by default, or the engine's app-only default) the verdict engine can never emit
 * `not-reachable` — Jelly didn't analyze every dependency, so its "not loaded"
 * can't be trusted. But whether a package can be *loaded* doesn't need Jelly's
 * heavy call graph: the static import graph is a superset of the modules actually
 * loaded (it includes dead/conditional `require`s). If a package is NOT in this
 * closure — and the closure is `bounded` (no dynamic external load, no
 * unresolved import that could hide one) — then nothing reachable can load it, so
 * it is genuinely `not-reachable`.
 *
 * This is hoisting-proof (it follows the ACTUAL `require('P')` calls in source,
 * not the declared dependency graph) — which is exactly why the rejected
 * "reverse dependency closure" idea was unsound and this one is not.
 */
/** How many blocking files a closure records. Enough to see a pattern, bounded
 *  because this rides on a persisted report. */
const MAX_RECORDED_BLOCKERS = 5;

export interface LoadClosure {
  /**
   * True only when EVERY reachable module was fully resolved with NO dynamic
   * external module load. When false, an unseen path could load a package we
   * never visited, so `loadedPackages` is NOT a complete set and the caller must
   * NOT prune anything to `not-reachable`.
   */
  bounded: boolean;
  /** Package names reachable from the entry points via static import/require. */
  loadedPackages: Set<string>;
  /** Static bare imports we could not resolve (each forces `bounded=false`). */
  unresolved: string[];
  /**
   * The unresolved bare imports GROUPED BY PACKAGE — which is the shape that can
   * be acted on.
   *
   * Every entry here is a package that IS installed and whose entry point is
   * missing. (A package absent from an installed tree never reaches this list:
   * a bare require of it throws and loads nothing, so it is a safe leaf.) The
   * dominant cause is a monorepo whose workspace packages were installed but
   * never built — measured on one: 1098 unresolved imports over just 40
   * specifiers, 1010 of them six `@scope/*` packages whose `dist/` did not
   * exist. As a flat list of 1098 strings that is unreadable; as six packages
   * and a missing `dist/`, it is one build command.
   */
  unresolvedPackages: { pkg: string; count: number; expected?: string }[];
  /** Count of dynamic external-capable load sites (each forces `bounded=false`). */
  externalDynamicSites: number;
  /**
   * Files whose dynamic `require`/`import()` did NOT unbound the closure because
   * the run is a browser bundle (option C): how many, the first few, and the
   * evidence. Absent when no such file was discounted.
   */
  bundledDynamic?: { count: number; files: string[]; why: string };
  /**
   * What a BOUNDED closure rests on beyond the imports it read: the browser-bundle
   * assumption (dynamic loads held to what the bundler built in, run-time loaders
   * to the files the app serves) and any code fetched from an external URL, which
   * no verdict covers. Appended to every static-load `not-reachable` reason.
   */
  boundedNote?: string;
  /**
   * Packages whose files the build copies into its output (`BundlerAliases.
   * copies`), with the copied path: served beside the bundle, so a run-time
   * loader can fetch them. Counted as loaded and followed.
   */
  copiedPackages?: Record<string, string>;
  /**
   * Literal URLs with a host that a run-time loader fetches (a CDN): code from
   * outside the lockfile, which no package verdict of this run says anything about.
   */
  externalUrlLoads?: { file: string; url: string }[];
  /**
   * On the web platform, why a dynamic load that the browser-bundle rule could
   * have discounted was NOT (Node may run the code, an unsupported bundler, a
   * build entry missing from the scan or computed, a config option). Carried into
   * the `unknown` reason so the reader knows what withheld the proof.
   */
  bundleRuleOff?: string;
  /**
   * WHICH files hold those dynamic loads — the blockers, in discovery order.
   *
   * A count alone is unactionable: it tells an analyst that something, somewhere,
   * stopped the proof, and leaves them no way to judge it. One real case took an
   * instrumented run to trace: nine packages were all held at `unknown` by a
   * single `require(configFile)` inside `svgo/lib/svgo-node.js`, which the app
   * reaches because its own source imports svgo. That is a decision the reader
   * can make in seconds — and could not make at all from "3 sites".
   *
   * Capped (see `MAX_RECORDED_BLOCKERS`): the point is to name the blocker, not
   * to carry an unbounded list into a persisted report.
   */
  dynamicLoadBlockers: string[];
  /** How many files were parsed (diagnostics). */
  filesWalked: number;
  /**
   * Packages force-added to `loadedPackages` because the app's FRAMEWORK loads them
   * at runtime even though no app file imports them (see {@link frameworkRuntimePackages}).
   * Empty for a non-framework app. Lets a downstream `unknown` distinguish a
   * framework-internal cause (a wider scope won't help) from a plain reduced-scope one.
   */
  frameworkRuntime: Set<string>;
  /**
   * Why each `frameworkRuntime` package was force-added, one sentence per
   * package (`next` → the server loads it; `@babel/runtime` → the Babel config
   * injects it), so a verdict can explain a load no app import shows.
   */
  frameworkRuntimeWhy: Record<string, string>;
  /**
   * Where the probed member names are spelled across the closure, when an
   * {@link ApiProbe} was requested — the evidence for the API-absence proof
   * (`api-absence.ts`). Collected during the same walk, from the same parse.
   */
  apiUsage?: ApiUsageIndex;
  /** What the call graph and the taint pass need to see the files this closure found loaded. */
  alignment: ClosureAlignment;
}

/**
 * The part of the closure the call graph cannot rebuild by itself. Jelly resolves
 * a request like Node (or the TypeScript compiler) and follows nothing but
 * `import`/`require` of a literal; the closure also resolves the app's aliases,
 * every condition of an `exports`/`imports` map and the source of an unbuilt
 * workspace member, and it reaches files by routes that are not imports at all.
 * Everything here ADDS modules, edges or roots to the call graph — it is never
 * used to remove one — and none of it feeds back into the closure's own answer.
 */
export interface ClosureAlignment {
  /** importer → request → files, for each resolution Node's resolver alone would not make (alias, condition, source fallback). */
  imports: Record<string, Record<string, string[]>>;
  /** importer → `line:column` where a non-literal `require(...)`/`import(...)` call starts → the files its pattern can name. */
  sites: Record<string, Record<string, string[]>>;
  /** App files the closure reached by a directory walk (a pattern `import()`, a bundler context): analysed, not roots. */
  files: string[];
  /** Files the page or the server starts on their own: worker scripts named by URL, copied files, served files. */
  roots: string[];
  /** Roots left out because there were too many inside `node_modules` (their code stays unanalysed). */
  rootsDropped?: number;
  /**
   * How many `react-server`-only builds the closure followed and the map leaves
   * out, because nothing in the project can select that condition.
   */
  serverBuildsSkipped?: number;
  /**
   * Blob-URL worker wrapper classes whose EVERY use passes `new URL('<literal>',
   * import.meta.url)` (`worker-wrappers.ts`), with the files that import each and
   * the specifiers they import it by — what lets the call graph draw an edge from
   * a construction site to the worker script it starts.
   */
  wrappers?: { file: string; name: string; importers: Record<string, string[]> }[];
}

/** More copied/served files inside `node_modules` than this are not handed to the call graph. */
const MAX_PACKAGE_ROOTS = 200;
/** A pattern that names more files than this says nothing useful to the call graph. */
const MAX_SITE_TARGETS = 200;

/** TypeScript declaration files (`.d.ts`) are type-only — erased at runtime, never
 *  loaded — so they must not be walked (their import paths are declaration-only and
 *  often don't resolve to real files, which would spuriously unbind the closure). */
function isDeclarationFile(f: string): boolean {
  return /\.d\.[cm]?ts$/.test(f);
}

/**
 * Extensions that cannot LOAD CODE: data and assets.
 *
 * The closure's question is "which packages can be loaded", and none of these can
 * pull one in — `import icon from './button.png'` yields a URI or a module id, and
 * `import pkg from 'x/package.json'` yields data. They are leaves for the same
 * reason Node builtins are.
 *
 * It matters because a bundler resolves them through its OWN rules (Metro's asset
 * registry, platform-suffixed images, webpack loaders), which this walk does not
 * implement — so they frequently fail to resolve here and, before this, each such
 * failure set `bounded = false` and abandoned the not-reachable proof. Measured on
 * one real application: `./myButton.png` and `<pkg>/package.json` among the imports
 * unbinding an otherwise complete closure.
 *
 * `.node` is deliberately NOT here: a native addon executes code and can call back
 * into JS, so an unresolved one stays a genuine unknown.
 */
const NON_CODE_EXT = new Set([
  '.json', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.webp', '.avif', '.bmp', '.ico',
  '.css', '.scss', '.sass', '.less', '.styl',
  '.ttf', '.otf', '.woff', '.woff2', '.eot',
  '.mp3', '.mp4', '.wav', '.m4a', '.aac', '.webm', '.mov', '.lottie',
  '.txt', '.md', '.csv', '.xml', '.html', '.pdf', '.zip',
]);

/** True when a dynamic specifier's literal tail ends in a data/asset extension (`.json`, `/app.json`). */
function isDataSuffix(suffix: string): boolean {
  const m = /(\.[a-z0-9]+)$/i.exec(suffix);
  return m !== null && NON_CODE_EXT.has(m[1]!.toLowerCase());
}

/** True when a specifier names data or an asset rather than code. */
function isNonCodeSpecifier(spec: string): boolean {
  return NON_CODE_EXT.has(path.extname(spec).toLowerCase());
}

async function isDir(p: string): Promise<boolean> {
  try {
    return (await fs.stat(p)).isDirectory();
  } catch {
    return false;
  }
}

/** Split a specifier into its package name and subpath (`@scope/pkg/sub` → both). */
function parseSpec(spec: string): { pkg: string; subpath: string } {
  const parts = spec.split('/');
  if (spec.startsWith('@')) {
    return { pkg: parts.slice(0, 2).join('/'), subpath: parts.slice(2).join('/') };
  }
  return { pkg: parts[0]!, subpath: parts.slice(1).join('/') };
}

/** The node_modules package directory `file` lives in, or the app root otherwise. */
function packageDirOf(file: string, projectRoot: string): string {
  const idx = file.lastIndexOf(NODE_MODULES);
  if (idx < 0) return projectRoot;
  const after = file.slice(idx + NODE_MODULES.length);
  const rel = after.startsWith('@') ? after.split(path.sep).slice(0, 2).join(path.sep) : after.split(path.sep)[0]!;
  return file.slice(0, idx + NODE_MODULES.length) + rel;
}

/**
 * Walk up node_modules from `fromFile` (hoisting-aware) to find a package dir.
 *
 * The walk stops at a BOUNDARY, which is normally the project root. A file reached
 * through the unbuilt-workspace fallback lives OUTSIDE it, though —
 * `<repo>/packages/foo/src/index.ts` while the project is `<repo>/apps/web` — and
 * its own dependencies are hoisted to `<repo>/node_modules`, above the project. A
 * walk bounded at the project would find NOTHING from such a file, and the
 * "not found ⇒ not installed ⇒ safe leaf" rule would then silently drop every
 * package that workspace member loads. That is a false `not-reachable` waiting to
 * happen, so for those files the boundary widens to the workspace root — which is
 * exactly the range Node's own resolver would search from there.
 */
async function findPackageDir(
  pkg: string,
  fromFile: string,
  projectRoot: string,
  workspaceRoot: string = projectRoot,
): Promise<string | undefined> {
  // The search goes up to the WORKSPACE root, as Node's does: when the analysed
  // project is itself a workspace member, its dependencies (and its sibling
  // members' links) are hoisted to the monorepo root, above the project. Stopping
  // at the project made a member's import of a sibling library "not installed" —
  // a safe leaf — and the closure then proved that library's dependencies
  // unloaded (corpus COV-monorepo-workspaces: lodash falsely not-reachable).
  const boundary = fromFile.startsWith(workspaceRoot) ? workspaceRoot : projectRoot;
  if (!fromFile.startsWith(boundary)) return undefined;
  let dir = path.dirname(fromFile);
  while (dir.startsWith(boundary)) {
    const cand = path.join(dir, 'node_modules', pkg);
    if (await isDir(cand)) return cand;
    if (dir === boundary) break;
    dir = path.dirname(dir);
  }
  return undefined;
}

/** Collect the string leaves of a package.json `exports` entry (union of conditions). */
function collectExportLeaves(node: unknown, out: string[]): void {
  if (typeof node === 'string') {
    out.push(node);
  } else if (node && typeof node === 'object') {
    for (const v of Object.values(node as Record<string, unknown>)) collectExportLeaves(v, out);
  }
}

/** Every target of `#spec` in the `imports` map of the package at `dir`: the union of all conditions, `*` patterns included. */
async function importsMapTargets(dir: string, spec: string): Promise<string[]> {
  let map: unknown;
  try {
    map = (JSON.parse(await fs.readFile(path.join(dir, 'package.json'), 'utf8')) as { imports?: unknown }).imports;
  } catch {
    return [];
  }
  if (!map || typeof map !== 'object') return [];
  const out: string[] = [];
  for (const [k, v] of Object.entries(map as Record<string, unknown>)) {
    if (k === spec) collectExportLeaves(v, out);
    else if (k.includes('*')) {
      const m = new RegExp('^' + k.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace('*', '(.*)') + '$').exec(spec);
      if (!m) continue;
      const leaves: string[] = [];
      collectExportLeaves(v, leaves);
      for (const leaf of leaves) out.push(leaf.replace(/\*/g, m[1] ?? ''));
    }
  }
  return out;
}

/** `collect` for {@link exportsTargets}: only what the `react-server` condition alone selects. */
function serverOnlyLeaves(node: unknown, out: string[]): void {
  out.push(...reactServerOnlyTargets(node));
}

/** Resolve export targets for a subpath key (`.` or `./sub`), incl. `*` patterns. */
function exportsTargets(
  exports: unknown,
  key: string,
  collect: (node: unknown, out: string[]) => void = collectExportLeaves,
): string[] {
  if (!exports || typeof exports !== 'object') {
    return typeof exports === 'string' && key === '.' ? [exports] : [];
  }
  const map = exports as Record<string, unknown>;
  const keys = Object.keys(map);
  const isSubpathMap = keys.some((k) => k.startsWith('.'));
  const out: string[] = [];
  if (!isSubpathMap) {
    // Top-level conditions object == the `.` entry.
    if (key === '.') collect(map, out);
    return out;
  }
  if (map[key] !== undefined) collect(map[key], out);
  for (const k of keys) {
    if (!k.includes('*')) continue;
    // `*` is not in the escaped class, so it is still a bare `*` here. (It used to
    // be looked for as `\*`, never matched, and no subpath PATTERN ever resolved
    // through this function — Node's resolver covered the conditions it knows.)
    const re = new RegExp('^' + k.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace('*', '(.*)') + '$');
    const m = re.exec(key);
    if (!m) continue;
    const leaves: string[] = [];
    collect(map[k], leaves);
    for (const leaf of leaves) out.push(leaf.replace('*', m[1] ?? ''));
  }
  return out;
}

const DECLARATION_EXT = ['.d.ts', '.d.mts', '.d.cts'];
/** Implementations a declaration can describe that this walk does not resolve. */
const OPAQUE_IMPL_EXT = ['.node', '.wasm'];

async function isFilePath(p: string): Promise<boolean> {
  try {
    return (await fs.stat(p)).isFile();
  } catch {
    return false;
  }
}

/**
 * Is a declaration file the ONLY thing at the probed entry paths?
 *
 * Called when no code and no data resolved. True when a `.d.ts` sits where the
 * specifier points (`<base>.d.ts`, `<base>/index.d.ts`, the base itself, or the
 * manifest's `types` file for the package root) and no native/wasm implementation
 * sits beside any probed base — those execute, and stay a genuine unknown.
 */
async function isTypesOnly(bases: readonly string[], typesField: string | undefined): Promise<boolean> {
  for (const base of bases) {
    for (const ext of OPAQUE_IMPL_EXT) {
      if ((await isFilePath(base + ext)) || (await isFilePath(path.join(base, 'index' + ext)))) return false;
    }
    if (OPAQUE_IMPL_EXT.includes(path.extname(base)) && (await isFilePath(base))) return false;
  }
  if (typesField && isDeclarationFile(typesField) && (await isFilePath(typesField))) return true;
  for (const base of bases) {
    if (isDeclarationFile(base) && (await isFilePath(base))) return true;
    // `./types.js` named by a manifest whose build emitted only `types.d.ts`.
    const stem = base.replace(/\.[cm]?jsx?$/, '');
    for (const ext of DECLARATION_EXT) {
      if ((await isFilePath(stem + ext)) || (await isFilePath(path.join(stem, 'index' + ext)))) return true;
    }
  }
  return false;
}

/**
 * Resolve a bare specifier into node_modules, returning the package name and EVERY
 * candidate entry file (a union — over-approximation-safe). `unresolved` is true
 * when we found no file at all, which the caller treats as unbounded.
 */
async function resolveBare(
  spec: string,
  fromFile: string,
  projectRoot: string,
  workspaceRoot: string,
): Promise<{
  pkg: string;
  files: string[];
  unresolved: boolean;
  installed: boolean;
  /** True when the entry came from the workspace SOURCE fallback, not the manifest. */
  workspaceFallback?: boolean;
  /** The entry path the manifest pointed at, when the package is installed and
   *  nothing resolved — what is MISSING, which is the actionable half. */
  expected?: string;
  /**
   * The specifier resolved, but to something that cannot load code: `data` (the
   * entry is a `.json` file — `spdx-license-ids`, `tlds`) or `types-only` (the
   * only file at the entry is a `.d.ts` — `csstype`, `type-fest`,
   * `pkg/dist/types`). A leaf, like a builtin: resolved, nothing to walk.
   */
  leaf?: 'data' | 'types-only';
  /** The package is a workspace member of the analysed project (set on a miss). */
  workspaceMember?: boolean;
  /** The files only the `react-server` export condition selects (a subset of `files`). */
  serverOnly?: string[];
}> {
  const { pkg, subpath } = parseSpec(spec);
  const files = new Set<string>();
  /** Files reached by something other than a `react-server`-only export target. */
  const plainFiles = new Set<string>();
  const serverOnlyBases = new Set<string>();
  /** An entry candidate exists and is a data file (`index.json`). */
  let dataEntry = false;

  // 1) Node's own resolver (honors exports/main/index with Node conditions).
  try {
    const resolved = createRequire(fromFile).resolve(spec);
    if (resolved.includes(NODE_MODULES) && SOURCE_EXT.has(path.extname(resolved)) && !isDeclarationFile(resolved)) {
      files.add(resolved);
      plainFiles.add(resolved);
    }
    else if (resolved.includes(NODE_MODULES) && isNonCodeSpecifier(resolved)) dataEntry = true;
  } catch {
    // fall through to the hand-rolled resolver (RN-only export conditions, TS, …)
  }

  // 2) Hand-rolled: the react-native/module/main fields, exports leaves, TS &
  //    platform variants — the union Metro might pick. Adds edges Node misses.
  const pkgDir = await findPackageDir(pkg, fromFile, projectRoot, workspaceRoot);
  let firstBase: string | undefined;
  /** Every path probed for an entry — where a `.d.ts` is looked for when none hit. */
  const probedBases: string[] = [];
  /** The manifest's `types`/`typings` file, for the package-root specifier. */
  let typesField: string | undefined;
  /** The entry paths the manifest named, package-relative — what the workspace
   *  fallback derives its source candidates from (`dist/index.js` → `src/index`). */
  const declaredEntries: string[] = [];
  if (pkgDir) {
    const bases: string[] = [];
    let exportsField: unknown;
    try {
      const pj = JSON.parse(await fs.readFile(path.join(pkgDir, 'package.json'), 'utf8'));
      exportsField = pj.exports;
      if (subpath) {
        // An extensionless subpath also tries its `.js` key: a map that only
        // declares `./*.js` is still reached by a bundler alias or a resolver
        // that appends the extension (over-approximation: only adds files).
        const keys = ['./' + subpath, ...(path.extname(subpath) ? [] : ['./' + subpath + '.js'])];
        for (const key of keys) {
          for (const t of exportsTargets(exportsField, key)) {
            bases.push(path.join(pkgDir, t));
            declaredEntries.push(t);
          }
          for (const t of exportsTargets(exportsField, key, serverOnlyLeaves)) serverOnlyBases.add(path.join(pkgDir, t));
        }
      } else {
        const types = pj.types ?? pj.typings;
        if (typeof types === 'string') typesField = path.join(pkgDir, types);
        // Every entry field a bundler (Metro/webpack/Node) might pick — the union
        // is over-approximation-safe for load membership. `browser` may also be an
        // object map (subpath rewrites); only its string (main-entry) form is used.
        // Collected first: the probe below asks, per base, whether it is one.
        for (const t of exportsTargets(exportsField, '.', serverOnlyLeaves)) serverOnlyBases.add(path.join(pkgDir, t));
        for (const field of [pj['react-native'], pj.browser, pj.module, pj.main]) {
          if (typeof field === 'string') {
            bases.push(path.join(pkgDir, field));
            declaredEntries.push(field);
            // A plain field naming the same file: any build can select it.
            serverOnlyBases.delete(path.join(pkgDir, field));
          }
        }
        for (const t of exportsTargets(exportsField, '.')) {
          bases.push(path.join(pkgDir, t));
          declaredEntries.push(t);
        }
      }
    } catch {
      // no/invalid package.json — fall back to path-based resolution below
    }
    if (subpath) bases.push(path.join(pkgDir, subpath));
    firstBase = bases[0] ?? path.join(pkgDir, 'index');
    const probe = async (base: string): Promise<void> => {
      probedBases.push(base);
      const hit = await resolveWithExtensions(base);
      if (!hit) return;
      if (SOURCE_EXT.has(path.extname(hit)) && !isDeclarationFile(hit)) {
        files.add(hit);
        if (!serverOnlyBases.has(base)) plainFiles.add(hit);
      } else if (isNonCodeSpecifier(hit)) dataEntry = true;
    };
    for (const base of bases) await probe(base);
    // The implicit `index` is what Node loads when the manifest names NO entry
    // that exists — not an extra entry beside one that does. Probing it always
    // walked a stray `index.ts` shipped next to a compiled `index.js`
    // (fast-json-patch), whose imports point at sources the package never
    // published, and each of those unbound the closure.
    if (!subpath && files.size === 0 && !dataEntry) await probe(path.join(pkgDir, 'index'));
  }

  // WORKSPACE SOURCE FALLBACK. An installed package whose declared entry does not
  // exist is, in a monorepo, almost always a workspace member that was never built:
  // the manifest names `dist/index.js` and only `src/index.ts` is on disk. Its
  // sources ARE the module that would load, so resolve them instead of declaring
  // the import unresolved — which would set `bounded = false` and, with it, throw
  // away the not-reachable proof for the WHOLE run.
  //
  // Gated on the package really being a workspace member of this project (see
  // `workspace-source.ts`): a third-party package missing its entry is a broken
  // install, and inventing an entry for it would fabricate a load the tree does
  // not support. Runs only when everything else failed, so a BUILT workspace
  // package resolves exactly as it did before and never reaches this.
  let workspaceFallback = false;
  if (files.size === 0 && pkgDir && !dataEntry) {
    const sources = await resolveWorkspaceSourceEntry({
      pkgDir,
      subpath,
      workspaceRoot,
      declaredEntries: declaredEntries,
    });
    for (const f of sources) {
      if (SOURCE_EXT.has(path.extname(f)) && !isDeclarationFile(f)) {
        files.add(f);
        plainFiles.add(f);
      }
    }
    workspaceFallback = files.size > 0;
  }

  // LEAVES. Nothing that can load code resolved — but the specifier may still have
  // resolved to something that cannot: a data file, or a declaration file with no
  // implementation beside it. Both are what the package SHIPS at that path, so the
  // import is answered (a type import is erased; a value import of a `.d.ts`-only
  // module fails the build) and nothing is hidden behind it. Decided only after
  // the workspace fallback: an unbuilt member's sources win over its stale types.
  let leaf: 'data' | 'types-only' | undefined;
  if (files.size === 0 && pkgDir) {
    if (dataEntry) leaf = 'data';
    else if (await isTypesOnly(probedBases, typesField)) leaf = 'types-only';
  }
  const workspaceMember =
    files.size === 0 && !leaf && pkgDir !== undefined && (await isWorkspacePackageDir(pkgDir, workspaceRoot));

  // `installed` distinguishes "package present but entry unresolvable" (a real gap
  // → unbinds) from "package not installed" (a bare require that throws at runtime
  // → loads nothing → a safe leaf, does NOT unbind).
  const installed = pkgDir !== undefined || files.size > 0;
  return {
    pkg,
    files: [...files],
    unresolved: files.size === 0 && !leaf,
    installed,
    ...(workspaceFallback ? { workspaceFallback } : {}),
    ...(leaf ? { leaf } : {}),
    ...(workspaceMember ? { workspaceMember } : {}),
    ...(files.size > plainFiles.size ? { serverOnly: [...files].filter((f) => !plainFiles.has(f)) } : {}),
    // Only meaningful for the installed-but-unresolvable case: the first entry
    // the manifest named. `dist/index.js` absent from an installed package is a
    // workspace that was never built, which is one command away from fixed.
    ...(files.size === 0 && !leaf && installed && firstBase
      ? { expected: path.relative(projectRoot, firstBase) }
      : {}),
  };
}

/** List every source file directly under a package dir (skipping nested node_modules). */
async function listPackageSourceFiles(dir: string): Promise<string[]> {
  const out: string[] = [];
  async function walk(d: string): Promise<void> {
    let entries;
    try {
      entries = await fs.readdir(d, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (e.name === 'node_modules' || e.name.startsWith('.')) continue;
      const full = path.join(d, e.name);
      if (e.isDirectory()) await walk(full);
      else if (SOURCE_EXT.has(path.extname(e.name)) && !isDeclarationFile(e.name)) out.push(full);
    }
  }
  await walk(dir);
  return out;
}

/** Scripts and pages under a served directory: the files that can name another served file by path. */
async function listServedTextFiles(dir: string): Promise<string[]> {
  const out: string[] = [];
  async function walk(d: string, depth: number): Promise<void> {
    if (depth > 12) return;
    for (const e of await fs.readdir(d, { withFileTypes: true }).catch(() => [])) {
      if (e.name === 'node_modules' || e.name.startsWith('.')) continue;
      const full = path.join(d, e.name);
      if (e.isDirectory()) await walk(full, depth + 1);
      else if (/\.(?:[cm]?jsx?|html?)$/i.test(e.name)) out.push(full);
    }
  }
  await walk(dir, 0);
  return out;
}

/**
 * Packages the app's FRAMEWORK loads at runtime but the static import closure
 * cannot see, so they must never be proven `not-reachable`.
 *
 * A Next.js App Router route file (`app/page.jsx`) exports a React component and
 * imports React — never `next` itself; Next's SERVER imports that file and, with
 * it, the whole `next` runtime. A static "does anything import next?" walk from the
 * app entries answers "no" and would wrongly emit `not-reachable` for every `next`
 * advisory — a false safety claim for the very framework the app is built on. The
 * framework package is therefore treated as loaded (which it is: the server runs
 * it), so those advisories fall to `unknown` instead.
 *
 * Detected from `package.json` deps + a framework config file. Remix / React Router
 * v7 route files DO import their runtime (`@remix-run/node`, `react-router`)
 * directly, so those packages are already in the closure and need no special case;
 * `next` is the one whose runtime is import-invisible from the routes.
 */
async function frameworkRuntimePackages(projectRoot: string): Promise<Map<string, string>> {
  const out = new Map<string, string>();
  let deps: Record<string, unknown> = {};
  let manifest: any = {};
  try {
    manifest = JSON.parse(await fs.readFile(path.join(projectRoot, 'package.json'), 'utf8'));
    deps = { ...(manifest.dependencies ?? {}), ...(manifest.devDependencies ?? {}) };
  } catch {
    /* no manifest — fall back to config-file signals only */
  }
  const hasNextConfig = await someExists(projectRoot, [
    'next.config.js', 'next.config.mjs', 'next.config.ts', 'next.config.cjs',
  ]);
  if ('next' in deps || hasNextConfig) {
    out.set('next', 'the Next.js server imports the route files and, with them, its own runtime — a route file never imports `next`');
  }
  for (const { pkg, why } of await buildInjectedRuntimePackages(projectRoot, manifest)) {
    if (!out.has(pkg)) out.set(pkg, why);
  }
  return out;
}

/** A package a build tool IMPORTS INTO the compiled output, and the config line that says so. */
interface InjectedRuntime {
  pkg: string;
  why: string;
}

const BABEL_JSON_CONFIGS = ['babel.config.json', '.babelrc', '.babelrc.json'];
const BABEL_JS_CONFIGS = ['babel.config.js', 'babel.config.cjs', 'babel.config.mjs', 'babel.config.ts', 'babel.config.mts', 'babel.config.cts', '.babelrc.js', '.babelrc.cjs', '.babelrc.mjs'];

/**
 * Packages the BUILD injects into the compiled output, which no source file
 * imports — the same blind spot as the framework runtime, one level down:
 *
 * - `@babel/plugin-transform-runtime` rewrites Babel's inline helpers into
 *   imports of `@babel/runtime` (`-corejs2`/`-corejs3` with the `corejs` option)
 *   unless `helpers: false`;
 * - `@babel/preset-env` with `useBuiltIns: 'usage' | 'entry'` injects `core-js`
 *   (and `regenerator-runtime`) imports;
 * - `tsconfig.json` `compilerOptions.importHelpers` makes tsc import its
 *   helpers from `tslib`.
 *
 * CVE-2025-27789 is the motivating case: the quadratic `.replace` helper ships
 * in `@babel/runtime`, the app's `babel.config.json` enables transform-runtime,
 * and the static closure — which only sees source — proved the package never
 * loaded. A JSON config is parsed (presets/plugins, `env`, `overrides`); a
 * JavaScript config is read from its AST, never executed, and whatever the AST
 * cannot decide counts as enabled (adding only withholds a `not-reachable`). Only a config that enables
 * the injection counts: the mere presence of the package does not.
 */
async function buildInjectedRuntimePackages(projectRoot: string, manifest: any): Promise<InjectedRuntime[]> {
  const out: InjectedRuntime[] = [];
  const read = async (name: string): Promise<string | undefined> => {
    try {
      return await fs.readFile(path.join(projectRoot, name), 'utf8');
    } catch {
      return undefined;
    }
  };
  if (manifest && typeof manifest.babel === 'object' && manifest.babel) {
    out.push(...injectedFromBabelConfig(manifest.babel, 'package.json "babel"'));
  }
  for (const name of BABEL_JSON_CONFIGS) {
    const text = await read(name);
    if (text === undefined) continue;
    const cfg = parseJsonc(text);
    if (cfg) out.push(...injectedFromBabelConfig(cfg, name));
    else out.push(...injectedFromBabelText(text, name));
  }
  for (const name of BABEL_JS_CONFIGS) {
    const text = await read(name);
    if (text !== undefined) out.push(...injectedFromBabelSource(text, name));
  }
  const ts = await tsImportHelpers(projectRoot, 'tsconfig.json', 0);
  if (ts) out.push({ pkg: 'tslib', why: `${ts} sets compilerOptions.importHelpers, so tsc imports its helpers from tslib in the compiled output` });
  return out;
}

/** JSON with comments and trailing commas (tsconfig, and Babel configs in the wild). */
function parseJsonc(text: string): any | undefined {
  try {
    return JSON.parse(text);
  } catch {
    /* tolerant pass */
  }
  const stripped = text
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/(^|[^:"'\\])\/\/.*$/gm, '$1')
    .replace(/,\s*([}\]])/g, '$1');
  try {
    return JSON.parse(stripped);
  } catch {
    return undefined;
  }
}

/** Every preset/plugin entry of a Babel config object, `env` and `overrides` included. */
function babelEntries(cfg: any, out: { name: string; opts: any }[]): void {
  if (!cfg || typeof cfg !== 'object') return;
  for (const key of ['presets', 'plugins']) {
    const list = cfg[key];
    if (!Array.isArray(list)) continue;
    for (const e of list) {
      if (typeof e === 'string') out.push({ name: e, opts: {} });
      else if (Array.isArray(e) && typeof e[0] === 'string') out.push({ name: e[0], opts: e[1] && typeof e[1] === 'object' ? e[1] : {} });
    }
  }
  if (cfg.env && typeof cfg.env === 'object') for (const v of Object.values(cfg.env)) babelEntries(v, out);
  if (Array.isArray(cfg.overrides)) for (const o of cfg.overrides) babelEntries(o, out);
}

const isTransformRuntime = (name: string): boolean =>
  /(^|\/)(?:@babel\/)?(?:plugin-)?transform-runtime$/.test(name) || name === '@babel/transform-runtime';
const isPresetEnv = (name: string): boolean =>
  name === '@babel/preset-env' || name === '@babel/env' || name === 'env' || /(^|\/)babel-preset-env$/.test(name);

function runtimeHelpersPackage(corejs: unknown): string {
  const v = corejs && typeof corejs === 'object' ? (corejs as any).version : corejs;
  return v === 3 || v === '3' ? '@babel/runtime-corejs3' : v === 2 || v === '2' ? '@babel/runtime-corejs2' : '@babel/runtime';
}

function injectedFromBabelConfig(cfg: any, source: string): InjectedRuntime[] {
  const entries: { name: string; opts: any }[] = [];
  babelEntries(cfg, entries);
  const out: InjectedRuntime[] = [];
  for (const { name, opts } of entries) {
    if (isTransformRuntime(name) && opts.helpers !== false) {
      const pkg = runtimeHelpersPackage(opts.corejs);
      out.push({ pkg, why: `${source} enables ${name}, which rewrites Babel's helpers into imports of ${pkg} in the compiled output` });
    }
    if (isPresetEnv(name) && (opts.useBuiltIns === 'usage' || opts.useBuiltIns === 'entry')) {
      for (const pkg of ['core-js', 'regenerator-runtime']) {
        out.push({ pkg, why: `${source} sets ${name} useBuiltIns: "${opts.useBuiltIns}", which injects ${pkg} imports into the compiled output` });
      }
    }
  }
  return out;
}

const RUNTIME_FLAVOURS = ['@babel/runtime', '@babel/runtime-corejs2', '@babel/runtime-corejs3'];
const POLYFILLS = ['core-js', 'regenerator-runtime'];

/**
 * A JavaScript Babel config, read from its AST and never executed. Every string
 * that names transform-runtime or preset-env is located, and the options beside
 * it are read where they are literal:
 *
 *  - `[name, { … }]` with a literal option → that option decides;
 *  - a bare entry of a list (`plugins: [name]`) → the documented defaults;
 *  - ANYTHING the AST cannot decide — a non-literal option, options held in a
 *    variable or spread, a name held in a variable or passed to a helper —
 *    counts as enabled, in every flavour the undecided option could select.
 *
 * Adding only withholds a `not-reachable`; a comment or an option of another
 * plugin never switches the injection off.
 */
function injectedFromBabelSource(code: string, source: string): InjectedRuntime[] {
  const ast = parseModule(code);
  if (ast === null) return injectedFromBabelText(code, source);
  const out: InjectedRuntime[] = [];
  const how = 'read from the config\'s AST, not executed';
  const add = (pkgs: string[], why: string): void => {
    for (const pkg of pkgs) if (!out.some((o) => o.pkg === pkg)) out.push({ pkg, why: why.replace('%s', pkg) });
  };
  /** A property of an options object: its value node, 'absent', or 'opaque' (a spread or computed key hides it). */
  const option = (obj: any, key: string): any => {
    let opaque = false;
    for (const p of obj.properties) {
      if (p.type !== 'ObjectProperty' || p.computed) {
        opaque = true;
        continue;
      }
      const k = p.key.type === 'Identifier' ? p.key.name : p.key.type === 'StringLiteral' ? p.key.value : undefined;
      if (k === key) return p.value;
    }
    return opaque ? 'opaque' : 'absent';
  };
  const literal = (n: any): { value: unknown } | undefined =>
    n?.type === 'StringLiteral' || n?.type === 'NumericLiteral' || n?.type === 'BooleanLiteral' ? { value: n.value } : n?.type === 'NullLiteral' ? { value: null } : undefined;
  const decide = (name: string, opts: any | 'defaults' | 'unknown'): void => {
    if (isTransformRuntime(name)) {
      const base = `${source} enables ${name} (${how}), which rewrites Babel's helpers into imports of %s in the compiled output`;
      if (opts === 'defaults') return add(['@babel/runtime'], base);
      if (opts === 'unknown' || opts.type !== 'ObjectExpression') return add(RUNTIME_FLAVOURS, `${base}; its options are not literal, so every flavour of the runtime counts`);
      const helpers = option(opts, 'helpers');
      if (literal(helpers)?.value === false) return;
      const corejs = option(opts, 'corejs');
      if (corejs === 'absent') return add(['@babel/runtime'], base);
      const version = corejs !== 'opaque' && corejs.type === 'ObjectExpression' ? option(corejs, 'version') : corejs;
      const v = version === 'absent' ? { value: false } : version === 'opaque' ? undefined : literal(version);
      if (!v) return add(RUNTIME_FLAVOURS, `${base}; its corejs option is not literal, so every flavour of the runtime counts`);
      return add([runtimeHelpersPackage(v.value)], base);
    }
    if (isPresetEnv(name)) {
      const base = `${source} sets ${name} useBuiltIns`;
      const tail = `(${how}), which injects %s imports into the compiled output`;
      if (opts === 'defaults') return;
      if (opts === 'unknown' || opts.type !== 'ObjectExpression') return add(POLYFILLS, `${base} in options that are not literal ${tail}`);
      const ub = option(opts, 'useBuiltIns');
      if (ub === 'absent') return;
      const v = ub === 'opaque' ? undefined : literal(ub);
      if (!v) return add(POLYFILLS, `${base} to a value that is not literal ${tail}`);
      if (v.value === 'usage' || v.value === 'entry') add(POLYFILLS, `${base}: "${v.value}" ${tail}`);
    }
  };
  const isEntryLike = (n: any): boolean =>
    n?.type === 'StringLiteral' || n?.type === 'ArrayExpression' || n?.type === 'TemplateLiteral' ||
    (n?.type === 'CallExpression' && (n.callee?.name === 'require' || (n.callee?.type === 'MemberExpression' && n.callee.object?.name === 'require')));
  traverse(ast, {
    StringLiteral(p: any) {
      const name: string = p.node.value;
      if (!isTransformRuntime(name) && !isPresetEnv(name)) return;
      // `require(name)` / `require.resolve(name)` stand for the name.
      let at = p;
      while (at.parentPath?.isCallExpression() && at.listKey === 'arguments') {
        const c = at.parentPath.node.callee;
        const req = c.type === 'Identifier' ? c.name === 'require' : c.type === 'MemberExpression' && c.object?.type === 'Identifier' && c.object.name === 'require';
        if (!req) break;
        at = at.parentPath;
      }
      const arr = at.parentPath;
      if (!arr?.isArrayExpression()) return decide(name, 'unknown');
      const els: any[] = arr.node.elements;
      const second = els[1];
      // `[name, options]`: the second element is not itself an entry of a list.
      if (at.key === 0 && els.length >= 2 && second && !isEntryLike(second)) return decide(name, second);
      // `[name]` alone inside a list of entries is a tuple with no options; any other array is the list itself.
      decide(name, 'defaults');
    },
  });
  return out;
}

/** The fallback for a config that does not parse: any mention counts, in every flavour. */
function injectedFromBabelText(text: string, source: string): InjectedRuntime[] {
  const out: InjectedRuntime[] = [];
  if (/transform-runtime/.test(text)) {
    for (const pkg of RUNTIME_FLAVOURS)
      out.push({ pkg, why: `${source} mentions @babel/plugin-transform-runtime (scanned as text: the file does not parse, not executed), which rewrites Babel's helpers into imports of ${pkg} in the compiled output` });
  }
  if (/useBuiltIns/.test(text)) {
    for (const pkg of POLYFILLS)
      out.push({ pkg, why: `${source} mentions useBuiltIns (scanned as text: the file does not parse, not executed), which injects ${pkg} imports into the compiled output` });
  }
  return out;
}

/** The tsconfig (this one or an `extends` ancestor, up to 3 levels) that turns `importHelpers` on, if any. */
async function tsImportHelpers(projectRoot: string, rel: string, depth: number): Promise<string | undefined> {
  if (depth > 3) return undefined;
  let cfg: any;
  try {
    cfg = parseJsonc(await fs.readFile(path.resolve(projectRoot, rel), 'utf8'));
  } catch {
    return undefined;
  }
  if (!cfg || typeof cfg !== 'object') return undefined;
  const v = cfg.compilerOptions?.importHelpers;
  if (v === true) return rel;
  if (v === false) return undefined;
  if (typeof cfg.extends === 'string' && (cfg.extends.startsWith('.') || cfg.extends.startsWith('/'))) {
    const parent = cfg.extends.endsWith('.json') ? cfg.extends : `${cfg.extends}.json`;
    return tsImportHelpers(projectRoot, path.join(path.dirname(rel), parent), depth + 1);
  }
  return undefined;
}

async function someExists(root: string, names: string[]): Promise<boolean> {
  for (const n of names) {
    try { await fs.access(path.join(root, n)); return true; } catch { /* next */ }
  }
  return false;
}

/**
 * Compute the app's static load closure (see {@link LoadClosure}). Seeds from the
 * app source closure and follows every static import/require down into
 * node_modules, recording each loadable package and whether the closure is
 * bounded (safe to base a `not-reachable` on).
 */
export async function computeLoadClosure(
  appSourceFiles: string[],
  projectPath: string,
  opts: {
    apiProbe?: ApiProbe;
    /**
     * The app's platform and whether runtime scripts are declared — the inputs of
     * the per-run browser-bundle test (`bundle-scope.ts`). Only in code that runs
     * nowhere but a browser bundle does a relative dynamic `import()`/`require`
     * with a literal directory prefix walk THAT directory (the bundler's context
     * module) instead of the whole package. Absent (a script context, a caller
     * that does not know) keeps the whole-package walk.
     */
    platform?: Platform;
    hasRuntimeScripts?: boolean;
    /**
     * Directories a backend serves BEYOND the build output (`--served-dir`,
     * `projects.served_dirs`): project-relative or absolute. Their files are
     * followed like copied files, a package they import is loaded, and so is a
     * package a file there names by a `node_modules/<pkg>/…` path.
     */
    servedDirs?: string[];
  } = {},
): Promise<LoadClosure> {
  // Canonical (symlink-free): the walk compares resolver answers against this root.
  const projectRoot = await canonicalPath(projectPath);
  // The API-usage probe rides on the same walk and the same parse (see api-usage-probe.ts).
  // On when a spec asks for a member name OR a package's bindings (the binding-absence proof).
  const probe = opts.apiProbe && (opts.apiProbe.names.size > 0 || opts.apiProbe.packages.size > 0) ? opts.apiProbe : undefined;
  const collector = probe ? new ApiUsageCollector(probe, projectRoot) : undefined;
  // The "not-installed → safe leaf" rule is only sound when deps ARE installed:
  // a missing package in an installed tree is genuinely optional/absent (won't
  // load), but with NO node_modules every bare import looks "missing" for a mundane
  // reason, and a declared dep COULD load in production — so we stay conservative
  // (unresolved → unbounded) and prune nothing.
  // The outer boundary of the unbuilt-workspace fallback (see `workspace-source.ts`).
  // Resolved once: it is a walk up the filesystem, and it is the same answer for
  // every specifier in the run.
  const workspaceRoot = await findWorkspaceRoot(projectRoot);
  // A workspace member's dependencies are hoisted to the monorepo root: installed
  // there counts as installed.
  const nodeModulesPresent =
    (await isDir(path.join(projectRoot, 'node_modules'))) || (workspaceRoot !== projectRoot && (await isDir(path.join(workspaceRoot, 'node_modules'))));
  /** Packages whose entry came from their SOURCES because their build output was
   *  missing — surfaced, because "analysed from src" is worth knowing. */
  const workspaceSourcePackages = new Set<string>();
  const loadedPackages = new Set<string>();
  const unresolved: string[] = [];
  const dynamicLoadBlockers: string[] = [];
  /** pkg -> { count, expected } for the installed-but-unresolvable imports. */
  const unresolvedByPkg = new Map<string, { count: number; expected?: string; workspaceMember?: boolean }>();
  let externalDynamicSites = 0;
  let bounded = true;

  const visited = new Set<string>();
  const queue: string[] = await canonicalPaths(appSourceFiles);
  // Package dirs already fully walked because of a local dynamic require.
  const expandedDirs = new Set<string>();
  // Asked only when a pattern site could be narrowed, and once: the test reads
  // every app file, and most projects have no such site.
  let bundleScope: Promise<BundleScope> | undefined;
  const bundleScopeOnce = (): Promise<BundleScope> =>
    (bundleScope ??= detectBundleScope(projectRoot, appSourceFiles, opts).then((b) => {
      logger.debug(`load closure: ${b.browserOnly ? 'browser-bundle only' : 'Node may run this code'} — ${b.reason}.`);
      return b;
    }));
  const browserBundleOnly = async (): Promise<boolean> => (await bundleScopeOnce()).browserOnly;

  // Blob-URL worker wrappers (`worker-wrappers.ts`): the walk their `new Worker(blobUrl)`
  // would trigger is held back until the queue drains, then decided from every use
  // of the class in the files the closure reached. A wrapper that passes is checked
  // again whenever a later walk adds files, so the answer always covers the final set.
  const heldWrappers: { file: string; name: string; walked?: true }[] = [];
  /**
   * target file → importer → the specifiers of the importer that resolved to it.
   * Recorded for every resolution (relative, alias, package entry), whether or not
   * the target was already visited: it is what lets a check find EVERY file that
   * can reach a given module, under whatever name it was imported.
   */
  const importEdges = new Map<string, Map<string, Set<string>>>();
  const edge = (target: string, importer: string, spec: string): void => {
    let by = importEdges.get(target);
    if (!by) importEdges.set(target, (by = new Map()));
    let specs = by.get(importer);
    if (!specs) by.set(importer, (specs = new Set()));
    specs.add(spec);
  };
  /**
   * importer → bare requests that resolved to NOTHING while the alias picture was
   * incomplete (a bundler config that could not be read whole, or a file outside
   * the project, compiled under a config this walk did not load). Such a request
   * may name any local file.
   */
  // --- what the call graph needs to agree with this walk (`ClosureAlignment`) ---
  const mappedImports = new Map<string, Map<string, Set<string>>>();
  const mapEdge = (importer: string, spec: string, target: string): void => {
    if (!SOURCE_EXT.has(path.extname(target))) return;
    let by = mappedImports.get(importer);
    if (!by) mappedImports.set(importer, (by = new Map()));
    let targets = by.get(spec);
    if (!targets) by.set(spec, (targets = new Set()));
    targets.add(target);
  };
  const mappedSites = new Map<string, Map<string, Set<string>>>();
  /** `react-server`-only builds left out of the map (see `react-server-condition.ts`). */
  const serverBuildsSkipped = new Set<string>();
  let rsc: Promise<boolean> | undefined;
  const rscPossible = (): Promise<boolean> =>
    (rsc ??= reactServerCondition(projectRoot, workspaceRoot, bundlerAliases).then((r) => {
      logger.debug(
        r.possible
          ? `load closure: react-server builds go to the call graph — ${r.why}.`
          : "load closure: react-server builds are left out of the call graph's resolution map — nothing in the project can select the condition.",
      );
      return r.possible;
    }));
  const walkedFiles = new Set<string>();
  const rootFiles = new Set<string>();
  const unplacedSpecs = new Map<string, Set<string>>();
  // The app's own module aliases. tsconfig/Babel aliases apply to the app's files;
  // a bundler's apply to every module it bundles. Resolution does not depend on
  // the importing file, so it is cached per request.
  const [appAliases, bundlerAliases] = await Promise.all([
    loadAliasConfig(projectRoot).catch(() => ({ roots: [], rules: [] })),
    loadBundlerAliases(projectRoot).catch(
      (): BundlerAliases => ({
        rules: [], roots: [], complete: false, why: 'the bundler config could not be read', files: [], rewrites: [], strings: [],
        dynamicIncludes: [], entries: [], entriesComplete: false, entriesWhy: 'the bundler config could not be read',
        copies: [], copiesComplete: false, copiesWhy: 'the bundler config could not be read',
      }),
    ),
  ]);
  if (!bundlerAliases.complete) logger.debug(`load closure: bundler aliases are incomplete — ${bundlerAliases.why}.`);
  // A bundle the build produces and this scan never started from: everything only
  // IT loads is absent from the closure, and absence would read as "never loaded".
  const scanned = new Set(appSourceFiles);
  const entriesNotScanned = bundlerAliases.entries.filter((f) => !scanned.has(f));
  if (opts.platform === 'web' && entriesNotScanned.length > 0) {
    logger.warn(
      `load closure: the build declares ${entriesNotScanned.length} entr${entriesNotScanned.length === 1 ? 'y' : 'ies'} that ` +
        `${entriesNotScanned.length === 1 ? 'is' : 'are'} not part of this scan — ` +
        `${entriesNotScanned.slice(0, 3).map((f) => path.relative(projectRoot, f)).join(', ')}` +
        `${entriesNotScanned.length > 3 ? `, +${entriesNotScanned.length - 3} more` : ''} ` +
        `(from ${bundlerAliases.files.map((f) => path.relative(projectRoot, f)).slice(0, 2).join(', ') || 'the bundler default'}). ` +
        'Their imports are followed, so what they load is never reported as not loaded, but their code is not analysed for ' +
        'reachability; add them with --entry, or drop --entry to let detection include them.',
    );
    // What a shipped bundle loads IS loaded, whether or not the scan was rooted there.
    for (const f of entriesNotScanned) queue.push(f);
  }
  // What the build copies into its output is served beside the bundle: a script
  // tag or a run-time loader can fetch it. A copied package is loaded, and its
  // copied files are followed like any other file of the closure.
  const copiedPackages = new Map<string, string>();
  if (opts.platform === 'web') {
    for (const src of bundlerAliases.copies) {
      const real = await fs.realpath(src).catch(() => src);
      const stat = await fs.stat(real).catch(() => null);
      if (!stat) continue;
      const at = real.lastIndexOf(NODE_MODULES);
      if (at >= 0) {
        const { pkg } = parseSpec(real.slice(at + NODE_MODULES.length).split(path.sep).join('/'));
        if (pkg && !pkg.startsWith('.') && !copiedPackages.has(pkg)) copiedPackages.set(pkg, path.relative(projectRoot, src));
      }
      const files = stat.isDirectory() ? await listPackageSourceFiles(real) : SOURCE_EXT.has(path.extname(real)) ? [real] : [];
      // Links into node_modules placed inside a copied directory are copied with it.
      if (stat.isDirectory() && at < 0) {
        for (const e of await fs.readdir(real, { withFileTypes: true }).catch(() => [])) {
          if (!e.isSymbolicLink()) continue;
          const target = await fs.realpath(path.join(real, e.name)).catch(() => null);
          const i = target?.lastIndexOf(NODE_MODULES) ?? -1;
          if (!target || i < 0) continue;
          const { pkg } = parseSpec(target.slice(i + NODE_MODULES.length).split(path.sep).join('/'));
          if (pkg && !copiedPackages.has(pkg)) copiedPackages.set(pkg, path.relative(projectRoot, path.join(src, e.name)));
          for (const f of await listPackageSourceFiles(target)) {
            queue.push(f);
            rootFiles.add(f);
          }
        }
      }
      for (const f of files) {
        queue.push(f);
        rootFiles.add(f);
      }
    }
    for (const pkg of copiedPackages.keys()) loadedPackages.add(pkg);
    if (copiedPackages.size > 0)
      logger.debug(`load closure: copied into the build output, so loaded — ${[...copiedPackages].map(([p, s]) => `${p} (${s})`).join(', ')}.`);
  }
  // Directories the user DECLARED as served by a backend the scan cannot see.
  for (const declared of opts.servedDirs ?? []) {
    const dir = path.isAbsolute(declared) ? declared : path.resolve(projectRoot, declared);
    const real = await fs.realpath(dir).catch(() => null);
    const stat = real ? await fs.stat(real).catch(() => null) : null;
    if (!real || !stat?.isDirectory()) {
      logger.warn(`load closure: the served directory ${declared} does not exist — nothing was followed from it.`);
      continue;
    }
    const rel = path.relative(projectRoot, dir) || '.';
    const inPackage = real.lastIndexOf(NODE_MODULES);
    if (inPackage >= 0) {
      const { pkg } = parseSpec(real.slice(inPackage + NODE_MODULES.length).split(path.sep).join('/'));
      if (pkg && !pkg.startsWith('.') && !copiedPackages.has(pkg)) copiedPackages.set(pkg, `the served directory ${rel}`);
    }
    for (const f of await listPackageSourceFiles(real)) {
      queue.push(f);
      rootFiles.add(f);
    }
    // A page or script there can name a package's file by path (`<script src="/node_modules/x/dist/x.js">`,
    // `importScripts('../node_modules/x/x.js')`): the backend serves it, so the package is loaded.
    for (const f of await listServedTextFiles(real)) {
      const text = await fs.readFile(f, 'utf8').catch(() => '');
      for (const m of text.matchAll(/node_modules\/((?:@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*)((?:\/[\w@.-]+)*)/gi)) {
        const pkgDir = await findPackageDir(m[1]!, path.join(projectRoot, 'package.json'), projectRoot, workspaceRoot);
        if (!pkgDir) continue;
        if (!copiedPackages.has(m[1]!)) copiedPackages.set(m[1]!, `${path.relative(projectRoot, f)} in the served directory ${rel}, which names node_modules/${m[1]}${m[2] ?? ''}`);
        const named = await resolveWithExtensions(path.join(pkgDir, m[2] ?? ''));
        if (named && SOURCE_EXT.has(path.extname(named))) {
          queue.push(named);
          rootFiles.add(named);
        }
      }
    }
  }
  for (const pkg of copiedPackages.keys()) loadedPackages.add(pkg);
  const externalUrlLoads: { file: string; url: string }[] = [];
  const aliasCache = new Map<string, Promise<{ files: string[]; bare: string[] }>>();
  const aliasTargets = (spec: string, appSide: boolean): Promise<{ files: string[]; bare: string[] }> => {
    const key = `${appSide ? 'a' : 'd'}:${spec}`;
    let hit = aliasCache.get(key);
    if (!hit) {
      hit = (async () => {
        const files = new Set<string>();
        if (appSide) {
          const local = await resolveAlias(spec, appAliases);
          if (local) files.add(local);
        }
        const t = bundlerAliasTargets(spec, bundlerAliases, appSide);
        for (const base of t.paths) {
          const local = await resolveWithExtensions(base);
          if (local) files.add(local);
        }
        return { files: [...files], bare: t.bare.filter((b) => b !== spec) };
      })();
      aliasCache.set(key, hit);
    }
    return hit;
  };
  const externalDynamicDirs = new Set<string>();
  /** Bundler contexts narrowed by a literal RegExp: the directory was NOT walked whole. */
  const filteredContexts: { dir: string; only: RegExp }[] = [];
  const inNodeModules = (f: string): boolean => f.includes(`${path.sep}node_modules${path.sep}`);
  const whyWrapperWalks = async (w: { file: string; name: string }, pkgDir: string): Promise<string | undefined> => {
    // A load that could hand out the wrapper's module without naming it.
    if (externalDynamicDirs.has(pkgDir)) return 'a file of the same package has a fully dynamic require/import()';
    for (const dir of expandedDirs)
      if (w.file.startsWith(dir + path.sep)) return 'a pattern import can load its file';
    for (const c of filteredContexts)
      if (w.file.startsWith(c.dir + path.sep) && c.only.test('./' + path.relative(c.dir, w.file).split(path.sep).join('/')))
        return 'a bundler context can load its file';
    // The wrapper's file and every file that re-exports the class under its name.
    const handsOut = new Set([w.file]);
    for (let grew = true; grew; ) {
      grew = false;
      // file → its specifiers that resolve into `handsOut` (or might: `unplacedSpecs`).
      const toCheck = new Map<string, Set<string>>([[w.file, new Set()]]);
      const add = (file: string, specs: Iterable<string>): void => {
        let set = toCheck.get(file);
        if (!set) toCheck.set(file, (set = new Set()));
        for (const spec of specs) set.add(spec);
      };
      for (const target of handsOut) for (const [importer, specs] of importEdges.get(target) ?? []) add(importer, specs);
      // An app file is never imported by a published package, so its unplaced requests are not about the wrapper.
      for (const [file, specs] of unplacedSpecs) if (inNodeModules(w.file) || !inNodeModules(file)) add(file, specs);
      for (const [file, specs] of toCheck) {
        const code = await fs.readFile(file, 'utf8').catch(() => null);
        if (code === null) return `${path.relative(projectRoot, file)} could not be read`;
        const use = wrapperUseIn(code, w.name, specs, file === w.file);
        if (use.fail) return `in ${path.relative(projectRoot, file)}: ${use.fail}`;
        if (use.reexports && !handsOut.has(file)) {
          // A barrel: the files that import IT can reach the class too — look again.
          handsOut.add(file);
          grew = true;
        }
      }
    }
    return undefined;
  };
  /** Walks the package of every held wrapper that fails its check; true when files were queued. */
  const walkUnverifiedWrappers = async (): Promise<boolean> => {
    let queued = false;
    for (const w of heldWrappers) {
      if (w.walked) continue;
      const pkgDir = packageDirOf(w.file, projectRoot);
      if (expandedDirs.has(pkgDir)) {
        w.walked = true;
        continue;
      }
      const why = await whyWrapperWalks(w, pkgDir);
      if (!why) continue;
      w.walked = true;
      // Whatever the blob's `importScripts(url)` is handed, it fetches a served file.
      if (await runtimeLoaderMode()) {
        if (!runtimeLoaderFiles.includes(w.file)) runtimeLoaderFiles.push(w.file);
        continue;
      }
      logger.debug(`load closure: worker wrapper ${w.name} (${path.relative(projectRoot, w.file)}) walks its package — ${why}.`);
      expandedDirs.add(pkgDir);
      for (const f of await listPackageSourceFiles(pkgDir))
        if (!visited.has(f)) {
          queue.push(f);
          queued = true;
        }
    }
    return queued;
  };

  /**
   * Walks the directory a request's literal head names — `./locales/`,
   * `/src/pages/` (project-rooted), `pkg/locale/`, or a directory under an alias
   * root — the way a bundler builds a context module from it. False when the
   * head cannot be placed: no complete package name (`'plugin-' + x`,
   * `\`@scope/\${x}\``), a URL, or an alias to another request.
   */
  const walkRequestDirectory = async (file: string, head: string, filter?: { source: string; flags: string }): Promise<boolean> => {
    let only: RegExp | undefined;
    try {
      only = filter ? new RegExp(filter.source, filter.flags.replace(/[gy]/g, '')) : undefined;
    } catch {
      only = undefined; // unreadable filter: the whole directory
    }
    const walk = async (dir: string): Promise<void> => {
      if (only) {
        // A webpack context with a literal RegExp holds the matching files and no
        // others; the request it is tested against is `./<path inside the directory>`.
        if (expandedDirs.has(dir)) return;
        filteredContexts.push({ dir, only });
        for (const f of await listPackageSourceFiles(dir)) {
          if (!only.test('./' + path.relative(dir, f).split(path.sep).join('/'))) continue;
          walkedFiles.add(f);
          if (!visited.has(f)) queue.push(f);
        }
        return;
      }
      if (expandedDirs.has(dir)) return;
      expandedDirs.add(dir);
      logger.debug(`load closure: ${path.relative(projectRoot, file)} requests by pattern "${head}" — walking ${path.relative(projectRoot, dir) || '.'}.`);
      for (const f of await listPackageSourceFiles(dir)) {
        walkedFiles.add(f);
        if (!visited.has(f)) queue.push(f);
      }
    };
    const dirPart = head.slice(0, head.lastIndexOf('/') + 1);
    if (head.startsWith('./') || head.startsWith('../') || head === '.' || head === '..') {
      await walk(path.resolve(path.dirname(file), head.includes('/') ? dirPart : head));
      return true;
    }
    if (head.startsWith('/')) {
      await walk(path.join(projectRoot, dirPart));
      return true;
    }
    if (/^[a-z][a-z0-9+.-]*:/i.test(head)) return false;
    const { pkg } = parseSpec(head);
    const complete = pkg !== '' && head.length > pkg.length && head[pkg.length] === '/' && (!pkg.startsWith('@') || /^@[^/]+\/[^/]+$/.test(pkg));
    if (!complete) return false;
    if (isBuiltin(pkg)) return true;
    const inside = dirPart.slice(pkg.length + 1);
    const aliased = bundlerAliasTargets(dirPart.replace(/\/$/, ''), bundlerAliases, !inNodeModules(file));
    if (aliased.bare.length > 0) return false;
    const dirs = [...aliased.paths];
    if (!inNodeModules(file)) for (const root of appAliases.roots) dirs.push(path.join(root, dirPart));
    const pkgDir = await findPackageDir(pkg, file, projectRoot, workspaceRoot);
    if (pkgDir) {
      loadedPackages.add(pkg);
      dirs.push(path.join(pkgDir, inside));
    }
    // A directory that does not exist lists nothing: the request can match no file.
    for (const dir of dirs) await walk(dir);
    return true;
  };

  /**
   * OPTION C. In code that runs nowhere but a browser bundle, a dynamic
   * `require`/`import()` can only reach what the bundler put in the bundle, and
   * what it puts there is decided at build time from the literal parts of the
   * request: nothing for a request with no literal part, the directory a literal
   * head names for a pattern. So such a site does not unbound the closure — it
   * contributes that directory, or nothing.
   *
   * Applies only when the whole run passes the browser-bundle test, the bundler
   * is one whose behaviour is documented (`detectBundlers`), its config could be
   * read whole and sets none of the options that make it include modules for an
   * unreadable request. Packages the config names by string (a copy source, a
   * loader, an entry) are treated as loaded: they can be served beside the bundle.
   */
  const bundledDynamicFiles: string[] = [];
  /** Files whose run-time loader (a worker URL, `importScripts`) was held to the served files. */
  const runtimeLoaderFiles: string[] = [];
  let bundledDynamicCount = 0;
  const bundleNamedPackages = new Map<string, string>();
  let bundledMode: Promise<{ on: boolean; why: string }> | undefined;
  /** Why the rule did not apply to a dynamic load it could otherwise have discounted. */
  let bundleRuleOff: string | undefined;
  const bundledDynamicMode = (): Promise<{ on: boolean; why: string }> =>
    (bundledMode ??= (async () => {
      const off = (why: string) => {
        logger.debug(`load closure: dynamic loads keep the closure unbounded — ${why}.`);
        bundleRuleOff = why;
        return { on: false, why };
      };
      const scope = await bundleScopeOnce();
      if (!scope.browserOnly) return off(scope.reason);
      const bundlers = await detectBundlers(projectRoot, workspaceRoot);
      if (!bundlers.supported) return off(bundlers.why);
      if (!bundlerAliases.complete) return off(bundlerAliases.why ?? 'the bundler config could not be read whole');
      if (!bundlerAliases.entriesComplete)
        return off(`the build's entries could not all be read (${bundlerAliases.entriesWhy ?? 'unknown'}), so a bundle may be missing from the scan`);

      if (bundlerAliases.dynamicIncludes.length > 0)
        return off(`the bundler config sets ${bundlerAliases.dynamicIncludes.join(', ')}, which can include modules for a request with no literal part`);
      const from = path.join(projectRoot, 'package.json');
      const configs = bundlerAliases.files.map((f) => path.relative(projectRoot, f)).join(', ');
      for (const text of new Set(bundlerAliases.strings)) {
        const at = text.lastIndexOf('node_modules/');
        const spec = (at >= 0 ? text.slice(at + 'node_modules/'.length) : text).replace(/^\.\//, '');
        if (!/^(?:@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*(?:\/|$)/i.test(spec)) continue;
        const { pkg } = parseSpec(spec);
        if (bundleNamedPackages.has(pkg) || isBuiltin(pkg)) continue;
        if (await findPackageDir(pkg, from, projectRoot, workspaceRoot))
          bundleNamedPackages.set(pkg, `the bundler config (${configs}) names ${pkg} by string, so the build may serve it beside the bundle`);
      }
      const why = `${bundlers.why}; ${scope.reason}`;
      logger.debug(`load closure: dynamic loads are bounded by the bundle — ${why}.`);
      return { on: true, why };
    })());
  /**
   * THE SERVED-FILES RULE. A loader that resolves its target when the page runs —
   * an AMD `require([x])`, `new Worker(x)`, `importScripts(x)`, SystemJS — fetches
   * a URL. In a browser-only app that URL is a file the app serves (a chunk the
   * bundler emitted: already in the closure, which starts from every entry; or a
   * file the build copied into its output: followed above) or an external URL
   * (outside the lockfile). So it adds nothing — provided the copy rules were all read.
   */
  let runtimeMode: Promise<boolean> | undefined;
  const runtimeLoaderMode = (): Promise<boolean> =>
    (runtimeMode ??= (async () => {
      if (!(await bundledDynamicMode()).on) return false;
      if (bundlerAliases.copiesComplete) return true;
      bundleRuleOff = `the build's copy rules could not all be read (${bundlerAliases.copiesWhy ?? 'unknown'}), so a run-time loader may fetch a file this scan did not follow`;
      logger.debug(`load closure: run-time loaders keep the closure unbounded — ${bundleRuleOff}.`);
      return false;
    })());
  const bundlerAccountsFor = async (file: string, sites: ExtractedImports['externalDynamic']): Promise<boolean> => {
    const keeps = (why: string): false => {
      logger.debug(`load closure: ${path.relative(projectRoot, file)} keeps the closure unbounded — ${why}.`);
      return false;
    };
    if (!sites || sites.length === 0) return keeps('its dynamic loads could not be read');
    if (sites.some((s) => s.kind === 'unreadable')) return keeps('a dynamic load takes a spread or a non-literal list');
    // Decide before walking anything: one pattern that cannot be placed keeps the file a blocker.
    for (const s of sites) {
      if (s.kind !== 'pattern' || !s.prefix) continue;
      const { pkg } = parseSpec(s.prefix);
      const complete = s.prefix.length > pkg.length && s.prefix[pkg.length] === '/' && (!pkg.startsWith('@') || /^@[^/]+\/[^/]+$/.test(pkg));
      if (!complete || s.prefix.startsWith('/') || /^[a-z][a-z0-9+.-]*:/i.test(s.prefix))
        return keeps(`the pattern "${s.prefix}…" names no complete package`);
    }
    if (!(await bundledDynamicMode()).on) return false;
    if (sites.some((s) => s.kind === 'runtime') && !(await runtimeLoaderMode())) return false;
    for (const s of sites) {
      if (s.kind !== 'pattern') continue;
      // Only a tail is literal (`x + '/index.js'`): webpack's context is the requiring file's own directory.
      if (!(await walkRequestDirectory(file, s.prefix ? s.prefix : './'))) return false;
    }
    return true;
  };

  // Index cursor instead of shift() — same FIFO order, O(1) dequeue.
  let head = 0;
  while (head < queue.length || (await walkUnverifiedWrappers())) {
    const file = queue[head++]!;
    if (visited.has(file)) continue;
    visited.add(file);
    if (!SOURCE_EXT.has(path.extname(file)) || isDeclarationFile(file)) continue;

    const code = await fs.readFile(file, 'utf8').catch(() => null);
    if (code === null) {
      // A file referenced but unreadable — could hide imports. Conservative.
      bounded = false;
      unresolved.push(file);
      continue;
    }
    const imports = extractImports(code, probe?.names);
    if (collector && imports.probe) {
      // The bare packages this file imports — the scope of its dynamic-dispatch blocker.
      const importedPackages = new Set<string>();
      for (const spec of imports.statics) {
        if (!spec.startsWith('.') && !isBuiltin(spec)) importedPackages.add(parseSpec(spec).pkg);
      }
      collector.record(file, imports.probe, importedPackages, (spec) => parseSpec(spec).pkg);
    }
    for (const ctx of imports.contexts ?? []) {
      // An explicit bundler context (`require.context`, `import.meta.glob`): the
      // bundler includes the directory it names, so the closure walks it. One that
      // cannot be read, or placed, is an include this walk cannot see.
      if (ctx.dir !== undefined && (await walkRequestDirectory(file, ctx.dir, ctx.filter))) continue;
      if (dynamicLoadBlockers.length < MAX_RECORDED_BLOCKERS) dynamicLoadBlockers.push(file);
      externalDynamicSites++;
      bounded = false;
    }
    if (imports.hasExternalDynamic) {
      externalDynamicDirs.add(packageDirOf(file, projectRoot));
      if (await bundlerAccountsFor(file, imports.externalDynamic)) {
        if (bundledDynamicFiles.length < MAX_RECORDED_BLOCKERS) bundledDynamicFiles.push(file);
        bundledDynamicCount++;
      } else {
        if (dynamicLoadBlockers.length < MAX_RECORDED_BLOCKERS) dynamicLoadBlockers.push(file);
        externalDynamicSites++;
        bounded = false; // a dynamic external require could load anything — unbounded
      }
    }
    for (const name of imports.blobWorkerWrappers ?? []) heldWrappers.push({ file, name });
    if (imports.hasLocalDynamic) {
      // The file loads an unknown LOCAL file; to stay complete, walk its whole
      // package dir (bounded — local requires can't pull an external package).
      //
      // NARROWED when every local load of the file is a readable pattern:
      //  - a pattern that ends in a data extension (`./locales/${code}.json`) can
      //    only ever name data, on any platform: nothing to walk;
      //  - in BROWSER-BUNDLE code, a pattern with a literal directory prefix
      //    (`./panels/${id}/module`) is compiled by the bundler into a context
      //    module holding the files under that directory and nothing else, so that
      //    directory is walked instead of the package. Wherever Node may execute
      //    the file (a server, SSR, a script) the variable part can hold `../` and
      //    leave the directory, so the package walk stays.
      const pkgDir = packageDirOf(file, projectRoot);
      const dirs = new Set<string>();
      const sites = imports.localDynamicSites ?? [];
      const servedOnly = imports.hasOpaqueLocalDynamic === true && imports.runtimeLoaderOnly === true && (await runtimeLoaderMode());
      if (servedOnly && !runtimeLoaderFiles.includes(file)) runtimeLoaderFiles.push(file);
      let wholePackage = !servedOnly && (imports.hasOpaqueLocalDynamic === true || sites.length === 0);
      for (const site of wholePackage ? [] : sites) {
        if (isDataSuffix(site.suffix)) continue;
        const slash = site.prefix.lastIndexOf('/');
        const dir = path.resolve(path.dirname(file), site.prefix.slice(0, slash + 1));
        const inside = dir === pkgDir || dir.startsWith(pkgDir + path.sep);
        if (!inside || !(await browserBundleOnly())) {
          wholePackage = true;
          break;
        }
        dirs.add(dir);
      }
      // For the call graph: the files each readable pattern can name. Inside its
      // prefix directory, every file the suffix matches. Where the whole package is
      // walked (Node may run the file, so the variable part can hold `../`), also
      // the files anywhere in the package that end in the pattern's fixed FILE NAME
      // (`/index.js`) — a pattern with no fixed name could be any file, which would
      // tell the call graph nothing, so it gets no target outside the directory.
      for (const site of sites) {
        if (site.line === undefined || site.col === undefined || isDataSuffix(site.suffix)) continue;
        const slash = site.prefix.lastIndexOf('/');
        const dir = path.resolve(path.dirname(file), site.prefix.slice(0, slash + 1));
        const head = path.resolve(path.dirname(file), site.prefix);
        const matches = (f: string): boolean => {
          const stem = f.slice(0, f.length - path.extname(f).length);
          return f.endsWith(site.suffix) || stem.endsWith(site.suffix) || (stem.endsWith(`${path.sep}index`) && stem.slice(0, -6).endsWith(site.suffix));
        };
        const targets = new Set<string>();
        if (dir === pkgDir || dir.startsWith(pkgDir + path.sep))
          for (const f of await listPackageSourceFiles(dir)) if (f.startsWith(head) && matches(f)) targets.add(f);
        if (wholePackage && /\/[^/]*[^/.][^/]*$/.test(site.suffix))
          for (const f of await listPackageSourceFiles(pkgDir)) if (f.endsWith(site.suffix)) targets.add(f);
        targets.delete(file);
        if (targets.size === 0 || targets.size > MAX_SITE_TARGETS) continue;
        let by = mappedSites.get(file);
        if (!by) mappedSites.set(file, (by = new Map()));
        by.set(`${site.line}:${site.col}`, targets);
        for (const f of targets) walkedFiles.add(f);
      }
      for (const dir of wholePackage ? [pkgDir] : dirs) {
        if (expandedDirs.has(dir) || expandedDirs.has(pkgDir)) continue;
        expandedDirs.add(dir);
        logger.debug(`load closure: ${path.relative(projectRoot, file)} loads an unknown local file — walking ${path.relative(projectRoot, dir) || '.'}.`);
        for (const f of await listPackageSourceFiles(dir)) if (!visited.has(f)) queue.push(f);
      }
    }

    // A worker URL written as a module request: besides the package (followed below,
    // as a static), the URL standard reads the same text relative to this file, and
    // a bundler prefers that file when it exists. Follow it too — absent is normal.
    for (const url of imports.externalUrls ?? []) if (externalUrlLoads.length < 50) externalUrlLoads.push({ file, url });
    // A script named to `importScripts` / SystemJS: relative to wherever it is served. Follow the file beside this one, if any.
    for (const spec of imports.runtimeLocal ?? []) {
      const local = await resolveWithExtensions(path.resolve(path.dirname(file), spec));
      if (local && SOURCE_EXT.has(path.extname(local))) rootFiles.add(local);
      if (local && SOURCE_EXT.has(path.extname(local)) && !visited.has(local)) queue.push(local);
    }
    for (const spec of imports.urlPackageSpecifiers ?? []) {
      const local = await resolveWithExtensions(path.resolve(path.dirname(file), spec));
      if (local) edge(local, file, spec);
      if (local && SOURCE_EXT.has(path.extname(local))) rootFiles.add(local);
      if (local && SOURCE_EXT.has(path.extname(local)) && !visited.has(local)) queue.push(local);
    }
    // A script started by URL (a worker, a worklet) runs from its own top level.
    const startedByUrl = new Set([...(imports.urlPackageSpecifiers ?? []), ...(imports.workers ?? [])]);

    for (const spec of imports.statics) {
      if (isBuiltin(spec)) continue; // native leaf — cannot load an npm package
      // Data/asset leaf. Checked BEFORE resolution: a bundler resolves these
      // through rules this walk does not implement, and a miss must not be read
      // as "a load we could not see" when the specifier cannot load code at all.
      if (isNonCodeSpecifier(spec)) {
        // A bare `x/package.json` still means the package was reached — recording
        // it only makes the proof more conservative (one fewer package prunable).
        if (!spec.startsWith('.')) loadedPackages.add(parseSpec(spec).pkg);
        continue;
      }
      if (spec.startsWith('.')) {
        // Relative import (works from any file, app or dep).
        const resolved = await resolveWithExtensions(path.resolve(path.dirname(file), spec));
        if (resolved) {
          edge(resolved, file, spec);
          if (startedByUrl.has(spec) && SOURCE_EXT.has(path.extname(resolved))) rootFiles.add(resolved);
          if (SOURCE_EXT.has(path.extname(resolved)) && !visited.has(resolved)) queue.push(resolved);
        } else {
          bounded = false;
          unresolved.push(`${spec} (from ${file})`);
        }
        continue;
      }
      // A bare specifier: first the app's own aliases (a LOCAL file, or another
      // request), then node_modules. Both are followed when both resolve — which one
      // wins depends on the tool, and following both only adds edges.
      const aliased = await aliasTargets(spec, !inNodeModules(file));
      // A package-private `#name` (the manifest's `imports` map) has one target per
      // CONDITION, and Node's resolver below follows only Node's. A browser build
      // takes another (`swagger-ui-react`: `browser` → a build that imports 29
      // packages, `node` → a self-contained bundle), so every branch is followed.
      if (spec.startsWith('#')) {
        const ownDir = packageDirOf(file, projectRoot);
        for (const leaf of await importsMapTargets(ownDir, spec)) {
          if (leaf.startsWith('.')) {
            const local = await resolveWithExtensions(path.resolve(ownDir, leaf));
            if (local) aliased.files.push(local);
          } else if (!isBuiltin(leaf)) aliased.bare.push(leaf);
        }
      }
      for (const local of aliased.files) {
        edge(local, file, spec);
        mapEdge(file, spec, local);
        if (SOURCE_EXT.has(path.extname(local)) && !visited.has(local)) queue.push(local);
      }
      for (const request of [spec, ...aliased.bare]) {
        const {
          pkg, files, unresolved: miss, installed, expected, workspaceFallback, workspaceMember, serverOnly,
        } = await resolveBare(request, file, projectRoot, workspaceRoot);
        if (workspaceFallback) workspaceSourcePackages.add(pkg);
        // Not installed (in an INSTALLED tree) → a bare `require('X')` throws at
        // runtime and loads nothing: a safe leaf, NOT a load ambiguity (covers
        // optional peers like `encoding` and platform entries like `react-native`
        // pulled in by a web dep). Only when node_modules is present — otherwise
        // "missing" is uninformative and we stay conservative below.
        if (miss && !installed && nodeModulesPresent) {
          if (request === spec && aliased.files.length === 0 && (!bundlerAliases.complete || !file.startsWith(projectRoot + path.sep))) {
            let specs = unplacedSpecs.get(file);
            if (!specs) unplacedSpecs.set(file, (specs = new Set()));
            specs.add(spec);
          }
          continue;
        }
        loadedPackages.add(pkg);
        // An alias already placed this request on a local file: the package path
        // it also spells is not where the build looks, so its absence hides nothing.
        if (miss && request === spec && aliased.files.length > 0) continue;
        if (miss) {
          bounded = false;
          unresolved.push(`${spec} (from ${file})`);
          const prev = unresolvedByPkg.get(pkg);
          if (prev) prev.count++;
          else unresolvedByPkg.set(pkg, { count: 1, ...(expected ? { expected } : {}), ...(workspaceMember ? { workspaceMember } : {}) });
          continue;
        }
        // Node's resolver makes one of these on its own; it makes none of them for
        // an aliased request or an unbuilt member, and one of several for a package
        // whose entry depends on a condition.
        const beyondNode = request !== spec || workspaceFallback === true || files.length > 1;
        // A build only the `react-server` condition selects stays in the closure;
        // the call graph gets it only where the app's build can select it.
        const unselectable = serverOnly && !(await rscPossible()) ? new Set(serverOnly) : undefined;
        for (const f of files) {
          edge(f, file, spec);
          if (unselectable?.has(f)) serverBuildsSkipped.add(f);
          else if (beyondNode) mapEdge(file, spec, f);
          if (startedByUrl.has(spec) && SOURCE_EXT.has(path.extname(f))) rootFiles.add(f);
          if (!visited.has(f)) queue.push(f);
        }
      }
    }
  }

  // Surfaced, never silent: an installed package whose entry point is missing is
  // almost always a workspace that was never built, and it is the difference
  // between an analysis of the app and an analysis of most of the app.
  if (unresolvedByPkg.size > 0) {
    const top = [...unresolvedByPkg.entries()]
      .sort((a, b) => b[1].count - a[1].count)
      .slice(0, 3)
      .map(([pkg, v]) => `${pkg} (${v.count}${v.expected ? `, expected ${v.expected}` : ''})`);
    const bareCount = [...unresolvedByPkg.values()].reduce((n, v) => n + v.count, 0);
    const members = [...unresolvedByPkg.values()].filter((v) => v.workspaceMember).length;
    const thirdParty = unresolvedByPkg.size - members;
    logger.warn(
      `load closure: ${bareCount} import(s) across ${unresolvedByPkg.size} ` +
        `${nodeModulesPresent ? 'INSTALLED ' : ''}package(s) resolved to nothing — ${top.join(', ')}` +
        (unresolvedByPkg.size > 3 ? `, +${unresolvedByPkg.size - 3} more` : '') +
        '.' +
        (!nodeModulesPresent
          ? ' There is no node_modules to resolve them in — install the dependencies.'
          : '') +
        (nodeModulesPresent && members > 0
          ? ` ${members} of them ${members === 1 ? 'is a workspace member' : 'are workspace members'} with no build ` +
            'output and no source file standing in for the missing entry — build the workspace.'
          : '') +
        (nodeModulesPresent && thirdParty > 0
          ? ` ${thirdParty} ${thirdParty === 1 ? 'is a published package that does' : 'are published packages that do'} ` +
            'not contain the file the import names (a native binding, a path from another version, ' +
            'or one only a bundler alias provides).'
          : '') +
        ' The closure is treated as unbounded, so no package is proven never-loaded.',
    );
  }

  if (workspaceSourcePackages.size > 0) {
    logger.info(
      `load closure: ${workspaceSourcePackages.size} workspace package(s) had no build output ` +
        `and were resolved from their SOURCES instead — ${[...workspaceSourcePackages].slice(0, 5).join(', ')}` +
        (workspaceSourcePackages.size > 5 ? `, +${workspaceSourcePackages.size - 5} more` : '') +
        '. Build the workspace for an analysis of the code that actually ships.',
    );
  }
  logger.debug(
    `Load closure: ${visited.size} files, ${loadedPackages.size} packages, ` +
      `bounded=${bounded}` +
      (bounded ? '' : ` (${externalDynamicSites} dynamic-external, ${unresolved.length} unresolved)`),
  );
  // The framework's own runtime is loaded by the server even though no app file
  // imports it — never prove IT not-reachable (see frameworkRuntimePackages).
  const frameworkRuntimeWhy = await frameworkRuntimePackages(projectRoot);
  for (const [pkg, src] of copiedPackages)
    if (!frameworkRuntimeWhy.has(pkg))
      frameworkRuntimeWhy.set(pkg, src.includes('served directory') ? `${src} is served to the page` : `the build copies ${src} into its output, where the page can fetch it`);
  if (externalUrlLoads.length > 0) {
    const hosts = [...new Set(externalUrlLoads.map((u) => u.url.replace(/^(?:https?:)?\/\//i, '').split('/')[0]!))];
    logger.warn(
      `load closure: ${externalUrlLoads.length} run-time loader(s) fetch code from an external URL (${hosts.slice(0, 4).join(', ')}` +
        `${hosts.length > 4 ? `, +${hosts.length - 4} more` : ''}) — first in ${path.relative(projectRoot, externalUrlLoads[0]!.file)}. ` +
        'That code is outside the lockfile and is not analysed; no verdict of this run covers it.',
    );
  }
  if (runtimeLoaderFiles.length > 0) {
    logger.info(
      `load closure: ${runtimeLoaderFiles.length} file(s) start a script by URL at run time (a worker, importScripts) and do not widen the closure — ` +
        `in a browser-only app such a URL is a bundle chunk, a file the build copies (${copiedPackages.size} package(s) copied` +
        `${copiedPackages.size > 0 ? `: ${[...copiedPackages.keys()].slice(0, 5).join(', ')}` : ''}), or an external URL. ` +
        `First: ${runtimeLoaderFiles.slice(0, 3).map((f) => path.relative(projectRoot, f)).join(', ')}.`,
    );
  }
  // Option C's force-adds, only when it actually discounted a dynamic load.
  if (bundledDynamicCount > 0 || runtimeLoaderFiles.length > 0) {
    for (const [pkg, why] of bundleNamedPackages) if (!frameworkRuntimeWhy.has(pkg)) frameworkRuntimeWhy.set(pkg, why);
  }
  if (bundledDynamicCount > 0) {
    const mode = await bundledDynamicMode();
    logger.info(
      `load closure: ${bundledDynamicCount} file(s) with a dynamic require/import() do not unbound the closure — the app is a browser bundle ` +
        `(${mode.why}), where such a request reaches only what the bundler built in. ` +
        `First: ${bundledDynamicFiles.slice(0, 3).map((f) => path.relative(projectRoot, f)).join(', ')}.`,
    );
  }
  const notes: string[] = [];
  if (bundledDynamicCount > 0 || runtimeLoaderFiles.length > 0)
    notes.push(
      `This rests on the app running only as a browser bundle (${(await bundledDynamicMode()).why}): ` +
        `${bundledDynamicCount} file(s) with a dynamic require/import() were held to what the bundler builds in, and ` +
        `${runtimeLoaderFiles.length} file(s) with a run-time loader (a worker URL, importScripts, AMD, SystemJS) to the files the app serves ` +
        `(its bundle and ${copiedPackages.size} package(s) the build copies).`,
    );
  if (externalUrlLoads.length > 0)
    notes.push(
      `${externalUrlLoads.length} loader(s) fetch code from an external URL (${[...new Set(externalUrlLoads.map((u) => u.url.replace(/^(?:https?:)?\/\//i, '').split('/')[0]!))].slice(0, 3).join(', ')}), ` +
        'which is outside the lockfile and not analysed.',
    );
  const boundedNote = bounded && notes.length > 0 ? notes.join(' ') : undefined;
  const frameworkRuntime = new Set(frameworkRuntimeWhy.keys());
  for (const fp of frameworkRuntime) loadedPackages.add(fp);
  if (frameworkRuntime.size > 0) {
    logger.debug(`Load closure: force-loaded by the framework/build runtime — ${[...frameworkRuntime].join(', ')}`);
  }

  return {
    bounded,
    loadedPackages,
    unresolved,
    externalDynamicSites,
    dynamicLoadBlockers,
    unresolvedPackages: [...unresolvedByPkg.entries()]
      .map(([pkg, v]) => ({ pkg, count: v.count, ...(v.expected ? { expected: v.expected } : {}) }))
      .sort((a, b) => b.count - a.count),
    filesWalked: visited.size,
    frameworkRuntime,
    frameworkRuntimeWhy: Object.fromEntries(frameworkRuntimeWhy),
    ...(!bounded && bundleRuleOff && opts.platform === 'web' ? { bundleRuleOff } : {}),
    ...(boundedNote ? { boundedNote } : {}),
    ...(copiedPackages.size > 0 ? { copiedPackages: Object.fromEntries(copiedPackages) } : {}),
    ...(externalUrlLoads.length > 0 ? { externalUrlLoads } : {}),
    ...(bundledDynamicCount > 0
      ? { bundledDynamic: { count: bundledDynamicCount, files: bundledDynamicFiles, why: (await bundledDynamicMode()).why } }
      : {}),
    ...(collector ? { apiUsage: collector.toIndex() } : {}),
    alignment: (() => {
      const plain = (m: Map<string, Map<string, Set<string>>>): Record<string, Record<string, string[]>> =>
        Object.fromEntries([...m].map(([k, by]) => [k, Object.fromEntries([...by].map(([spec, t]) => [spec, [...t].sort()]))]));
      const app = (f: string): boolean => !inNodeModules(f);
      const packageRoots = [...rootFiles].filter((f) => !app(f));
      const keepPackageRoots = packageRoots.length <= MAX_PACKAGE_ROOTS;
      if (!keepPackageRoots)
        logger.warn(
          `load closure: ${packageRoots.length} copied or served file(s) inside node_modules are not handed to the call graph (more than ${MAX_PACKAGE_ROOTS}) — ` +
            'the packages they import are still counted as loaded, but their own code is not analysed for reachability.',
        );
      return {
        imports: plain(mappedImports),
        sites: plain(mappedSites),
        files: [...walkedFiles].filter(app).sort(),
        roots: [...rootFiles].filter((f) => app(f) || keepPackageRoots).sort(),
        ...(keepPackageRoots ? {} : { rootsDropped: packageRoots.length }),
        ...(serverBuildsSkipped.size > 0 ? { serverBuildsSkipped: serverBuildsSkipped.size } : {}),
        ...(heldWrappers.some((w) => !w.walked)
          ? {
              wrappers: heldWrappers
                .filter((w) => !w.walked)
                .map((w) => ({ file: w.file, name: w.name, importers: Object.fromEntries([...(importEdges.get(w.file) ?? [])].map(([f, specs]) => [f, [...specs]])) })),
            }
          : {}),
      };
    })(),
  };
}
