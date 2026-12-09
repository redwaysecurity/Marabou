import { promises as fs } from 'node:fs';
import { builtinModules, createRequire } from 'node:module';
import path from 'node:path';
import { logger } from '../../util/logger.js';
import { canonicalPath, canonicalPaths } from '../../util/paths.js';
import { resolveWithExtensions, SOURCE_EXT } from '../entrypoints/resolve.js';
import { findWorkspaceRoot, resolveWorkspaceSourceEntry } from '../entrypoints/workspace-source.js';
import { extractImports } from './import-extract.js';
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
}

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

/** Resolve export targets for a subpath key (`.` or `./sub`), incl. `*` patterns. */
function exportsTargets(exports: unknown, key: string): string[] {
  if (!exports || typeof exports !== 'object') {
    return typeof exports === 'string' && key === '.' ? [exports] : [];
  }
  const map = exports as Record<string, unknown>;
  const keys = Object.keys(map);
  const isSubpathMap = keys.some((k) => k.startsWith('.'));
  const out: string[] = [];
  if (!isSubpathMap) {
    // Top-level conditions object == the `.` entry.
    if (key === '.') collectExportLeaves(map, out);
    return out;
  }
  if (map[key] !== undefined) collectExportLeaves(map[key], out);
  for (const k of keys) {
    if (!k.includes('*')) continue;
    const re = new RegExp('^' + k.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace('\\*', '(.*)') + '$');
    const m = re.exec(key);
    if (!m) continue;
    const leaves: string[] = [];
    collectExportLeaves(map[k], leaves);
    for (const leaf of leaves) out.push(leaf.replace('*', m[1] ?? ''));
  }
  return out;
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
}> {
  const { pkg, subpath } = parseSpec(spec);
  const files = new Set<string>();

  // 1) Node's own resolver (honors exports/main/index with Node conditions).
  try {
    const resolved = createRequire(fromFile).resolve(spec);
    if (resolved.includes(NODE_MODULES) && SOURCE_EXT.has(path.extname(resolved)) && !isDeclarationFile(resolved))
      files.add(resolved);
  } catch {
    // fall through to the hand-rolled resolver (RN-only export conditions, TS, …)
  }

  // 2) Hand-rolled: the react-native/module/main fields, exports leaves, TS &
  //    platform variants — the union Metro might pick. Adds edges Node misses.
  const pkgDir = await findPackageDir(pkg, fromFile, projectRoot, workspaceRoot);
  let firstBase: string | undefined;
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
        for (const t of exportsTargets(exportsField, './' + subpath)) {
          bases.push(path.join(pkgDir, t));
          declaredEntries.push(t);
        }
      } else {
        // Every entry field a bundler (Metro/webpack/Node) might pick — the union
        // is over-approximation-safe for load membership. `browser` may also be an
        // object map (subpath rewrites); only its string (main-entry) form is used.
        for (const field of [pj['react-native'], pj.browser, pj.module, pj.main]) {
          if (typeof field === 'string') {
            bases.push(path.join(pkgDir, field));
            declaredEntries.push(field);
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
    else bases.push(path.join(pkgDir, 'index'));
    firstBase = bases[0];
    for (const base of bases) {
      const hit = await resolveWithExtensions(base);
      if (hit && SOURCE_EXT.has(path.extname(hit)) && !isDeclarationFile(hit)) files.add(hit);
    }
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
  if (files.size === 0 && pkgDir) {
    const sources = await resolveWorkspaceSourceEntry({
      pkgDir,
      subpath,
      workspaceRoot,
      declaredEntries: declaredEntries,
    });
    for (const f of sources) {
      if (SOURCE_EXT.has(path.extname(f)) && !isDeclarationFile(f)) files.add(f);
    }
    workspaceFallback = files.size > 0;
  }

  // `installed` distinguishes "package present but entry unresolvable" (a real gap
  // → unbinds) from "package not installed" (a bare require that throws at runtime
  // → loads nothing → a safe leaf, does NOT unbind).
  const installed = pkgDir !== undefined || files.size > 0;
  return {
    pkg,
    files: [...files],
    unresolved: files.size === 0,
    installed,
    ...(workspaceFallback ? { workspaceFallback } : {}),
    // Only meaningful for the installed-but-unresolvable case: the first entry
    // the manifest named. `dist/index.js` absent from an installed package is a
    // workspace that was never built, which is one command away from fixed.
    ...(files.size === 0 && installed && firstBase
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
const BABEL_JS_CONFIGS = ['babel.config.js', 'babel.config.cjs', 'babel.config.mjs', '.babelrc.js', '.babelrc.cjs', '.babelrc.mjs'];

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
 * JavaScript config is scanned textually, never executed, erring towards
 * adding (adding only withholds a `not-reachable`). Only a config that enables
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
    if (text !== undefined) out.push(...injectedFromBabelText(text, name));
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

/** A JavaScript Babel config is not executed: a textual scan, erring towards adding. */
function injectedFromBabelText(text: string, source: string): InjectedRuntime[] {
  const out: InjectedRuntime[] = [];
  if (/transform-runtime/.test(text) && !/helpers\s*:\s*false/.test(text)) {
    const corejs = /corejs\s*:\s*(?:\{[^}]*version\s*:\s*)?['"]?([23])/.exec(text);
    const pkg = runtimeHelpersPackage(corejs?.[1]);
    out.push({ pkg, why: `${source} mentions @babel/plugin-transform-runtime (scanned as text, not executed), which rewrites Babel's helpers into imports of ${pkg} in the compiled output` });
  }
  const m = /useBuiltIns\s*:\s*['"](usage|entry)['"]/.exec(text);
  if (m) {
    for (const pkg of ['core-js', 'regenerator-runtime']) {
      out.push({ pkg, why: `${source} sets useBuiltIns: "${m[1]}" (scanned as text, not executed), which injects ${pkg} imports into the compiled output` });
    }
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
  opts: { apiProbe?: ApiProbe } = {},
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
  const unresolvedByPkg = new Map<string, { count: number; expected?: string }>();
  let externalDynamicSites = 0;
  let bounded = true;

  const visited = new Set<string>();
  const queue: string[] = await canonicalPaths(appSourceFiles);
  // Package dirs already fully walked because of a local dynamic require.
  const expandedDirs = new Set<string>();

  // Index cursor instead of shift() — same FIFO order, O(1) dequeue.
  let head = 0;
  while (head < queue.length) {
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
    if (imports.hasExternalDynamic) {
      if (dynamicLoadBlockers.length < MAX_RECORDED_BLOCKERS) dynamicLoadBlockers.push(file);
      externalDynamicSites++;
      bounded = false; // a dynamic external require could load anything — unbounded
    }
    if (imports.hasLocalDynamic) {
      // The file loads an unknown LOCAL file; to stay complete, walk its whole
      // package dir (bounded — local requires can't pull an external package).
      const dir = packageDirOf(file, projectRoot);
      if (!expandedDirs.has(dir)) {
        expandedDirs.add(dir);
        for (const f of await listPackageSourceFiles(dir)) if (!visited.has(f)) queue.push(f);
      }
    }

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
          if (SOURCE_EXT.has(path.extname(resolved)) && !visited.has(resolved)) queue.push(resolved);
        } else {
          bounded = false;
          unresolved.push(`${spec} (from ${file})`);
        }
        continue;
      }
      // Bare specifier → a node_modules package.
      const {
        pkg, files, unresolved: miss, installed, expected, workspaceFallback,
      } = await resolveBare(spec, file, projectRoot, workspaceRoot);
      if (workspaceFallback) workspaceSourcePackages.add(pkg);
      // Not installed (in an INSTALLED tree) → a bare `require('X')` throws at
      // runtime and loads nothing: a safe leaf, NOT a load ambiguity (covers
      // optional peers like `encoding` and platform entries like `react-native`
      // pulled in by a web dep). Only when node_modules is present — otherwise
      // "missing" is uninformative and we stay conservative below.
      if (miss && !installed && nodeModulesPresent) continue;
      loadedPackages.add(pkg);
      if (miss) {
        bounded = false;
        unresolved.push(`${spec} (from ${file})`);
        const prev = unresolvedByPkg.get(pkg);
        if (prev) prev.count++;
        else unresolvedByPkg.set(pkg, { count: 1, ...(expected ? { expected } : {}) });
        continue;
      }
      for (const f of files) if (!visited.has(f)) queue.push(f);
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
    logger.warn(
      `load closure: ${unresolved.length} import(s) across ${unresolvedByPkg.size} INSTALLED ` +
        `package(s) resolved to nothing — ${top.join(', ')}` +
        (unresolvedByPkg.size > 3 ? `, +${unresolvedByPkg.size - 3} more` : '') +
        '. An installed package whose entry point is missing is usually a monorepo ' +
        'workspace that was never built — but the source fallback found nothing to ' +
        'stand in for it either (no src/), so those files are invisible to the analysis.',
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
    ...(collector ? { apiUsage: collector.toIndex() } : {}),
  };
}
