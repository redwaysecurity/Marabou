import { promises as fs } from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { parse as parseBabel } from '@babel/parser';
import { extractImports, traverse } from '../analysis/import-extract.js';
import { canonicalPath, canonicalPaths } from '../../util/paths.js';
// Cycle-safe: `workspace-source.ts` imports `resolveWithExtensions` from HERE, and
// both sides only touch each other from inside functions (hoisted declarations), so
// neither module observes a half-initialized binding at evaluation time.
import { findWorkspaceRoot, isWorkspacePackageDir, resolveWorkspaceSourceEntry } from './workspace-source.js';

/**
 * Compute the closure of the app's OWN source files reachable from the entry
 * file(s) — following BOTH relative imports AND the project's path aliases
 * (`babel-plugin-module-resolver` `root`/`alias`, and tsconfig `baseUrl`/`paths`).
 *
 * Why: Jelly's module resolution depends on the importing file's kind — from a
 * `.js` file it only tries `.js`/`.json`, NOT `.ts`/`.tsx`. The universal RN /
 * Expo pattern is a JS bootstrap (`index.js`) importing a TS app
 * (`import App from './src/App'` → `App.tsx`), which Jelly stops at. So we
 * resolve the local module graph ourselves (TS-aware) and hand every app source
 * file to Jelly as an analysis entry — guaranteeing the app's code is analyzed.
 *
 * Real-world RN apps almost always alias local imports so they read like package
 * imports (`import { x } from 'utils'` → `./src/utils`). Without honoring those
 * aliases the closure stops at the entry file and the whole app looks
 * "not loaded". We load the project's alias config so bare specifiers that
 * resolve to a LOCAL file are followed; specifiers that resolve to node_modules
 * are left for Jelly. The returned set is used for Jelly ANALYSIS only; the
 * reachability BFS still roots at the detected entry points.
 */
export const SOURCE_EXT = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.mts', '.cts']);

/** Extension candidates, in resolution priority order (TS before JS). */
const RESOLVE_EXT = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts', '.json'];
/** React Native platform-variant suffixes (foo.native.tsx, foo.ios.ts, …). */
const PLATFORM_SUFFIX = ['', '.native', '.ios', '.android'];

/**
 * TypeScript ESM: the specifier carries a JS extension, the file on disk is TS.
 *
 * Under `moduleResolution: node16`/`nodenext` a relative import MUST be written
 * with the emitted extension — `import { x } from './util.js'` where the source
 * is `util.ts`. Without this rewrite the resolver probes `util.js.ts`, finds
 * nothing, and reports the import unresolved, which in the load closure sets
 * `bounded = false` and abandons the not-reachable proof wholesale, and in the
 * app closure simply stops the walk.
 *
 * Measured before the fix: a TS-ESM project's app closure collapsed to the entry
 * file alone (1 of 93 files on Marabou's own source, which uses this idiom
 * throughout), and one real application contributed 163 unresolved imports of
 * exactly this shape. Same rewrite table TypeScript itself applies.
 */
const TS_ESM_REWRITE: ReadonlyMap<string, readonly string[]> = new Map([
  ['.js', ['.ts', '.tsx']],
  ['.jsx', ['.tsx']],
  ['.mjs', ['.mts']],
  ['.cjs', ['.cts']],
]);

async function isFile(p: string): Promise<boolean> {
  try {
    return (await fs.stat(p)).isFile();
  } catch {
    return false;
  }
}

/** Resolve an absolute base path to a concrete file, TS/platform/index-aware. */
export async function resolveWithExtensions(base: string): Promise<string | undefined> {
  if (path.extname(base) && (await isFile(base))) return base;
  // TS ESM (`./util.js` -> `util.ts`). Tried before the append-an-extension probes
  // below, which can only ever produce `util.js.ts`. Platform variants still apply:
  // an RN project may ship `util.native.ts` behind the same specifier.
  const ext = path.extname(base);
  const rewrites = TS_ESM_REWRITE.get(ext);
  if (rewrites) {
    const stem = base.slice(0, -ext.length);
    for (const suffix of PLATFORM_SUFFIX) {
      for (const rewrite of rewrites) {
        const cand = stem + suffix + rewrite;
        if (await isFile(cand)) return cand;
      }
    }
  }
  for (const suffix of PLATFORM_SUFFIX) {
    for (const ext of RESOLVE_EXT) {
      const cand = base + suffix + ext;
      if (await isFile(cand)) return cand;
    }
  }
  for (const ext of RESOLVE_EXT) {
    const cand = path.join(base, `index${ext}`);
    if (await isFile(cand)) return cand;
  }
  return undefined;
}

/** Resolve a relative specifier from `fromFile` to an absolute file. */
export async function resolveRelative(fromFile: string, spec: string): Promise<string | undefined> {
  return resolveWithExtensions(path.resolve(path.dirname(fromFile), spec));
}

/**
 * Resolve a BARE specifier (`@acme/ui`, `@acme/ui/button`) the way Node would from
 * `fromFile` — `main`/`exports`, symlinked workspace members included. Undefined
 * when the package is not installed. The framework scan uses it to follow
 * `import('@acme/ui')` into a micro-frontend package; it never reaches past what
 * `require.resolve` would load.
 */
export async function resolveBareSpecifier(
  fromFile: string,
  spec: string,
): Promise<string | undefined> {
  return (await resolvePackageFile(fromFile, spec))?.file;
}

/**
 * Extract all static import/require specifiers (relative AND bare; aliases
 * resolved later). Babel-based via the shared {@link extractImports}: skips
 * type-only imports (erased at runtime, so never part of the loaded graph) and
 * never matches inside comments/strings. Literal dynamic `import('x')`/
 * `require('x')` are included; non-literal dynamic loads are left to Jelly.
 */
function importSpecifiers(content: string): string[] {
  return [...new Set(extractImports(content).statics)];
}

// --- Path-alias config (babel-plugin-module-resolver + tsconfig paths/baseUrl) ---

interface AliasRule {
  /** Prefix a specifier must start with (`''` for the `*` wildcard). */
  prefix: string;
  /** Wildcard rule (`*`/`@x/*`) vs an exact-name alias. */
  wildcard: boolean;
  /** Absolute target base(s); a `*` in a target is replaced by the matched rest. */
  targets: string[];
}

export interface AliasConfig {
  /** Dirs a bare specifier is tried against (babel `root`, tsconfig `baseUrl`). */
  roots: string[];
  rules: AliasRule[];
}

/** Split an alias key into (prefix, wildcard). `'*'`→`''`, `'@x/*'`→`'@x/'`. */
function aliasKey(key: string): { prefix: string; wildcard: boolean } {
  if (key === '*') return { prefix: '', wildcard: true };
  if (key.endsWith('/*')) return { prefix: key.slice(0, -1), wildcard: true };
  return { prefix: key, wildcard: false };
}

/** Comment/trailing-comma-tolerant JSON parse (tsconfig is JSONC). */
function parseJsonc(text: string): unknown {
  let out = '';
  let inStr = false;
  let strCh = '';
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    const n = text[i + 1];
    if (inStr) {
      out += c;
      if (c === '\\') {
        out += n ?? '';
        i++;
        continue;
      }
      if (c === strCh) inStr = false;
      continue;
    }
    if (c === '"' || c === "'") {
      inStr = true;
      strCh = c;
      out += c;
      continue;
    }
    if (c === '/' && n === '/') {
      while (i < text.length && text[i] !== '\n') i++;
      continue;
    }
    if (c === '/' && n === '*') {
      i += 2;
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) i++;
      i++;
      continue;
    }
    out += c;
  }
  return JSON.parse(out.replace(/,(\s*[}\]])/g, '$1'));
}

async function readJsonc(file: string): Promise<any | undefined> {
  try {
    return parseJsonc(await fs.readFile(file, 'utf8'));
  } catch {
    return undefined;
  }
}

/** Candidate files a tsconfig `extends` value can resolve to (relative or package). */
function extendsCandidates(fromDir: string, ext: string): string[] {
  if (ext.startsWith('.')) {
    const base = path.resolve(fromDir, ext);
    return /\.json$/.test(ext) ? [base] : [base + '.json', base];
  }
  // A package reference: `@scope/pkg`, `@scope/pkg/base.json`, `shared-tsconfig`.
  const nm = path.resolve(fromDir, 'node_modules', ext);
  return /\.json$/.test(ext) ? [nm] : [nm + '.json', path.join(nm, 'tsconfig.json'), nm];
}

/**
 * The parsed tsconfig at `file` followed by every config its `extends` chain
 * reaches (a string or, since TS 5, an array). Best-effort: a missing or
 * unparseable link is skipped.
 */
export async function tsconfigChain(file: string, seen = new Set<string>()): Promise<{ file: string; config: any }[]> {
  const abs = path.resolve(file);
  if (seen.has(abs)) return [];
  seen.add(abs);
  const config = await readJsonc(abs);
  if (!config) return [];
  const out = [{ file: abs, config }];
  const parents = typeof config.extends === 'string' ? [config.extends] : Array.isArray(config.extends) ? config.extends : [];
  for (const ext of parents) {
    if (typeof ext !== 'string') continue;
    for (const cand of extendsCandidates(path.dirname(abs), ext)) {
      if (await isFile(cand)) {
        out.push(...(await tsconfigChain(cand, seen)));
        break;
      }
    }
  }
  return out;
}

interface TsAlias {
  baseUrl?: string;
  roots: string[];
  rules: AliasRule[];
}

/** Read a tsconfig/jsconfig, following the `extends` chain (child overrides parent).
 *  `baseUrl` resolves relative to the file that DECLARES it; `paths` targets relative
 *  to that baseUrl. Best-effort — a missing/unparseable link is skipped. */
async function loadTsconfigChain(file: string, seen = new Set<string>()): Promise<TsAlias> {
  const abs = path.resolve(file);
  if (seen.has(abs)) return { roots: [], rules: [] };
  seen.add(abs);
  const cfg = await readJsonc(abs);
  if (!cfg) return { roots: [], rules: [] };

  let inherited: TsAlias = { roots: [], rules: [] };
  if (typeof cfg.extends === 'string') {
    for (const cand of extendsCandidates(path.dirname(abs), cfg.extends)) {
      if (await isFile(cand)) {
        inherited = await loadTsconfigChain(cand, seen);
        break;
      }
    }
  }

  const co = cfg.compilerOptions ?? {};
  const cfgDir = path.dirname(abs);
  const baseUrl = typeof co.baseUrl === 'string' ? path.resolve(cfgDir, co.baseUrl) : inherited.baseUrl;
  const roots = baseUrl ? [baseUrl] : inherited.roots;
  let rules = inherited.rules;
  if (co.paths && typeof co.paths === 'object') {
    const pathsBase = baseUrl ?? cfgDir; // TS: paths are relative to baseUrl (or the config dir)
    rules = Object.entries(co.paths as Record<string, unknown>)
      .filter(([, v]) => Array.isArray(v))
      .map(([key, values]) => {
        const { prefix, wildcard } = aliasKey(key);
        return { prefix, wildcard, targets: (values as string[]).map((v) => path.resolve(pathsBase, v)) };
      });
  }
  return { baseUrl, roots, rules };
}

/** tsconfig/jsconfig `baseUrl` + `paths` → alias rules (follows `extends`). */
async function loadTsconfigAliases(projectPath: string): Promise<Partial<AliasConfig>> {
  for (const name of ['tsconfig.json', 'jsconfig.json']) {
    const file = path.join(projectPath, name);
    if (!(await isFile(file))) continue;
    const { roots, rules } = await loadTsconfigChain(file);
    return { roots, rules };
  }
  return {};
}

/** babel-plugin-module-resolver `root`/`alias` → alias rules. Statically parsed. */
async function loadBabelAliases(projectPath: string): Promise<Partial<AliasConfig>> {
  for (const name of ['babel.config.js', '.babelrc.js', '.babelrc']) {
    try {
      const raw = await fs.readFile(path.join(projectPath, name), 'utf8');
      const ast = parseBabel(raw, { sourceType: 'unambiguous', plugins: ['typescript'] });
      let opts: any;
      traverse(ast, {
        ArrayExpression(p: any) {
          const els = p.node.elements;
          if (
            els[0]?.type === 'StringLiteral' &&
            els[0].value === 'module-resolver' &&
            els[1]?.type === 'ObjectExpression'
          )
            opts = els[1];
        },
      });
      if (!opts) continue;
      const roots: string[] = [];
      const rules: AliasRule[] = [];
      const strOf = (n: any): string | undefined => (n?.type === 'StringLiteral' ? n.value : undefined);
      for (const prop of opts.properties) {
        if (prop.type !== 'ObjectProperty' || prop.key?.type !== 'Identifier') continue;
        if (prop.key.name === 'root' && prop.value.type === 'ArrayExpression') {
          for (const el of prop.value.elements) {
            const s = strOf(el);
            if (s) roots.push(path.resolve(projectPath, s));
          }
        } else if (prop.key.name === 'alias' && prop.value.type === 'ObjectExpression') {
          for (const a of prop.value.properties) {
            if (a.type !== 'ObjectProperty') continue;
            const key = a.key?.type === 'StringLiteral' ? a.key.value : a.key?.type === 'Identifier' ? a.key.name : undefined;
            if (!key) continue;
            const vals: string[] =
              a.value.type === 'StringLiteral'
                ? [a.value.value]
                : a.value.type === 'ArrayExpression'
                  ? a.value.elements.map(strOf).filter((v: unknown): v is string => typeof v === 'string')
                  : [];
            if (!vals.length) continue;
            const { prefix, wildcard } = aliasKey(key);
            rules.push({ prefix, wildcard, targets: vals.map((v) => path.resolve(projectPath, v)) });
          }
        }
      }
      return { roots, rules };
    } catch {
      // try the next config name
    }
  }
  return {};
}

export async function loadAliasConfig(projectPath: string): Promise<AliasConfig> {
  const [ts, babel] = await Promise.all([loadTsconfigAliases(projectPath), loadBabelAliases(projectPath)]);
  return {
    roots: [...(babel.roots ?? []), ...(ts.roots ?? [])],
    rules: [...(babel.rules ?? []), ...(ts.rules ?? [])],
  };
}

/** Resolve a bare (aliased) specifier to a LOCAL file, or undefined if it isn't one. */
export async function resolveAlias(spec: string, cfg: AliasConfig): Promise<string | undefined> {
  const candidates: string[] = [];
  for (const rule of cfg.rules) {
    if (rule.wildcard) {
      if (!spec.startsWith(rule.prefix)) continue;
      const rest = spec.slice(rule.prefix.length);
      for (const t of rule.targets) candidates.push(t.includes('*') ? t.replace('*', rest) : path.join(t, rest));
    } else if (spec === rule.prefix) {
      candidates.push(...rule.targets);
    } else if (spec.startsWith(rule.prefix + '/')) {
      // babel-plugin-module-resolver aliases are prefix-based: `@svc` → `@svc/api`.
      const rest = spec.slice(rule.prefix.length + 1);
      for (const t of rule.targets) candidates.push(t.includes('*') ? t.replace('*', rest) : path.join(t, rest));
    }
  }
  for (const r of cfg.roots) candidates.push(path.join(r, spec));
  for (const base of candidates) {
    const hit = await resolveWithExtensions(base);
    if (hit) return hit;
  }
  return undefined;
}

/**
 * BFS the local module graph from `entryFiles`, returning every app source file
 * reachable via relative imports OR project path aliases (including the
 * entries). Absolute paths.
 */
export async function resolveAppModuleClosure(
  entryFiles: string[],
  projectPath: string,
  includePackages: string[] = [],
): Promise<string[]> {
  // Canonical (symlink-free) root and entries: `require.resolve` answers in real
  // paths, and the "stay in the project" guard below compares against `root` —
  // behind a symlink the two never match and the closure stops at the entry file.
  const root = await canonicalPath(projectPath);
  const nodeModulesFrag = `${path.sep}node_modules${path.sep}`;
  const aliasCfg = await loadAliasConfig(root);
  const included = packageMatcher(includePackages);
  // Only needed for the included-package descent, and only to bound the unbuilt
  // workspace fallback. Computed once (it is a walk up the filesystem) and skipped
  // entirely when no package descent was requested, so the default path is untouched.
  const workspaceRoot = await findWorkspaceRoot(root);
  // A WORKSPACE MEMBER is the app's own code: it is written in this repository,
  // linked (not installed) into node_modules, and versioned with the app. It is
  // followed without being named — `--app-packages` stays for private packages
  // that are INSTALLED (a micro-frontend's published `@acme/*`). The test is the
  // link's REAL path: inside the workspace root and under no `node_modules`.
  const memberCache = new Map<string, boolean>();
  const isMember = async (pkg: string, fromFile: string): Promise<boolean> => {
    if (!pkg || pkg.startsWith('.') || pkg.startsWith('/')) return false;
    const hit = memberCache.get(pkg);
    if (hit !== undefined) return hit;
    const dir = await findLinkedPackageDir(pkg, fromFile);
    const yes = dir !== undefined && (await isWorkspacePackageDir(dir, workspaceRoot));
    memberCache.set(pkg, yes);
    return yes;
  };
  /**
   * Directories OUTSIDE the project that the closure is allowed into: the real
   * location of an included package that turned out to be a workspace member.
   *
   * A monorepo links its own packages by symlink, and Node resolves symlinks — so
   * `require.resolve('@acme/ui')` from `apps/web` answers `<repo>/packages/ui/…`,
   * outside the project. The plain "stay in project" guard dropped it, which meant
   * `--app-packages` silently did nothing for the very layout it exists for. These
   * roots are added ONLY for packages the caller explicitly named, and only for
   * their own directory — never the workspace at large.
   */
  const extraRoots = new Set<string>();
  const insideExtraRoot = (abs: string): boolean => {
    for (const r of extraRoots) if (abs === r || abs.startsWith(r + path.sep)) return true;
    return false;
  };
  /** Is this file inside one of the packages we were told to descend into? */
  const insideIncluded = (abs: string): boolean => {
    const pkg = packageOfPath(abs, nodeModulesFrag);
    return pkg !== undefined && included(pkg);
  };
  const visited = new Set<string>();
  const queue = await canonicalPaths(entryFiles);

  // Index cursor instead of shift() — same FIFO order, O(1) dequeue.
  let head = 0;
  while (head < queue.length) {
    const file = queue[head++]!;
    if (visited.has(file)) continue;
    visited.add(file);
    if (!SOURCE_EXT.has(path.extname(file))) continue; // don't parse .json etc.

    const content = await fs.readFile(file, 'utf8').catch(() => '');
    for (const spec of importSpecifiers(content)) {
      let resolved = spec.startsWith('.')
        ? await resolveRelative(file, spec)
        : await resolveAlias(spec, aliasCfg); // bare specifier: only followed if it maps to a local file
      // An INCLUDED package is followed into node_modules. Apps that ship their UI
      // as private packages (micro-frontends) keep all their code — and therefore
      // all their taint sources and sinks — behind the dependency boundary; without
      // this the closure sees only the shell and the app looks to have no code.
      if (!resolved && (included(packageNameOf(spec)) || (await isMember(packageNameOf(spec), file)))) {
        const hit = await resolvePackageFile(file, spec, workspaceRoot);
        resolved = hit?.file;
        // A workspace member resolves to its real directory outside the project;
        // record it so this descent — and the relative imports inside it — are in
        // scope, without widening the closure for anything else.
        if (hit?.packageDir && !hit.file.startsWith(root + path.sep)) extraRoots.add(hit.packageDir);
      }
      if (!resolved) continue;
      // Stay in the project — or inside a workspace package we were told to descend into.
      if (!resolved.startsWith(root + path.sep) && !insideExtraRoot(resolved)) continue;
      // Deps are Jelly's job — EXCEPT the ones we were asked to analyze, whose own
      // (relative and cross-package) imports we keep following.
      if (resolved.includes(nodeModulesFrag) && !insideIncluded(resolved)) continue;
      // Only source modules enter the closure — never JSON/asset (.json/.svg/.png)
      // imports, which Jelly can't parse and which would flood it with errors.
      if (!SOURCE_EXT.has(path.extname(resolved))) continue;
      if (!visited.has(resolved)) queue.push(resolved);
    }
  }
  return [...visited];
}

/** The package a bare specifier belongs to: `@scope/pkg/sub` → `@scope/pkg`. */
function packageNameOf(spec: string): string {
  if (spec.startsWith('.')) return '';
  const parts = spec.split('/');
  return spec.startsWith('@') ? parts.slice(0, 2).join('/') : (parts[0] ?? '');
}

/**
 * The package a file inside node_modules belongs to (the LAST `node_modules/`
 * segment wins, so a nested dependency is attributed to itself, not to its host).
 * `undefined` for a file that isn't under node_modules at all.
 */
function packageOfPath(abs: string, nodeModulesFrag: string): string | undefined {
  const at = abs.lastIndexOf(nodeModulesFrag);
  if (at < 0) return undefined;
  const rest = abs.slice(at + nodeModulesFrag.length).split(path.sep);
  const first = rest[0];
  if (!first) return undefined;
  return first.startsWith('@') && rest[1] ? `${first}/${rest[1]}` : first;
}

/**
 * Match a package name against the configured patterns. Supports an exact name
 * (`@acme/ui`) and a SCOPE WILDCARD (`@acme/*`) — a micro-frontend typically ships
 * a whole scope, and listing ten packages by hand invites a typo that would silently
 * exclude one. A bare `*` is deliberately NOT supported: that would mean "all of
 * node_modules is app code", which is `--full-mode` wearing a disguise.
 */
export function packageMatcher(patterns: string[]): (pkg: string) => boolean {
  const exact = new Set<string>();
  const scopes: string[] = [];
  for (const raw of patterns) {
    const p = raw.trim();
    if (!p || p === '*') continue;
    if (p.endsWith('/*')) scopes.push(p.slice(0, -2));
    else exact.add(p);
  }
  if (exact.size === 0 && scopes.length === 0) return () => false;
  return (pkg: string) =>
    exact.has(pkg) || scopes.some((s) => pkg.startsWith(`${s}/`));
}

/** Resolve a bare specifier to a real file inside node_modules (honours `main`/
 *  `exports`). Node builtins resolve to a bare name, not a path — filtered out.
 *
 *  Falls back to the package's SOURCES when it is an unbuilt workspace member: a
 *  micro-frontend links its own `@acme/*` packages by symlink, and on a repo where
 *  only the app was built their `dist/` does not exist — so `require.resolve`
 *  throws and the descent `--app-packages` was asked for silently yields nothing.
 *  Strictly gated to workspace members of this project (`workspace-source.ts`). */
async function resolvePackageFile(
  fromFile: string,
  spec: string,
  workspaceRoot?: string,
): Promise<{ file: string; packageDir?: string } | undefined> {
  const { pkg, subpath } = splitPackageSpec(spec);
  const pkgDir = await findLinkedPackageDir(pkg, fromFile);
  const realPkgDir = pkgDir ? await fs.realpath(pkgDir).catch(() => pkgDir) : undefined;
  try {
    const resolved = createRequire(fromFile).resolve(spec);
    if (path.isAbsolute(resolved))
      return { file: resolved, ...(realPkgDir ? { packageDir: realPkgDir } : {}) };
  } catch {
    /* not installed / no resolvable entry — try the workspace fallback below */
  }
  if (!workspaceRoot || !pkgDir) return undefined; // not installed at all — a safe leaf
  const declared = await declaredEntriesOf(pkgDir, subpath);
  const sources = await resolveWorkspaceSourceEntry({ pkgDir, subpath, workspaceRoot, declaredEntries: declared });
  const first = sources[0];
  return first ? { file: first, ...(realPkgDir ? { packageDir: realPkgDir } : {}) } : undefined;
}

/** `@scope/pkg/sub` → `{ pkg: '@scope/pkg', subpath: 'sub' }`. */
function splitPackageSpec(spec: string): { pkg: string; subpath: string } {
  const parts = spec.split('/');
  if (spec.startsWith('@')) return { pkg: parts.slice(0, 2).join('/'), subpath: parts.slice(2).join('/') };
  return { pkg: parts[0]!, subpath: parts.slice(1).join('/') };
}

/** Walk up `node_modules` from `fromFile` for the directory holding `pkg`. */
async function findLinkedPackageDir(pkg: string, fromFile: string): Promise<string | undefined> {
  let dir = path.dirname(path.resolve(fromFile));
  for (;;) {
    const cand = path.join(dir, 'node_modules', pkg);
    try {
      if ((await fs.stat(cand)).isDirectory()) return cand;
    } catch {
      /* keep walking up */
    }
    const up = path.dirname(dir);
    if (up === dir) return undefined;
    dir = up;
  }
}

/** The entry paths a package manifest declares, for the source-fallback mapping. */
async function declaredEntriesOf(pkgDir: string, subpath: string): Promise<string[]> {
  if (subpath) return [];
  try {
    const pj = JSON.parse(await fs.readFile(path.join(pkgDir, 'package.json'), 'utf8'));
    return [pj['react-native'], pj.browser, pj.module, pj.main].filter(
      (f): f is string => typeof f === 'string',
    );
  } catch {
    return [];
  }
}
