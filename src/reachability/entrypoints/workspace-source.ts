/**
 * Source fallback for a workspace package that was never BUILT.
 *
 * A monorepo links its own packages into `node_modules` by symlink
 * (`node_modules/@acme/foo -> ../../packages/foo`). The manifest of such a package
 * names a build artifact — `"main": "dist/index.js"` — that only exists after the
 * package has been compiled. On a freshly cloned repo, or one where only the app
 * was built, `dist/` is absent, and everything downstream fails at once:
 *
 *   - {@link resolveBare} (the load closure) finds no entry file, records the
 *     import as unresolved and sets `bounded = false`. That is not a cosmetic loss:
 *     `bounded` is the precondition for the static not-loadable PROOF, so a single
 *     unbuilt workspace package downgrades every `not-reachable` in the run to
 *     `unknown` (measured on one such repo: 1098 unresolved imports over 40
 *     specifiers, 1010 of them six `@scope/*` packages with no `dist/`).
 *   - `resolveAppModuleClosure` under `--app-packages` stops at the boundary, so a
 *     micro-frontend's real UI code — every taint source and sink in it — stays
 *     invisible.
 *
 * The sources are RIGHT THERE, next to the manifest that names the missing
 * artifact, and they are what the build would have produced. So resolve them.
 *
 * ## Why this cannot become a general "look around for a file" heuristic
 *
 * Two hard gates, both required:
 *
 *  1. **The package must be a workspace member of the analysed project** — its
 *     REAL path (symlinks resolved) lies inside the project or its monorepo root
 *     and NOT inside any `node_modules`. A published dependency shipped without its
 *     declared entry is a broken install, not an unbuilt workspace, and inventing
 *     an entry for it would fabricate a load edge nothing in the tree supports.
 *  2. **Candidates are derived from the declared entry, not searched for** — the
 *     manifest said `dist/index.js`, so we try `src/index.*` and `index.*` within
 *     that same package. Nothing globs, nothing walks upward, nothing leaves the
 *     package directory (checked explicitly, since a manifest may point outward
 *     with `../`).
 *
 * Everything it returns is an over-approximation in the SAFE direction: a file that
 * may be loaded, added to a closure that already includes dead and conditional
 * requires. It can only make the load closure larger — never prune a package to a
 * false `not-reachable`.
 */
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { resolveWithExtensions } from './resolve.js';

/**
 * Build-output directory names a manifest entry typically points into.
 *
 * Used ONLY to strip a leading segment off the declared entry so the same subpath
 * can be looked for under `src/`: `dist/util/index.js` → `util/index`. A name not
 * on this list simply is not stripped — the fallback then tries the entry's own
 * path and `src/<whole path>`, which is still bounded to this package.
 */
const BUILD_DIRS = new Set(['dist', 'build', 'lib', 'out', 'es', 'esm', 'cjs', 'output', '.dist']);

/** Directories a workspace package keeps its sources in, in priority order. */
const SOURCE_DIRS = ['src', 'source', 'lib', ''];

async function isDir(p: string): Promise<boolean> {
  try {
    return (await fs.stat(p)).isDirectory();
  } catch {
    return false;
  }
}

async function realpath(p: string): Promise<string> {
  try {
    return await fs.realpath(p);
  } catch {
    return path.resolve(p);
  }
}

/** Is `child` inside `parent` (or equal to it)? Both must be absolute. */
function contains(parent: string, child: string): boolean {
  const rel = path.relative(parent, child);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

const NODE_MODULES_SEG = `${path.sep}node_modules${path.sep}`;

/**
 * The monorepo root governing `projectPath`: the nearest ancestor that declares
 * workspaces (`package.json#workspaces`, or a `pnpm-workspace.yaml`), else the
 * project itself.
 *
 * This is the OUTER boundary of the fallback. It stops at the first `node_modules`
 * on the way up, because a package nested inside one is not the analysed project's
 * workspace no matter what its own manifest says.
 */
export async function findWorkspaceRoot(projectPath: string): Promise<string> {
  // Walk up the REAL tree: a symlinked project's apparent parents are not the
  // directories that govern it.
  const start = await realpath(path.resolve(projectPath));
  let dir = start;
  for (;;) {
    if (dir.includes(NODE_MODULES_SEG)) break;
    if (await declaresWorkspaces(dir)) return dir;
    const up = path.dirname(dir);
    if (up === dir) break;
    dir = up;
  }
  return start;
}

async function declaresWorkspaces(dir: string): Promise<boolean> {
  try {
    await fs.access(path.join(dir, 'pnpm-workspace.yaml'));
    return true;
  } catch {
    /* try package.json */
  }
  try {
    const pj = JSON.parse(await fs.readFile(path.join(dir, 'package.json'), 'utf8'));
    return pj.workspaces !== undefined;
  } catch {
    return false;
  }
}

/**
 * Is `pkgDir` a workspace package of the project rooted at `workspaceRoot`?
 *
 * Answered on the REAL path: a workspace link's target is a plain directory inside
 * the repo, while a published dependency's real path stays under some
 * `node_modules`. That single distinction is what keeps the fallback from ever
 * applying to third-party code.
 */
export async function isWorkspacePackageDir(
  pkgDir: string,
  workspaceRoot: string,
): Promise<boolean> {
  const real = await realpath(pkgDir);
  if (real.includes(NODE_MODULES_SEG)) return false;
  return contains(await realpath(workspaceRoot), real);
}

/**
 * Candidate source files for a workspace package whose declared entry is missing.
 *
 * `subpath` is the specifier's subpath (`''` for the package root,
 * `'client'` for `@acme/foo/client`); `declaredEntries` are the paths the manifest
 * named (relative to the package), which are used only to derive a matching source
 * path. Returns absolute files that EXIST, in priority order, or `[]`.
 *
 * Never returns anything outside `pkgDir` — a manifest entry pointing out of the
 * package (`../other/dist/index.js`) is dropped rather than followed.
 */
export async function findWorkspaceSourceFiles(
  pkgDir: string,
  subpath: string,
  declaredEntries: readonly string[] = [],
): Promise<string[]> {
  const realPkgDir = await realpath(pkgDir);
  /** Relative-to-package stems to try, most specific first. */
  const stems: string[] = [];
  const addStem = (s: string): void => {
    const norm = s.replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+$/, '');
    if (norm && !stems.includes(norm)) stems.push(norm);
  };

  /** `dist/esm/util/index` → `util/index`: drop the whole leading run of build
   *  directories (a build nests them — `dist/esm`, `lib/cjs`), keeping at least
   *  the last segment. */
  const stripBuildDirs = (rel: string): string | undefined => {
    const segs = rel.split('/').filter(Boolean);
    let i = 0;
    while (i < segs.length - 1 && BUILD_DIRS.has(segs[i]!)) i++;
    return i > 0 ? segs.slice(i).join('/') : undefined;
  };

  if (subpath) {
    // `@acme/foo/client` → the source of THAT subpath, nothing else. A DEEP import
    // of the build output (`@acme/foo/dist/esm/schema/types`) names a file the
    // build would have produced from `src/schema/types`, so the build-directory
    // prefix is stripped exactly as it is for a declared entry below.
    const rel = subpath.replace(/\\/g, '/').replace(/^\.\//, '');
    const stripped = stripBuildDirs(rel);
    if (stripped) addStem(stripped);
    addStem(subpath);
  } else {
    for (const entry of declaredEntries) {
      // `dist/index.js` → `index`; `dist/esm/index.mjs` → `index`, then
      // `esm/index`. The extension goes because the source has a different one by
      // definition.
      const rel = entry.replace(/\\/g, '/').replace(/^\.\//, '');
      const withoutExt = rel.replace(/\.[cm]?[jt]sx?$/, '');
      const segs = withoutExt.split('/').filter(Boolean);
      const stripped = stripBuildDirs(withoutExt);
      if (stripped) addStem(stripped);
      if (segs.length > 1 && BUILD_DIRS.has(segs[0]!)) addStem(segs.slice(1).join('/'));
      addStem(withoutExt);
    }
    addStem('index');
  }

  const out: string[] = [];
  for (const dir of SOURCE_DIRS) {
    for (const stem of stems) {
      const base = path.resolve(realPkgDir, dir, stem);
      // A declared entry can point out of the package; the fallback must not.
      if (!contains(realPkgDir, base)) continue;
      const hit = await resolveWithExtensions(base);
      // `resolveWithExtensions` also matches `.json`, which cannot be a package
      // entry's source form and is a load-graph leaf anyway.
      if (hit && path.extname(hit) !== '.json' && !out.includes(hit)) out.push(hit);
    }
    if (out.length > 0) return out; // a closer source dir wins outright
  }
  return out;
}

/**
 * The whole fallback in one call: return the source files standing in for a
 * workspace package's missing build output, or `[]` when the package is not a
 * workspace member of this project (the common case, and the one that must stay
 * untouched).
 */
export async function resolveWorkspaceSourceEntry(opts: {
  pkgDir: string;
  subpath: string;
  workspaceRoot: string;
  declaredEntries?: readonly string[];
}): Promise<string[]> {
  if (!(await isDir(opts.pkgDir))) return [];
  if (!(await isWorkspacePackageDir(opts.pkgDir, opts.workspaceRoot))) return [];
  return findWorkspaceSourceFiles(opts.pkgDir, opts.subpath, opts.declaredEntries ?? []);
}
