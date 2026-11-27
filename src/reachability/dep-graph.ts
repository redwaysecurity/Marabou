/**
 * Reverse dependency edges: `dep -> packages that declare it`.
 *
 * WHY THIS EXISTS. The per-package analysis scope came from `pathInTree`, which
 * `normalizeTree` collapses to ONE path per `name@version` (BFS-first, so the
 * SHORTEST). A package that is reachable through several parents keeps only one
 * of them, and when it is also hoisted to a direct dependency the surviving path
 * is `<app> -> pkg` — naming no intermediary at all.
 *
 * Concretely, `form-data@4.0.3` in the `react_native_vuln` fixture is both a
 * direct dependency AND a dependency of `axios`. Its path is `<app> -> form-data`,
 * so `axios` — the package that actually calls the vulnerable code — was left out
 * of `--include-packages`, Jelly could not trace `app -> axios -> form-data`, and
 * the verdict fell from `reachable` to `used-in-app`.
 *
 * This is masked today because Jelly's `--approx` leaks packages outside
 * `--include-packages` into the analysis, dragging the real caller in by accident.
 * Any run where approx does NOT happen (disabled, or crashed and fell back — the
 * normal case on large Next.js apps) already suffers the defect.
 *
 * SAFETY. Declared dependencies are an over-approximation of who can call whom.
 * That is sound HERE because this only WIDENS the analysis scope, and a wider
 * scope only ADDS call-graph edges — it can never manufacture a false
 * `not-reachable`. (This is the opposite of the reverse-dependency closure that
 * was rejected for the static not-loadable PROOF, where trusting declared deps
 * could have pruned a package that really does load.)
 *
 * This module is a LEAF on purpose: it imports nothing from `reachability/`, so
 * `per-package/scope.ts`, the per-package orchestrator and the server's analyze
 * route can all use it without an import cycle. (`index.ts` does not: its
 * deep-taint scope inlines `prodPathPackages` and leaves the caller closure out.)
 */
import path from 'node:path';
import { promises as fs } from 'node:fs';

/** `dep -> names of packages that declare it as a dependency`. */
export type ReverseDepEdges = ReadonlyMap<string, ReadonlySet<string>>;

/**
 * Which manifest fields count as "declares a dependency on".
 *
 * `peerDependencies` are deliberately EXCLUDED. A peer is usually supplied by the
 * app rather than called into, and including them explodes the scope for widely
 * peered packages (every plugin peering `react` would become a "caller" of react).
 * The cost of omitting them is bounded and on the safe side: a missing caller edge
 * can only leave a path untraced, degrading a verdict to the more cautious
 * `used-in-app` — it can never produce a false `not-reachable`. Revisit if a real
 * advisory is found to need it.
 */
const DEP_FIELDS = ['dependencies', 'optionalDependencies'] as const;

interface Manifest {
  name?: unknown;
  dependencies?: unknown;
  optionalDependencies?: unknown;
}

/**
 * Walk an installed `node_modules` and build the reverse edges.
 *
 * Layout-agnostic by construction, because the layouts differ a lot:
 *  - npm/yarn: `node_modules/<name>`, with nested `node_modules/` for conflicts;
 *  - scopes:   `node_modules/@scope/<name>`;
 *  - pnpm:     `node_modules/.pnpm/<name>@<version>/node_modules/<name>`, with the
 *              top-level entries being SYMLINKS into `.pnpm`.
 *
 * So the walk does not hard-code any of them: a directory holding a manifest is a
 * package (record its edges, then descend only into its own `node_modules`), and a
 * directory without one is structural (`@scope`, `.pnpm`, `<name>@<version>`) and
 * is descended into wholesale. Symlinks are followed, with a realpath-keyed
 * visited set so pnpm's symlink graph cannot cycle or be walked twice.
 *
 * Failure is non-fatal: an unreadable directory or manifest is skipped. Losing an
 * edge only narrows the scope back toward today's behaviour.
 */
export async function buildReverseDependencyEdges(projectPath: string): Promise<ReverseDepEdges> {
  const rev = new Map<string, Set<string>>();
  const visited = new Set<string>();

  const addEdge = (dep: string, parent: string): void => {
    let parents = rev.get(dep);
    if (!parents) rev.set(dep, (parents = new Set()));
    parents.add(parent);
  };

  const walk = async (dir: string): Promise<void> => {
    let real: string;
    try {
      real = await fs.realpath(dir);
    } catch {
      return;
    }
    if (visited.has(real)) return;
    visited.add(real);

    const manifest = await readManifest(dir);
    if (manifest?.name && typeof manifest.name === 'string') {
      for (const field of DEP_FIELDS) {
        const deps = manifest[field];
        if (deps && typeof deps === 'object')
          for (const dep of Object.keys(deps)) addEdge(dep, manifest.name);
      }
      // A package descends only into its own nested `node_modules`; its source
      // tree holds no manifests we care about and walking it would be costly.
      await walk(path.join(dir, 'node_modules'));
      return;
    }

    let entries;
    try {
      entries = await fs.readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      // `.bin` holds executables/symlinks, never manifests.
      if (e.name === '.bin') continue;
      if (!e.isDirectory() && !e.isSymbolicLink()) continue;
      await walk(path.join(dir, e.name));
    }
  };

  await walk(path.join(projectPath, 'node_modules'));
  return rev;
}

async function readManifest(dir: string): Promise<Manifest | undefined> {
  try {
    return JSON.parse(await fs.readFile(path.join(dir, 'package.json'), 'utf8')) as Manifest;
  } catch {
    return undefined;
  }
}

/**
 * Every package that can reach `target` through declared dependencies, plus
 * `target` itself — i.e. its potential callers, transitively.
 *
 * `exclude` drops packages that must not enter the scope (dev-only ones: they are
 * not in the runtime bundle, so analyzing them costs memory for nothing). An
 * excluded package also blocks traversal THROUGH it, mirroring `prodPathPackages`,
 * which keeps only prod paths.
 */
export function callerPackages(
  rev: ReverseDepEdges,
  target: string,
  exclude?: (name: string) => boolean,
): Set<string> {
  const out = new Set<string>([target]);
  const queue: string[] = [target];
  while (queue.length > 0) {
    const cur = queue.shift() as string;
    for (const parent of rev.get(cur) ?? []) {
      if (out.has(parent) || exclude?.(parent)) continue;
      out.add(parent);
      queue.push(parent);
    }
  }
  return out;
}
