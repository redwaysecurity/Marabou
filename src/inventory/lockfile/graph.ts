import { APP_PACKAGE_SENTINEL, type NormalizedDependency } from '../../core/index.js';

/**
 * Minimal structural view of a resolved dependency graph node, shared by all
 * lockfile parsers. The npm parser casts Arborist's tree nodes to this shape;
 * the yarn parser builds nodes of this shape by hand from package.json + the
 * lockfile. Keeping a single node model means every parser flows through the
 * SAME normalization (`normalizeTree`) and therefore emits identical
 * NormalizedDependency output — important for a security tool where consistency
 * matters.
 *
 * Conventions:
 *  - `location` is a unique id within the graph; "" denotes the root.
 *  - Edge `type` only needs to distinguish `'dev'` from everything else: only the
 *    ROOT's direct edges carry meaningful prod/dev typing; transitive edges
 *    should be `'prod'`.
 *  - An edge whose `to` is null (unresolved) is skipped — the dependency is
 *    simply absent rather than guessed.
 */
export interface GraphNode {
  /**
   * The name the node is installed under. For an npm ALIAS
   * (`"string-width-cjs": "npm:string-width@^4.2.0"`) this is the alias folder name.
   */
  name: string;
  /**
   * The REAL package name, when it differs from `name` — Arborist exposes it as a
   * getter (`node.packageName`, read from the lockfile entry's `name`). OSV must be
   * queried under this name: asking about `string-width-cjs` returns a clean result
   * for code that is really `string-width`.
   */
  packageName?: string;
  version: string | null;
  location: string;
  isRoot?: boolean;
  /**
   * A workspace member is installed as a LINK (`node_modules/@acme/lib` →
   * `packages/lib`): Arborist puts the member's dependency edges on the link's
   * `target`, and the link's own `edgesOut` is empty. Walking only `edgesOut`
   * therefore stopped at every member and dropped all of its dependencies
   * (corpus COV-monorepo-workspaces, 2026-12-07: lodash absent from the
   * inventory of a project whose workspace library requires it).
   */
  isLink?: boolean;
  target?: GraphNode | null;
  edgesOut: Map<string, { type: string; to: GraphNode | null }>;
}

/** A linked workspace member (the project's own package). */
function isMember(n: GraphNode): boolean {
  return n.isLink === true && !!n.target && n.target !== n;
}

/** The dependency edges of a node — a workspace link's are on its target. */
function edgesOf(n: GraphNode): Map<string, { type: string; to: GraphNode | null }> {
  return isMember(n) ? n.target!.edgesOut : n.edgesOut;
}

/** Stable id for a node within the graph. */
function nodeId(n: GraphNode): string {
  return n.location;
}

/** The real package name: `packageName` when the node is an alias, else `name`. */
function realName(n: GraphNode): string {
  return n.packageName || n.name;
}

function displayName(n: GraphNode): string {
  return n.isRoot ? APP_PACKAGE_SENTINEL : realName(n);
}

/**
 * Walk the resolved graph and produce one NormalizedDependency per unique
 * `name@version` (root excluded), computing isDirect, scope, and a shortest
 * pathInTree via BFS.
 */
export function normalizeTree(root: GraphNode): NormalizedDependency[] {
  // --- Direct deps: targets of edges leaving the root. -----------------------
  const directIds = new Set<string>();
  const prodSeeds: GraphNode[] = [];
  const devSeeds: GraphNode[] = [];
  for (const edge of root.edgesOut.values()) {
    const to = edge.to;
    if (!to) continue;
    directIds.add(nodeId(to));
    // Only the *direct* edges' types distinguish prod vs dev. Transitive edges
    // are always "prod"-typed regardless of how the subtree was pulled in, so
    // we propagate scope from these seeds.
    if (edge.type === 'dev') devSeeds.push(to);
    else prodSeeds.push(to);
  }
  // A workspace member is the project's own code: its dependencies are DIRECT
  // dependencies of the project, and its devDependencies are dev (the one place
  // besides the root where an edge's dev type is meaningful).
  for (const member of membersOf(root)) {
    for (const edge of edgesOf(member).values()) if (edge.to) directIds.add(nodeId(edge.to));
  }

  // --- Scope: a node is `prod` if reachable from any prod seed; else `dev`. ---
  const prodReachable = reachableFrom(prodSeeds);

  // --- Shortest path (by names) from root to each node. ----------------------
  const pathById = shortestPaths(root);

  // --- Collapse by name@version. ---------------------------------------------
  // The same name@version can appear at several physical tree locations (npm
  // does not always dedupe). For a normalized inventory we want ONE entry per
  // name@version, merging the facts across locations conservatively:
  //   - isDirect: true if direct via ANY path
  //   - scope:    prod if prod-reachable via ANY path (prod dominates dev)
  //   - pathInTree: the shortest path observed
  const byCoord = new Map<string, NormalizedDependency>();
  for (const [id, node] of pathById.nodes) {
    if (node.isRoot || id === '') continue;
    const version = node.version ?? '0.0.0';
    const name = realName(node);
    const key = `${name}@${version}`;
    const isDirect = directIds.has(id);
    const isProd = prodReachable.has(id);
    const pathInTree = pathById.paths.get(id) ?? [APP_PACKAGE_SENTINEL, name];

    const existing = byCoord.get(key);
    if (!existing) {
      byCoord.set(key, {
        name,
        version,
        isDirect,
        isTransitive: !isDirect,
        scope: isProd ? 'prod' : 'dev',
        pathInTree,
      });
      continue;
    }
    if (isDirect) {
      existing.isDirect = true;
      existing.isTransitive = false;
    }
    if (isProd) existing.scope = 'prod';
    if (pathInTree.length < existing.pathInTree.length) existing.pathInTree = pathInTree;
  }

  // Deterministic ordering: name then version.
  const out = [...byCoord.values()];
  out.sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version));
  return out;
}

/** Set of node ids reachable from the given seeds, following all out-edges. */
function reachableFrom(seeds: GraphNode[]): Set<string> {
  const visited = new Set<string>();
  const queue = [...seeds];
  // Index cursor instead of shift() (O(n) → O(n²) BFS on a large dep tree).
  let head = 0;
  while (head < queue.length) {
    const n = queue[head++]!;
    const id = nodeId(n);
    if (visited.has(id)) continue;
    visited.add(id);
    const member = isMember(n);
    for (const edge of edgesOf(n).values()) {
      // A member's devDependencies do not make their targets prod.
      if (member && edge.type === 'dev') continue;
      if (edge.to) queue.push(edge.to);
    }
  }
  return visited;
}

/** Every workspace member reachable from the root through member links. */
function membersOf(root: GraphNode): GraphNode[] {
  const out: GraphNode[] = [];
  const seen = new Set<string>();
  const queue: GraphNode[] = [root];
  let head = 0;
  while (head < queue.length) {
    const n = queue[head++]!;
    for (const edge of edgesOf(n).values()) {
      const to = edge.to;
      if (!to || !isMember(to) || seen.has(nodeId(to))) continue;
      seen.add(nodeId(to));
      out.push(to);
      queue.push(to);
    }
  }
  return out;
}

/**
 * BFS from root recording, for each reachable node, the shortest path of
 * display names from the root and the node itself.
 */
function shortestPaths(root: GraphNode): {
  paths: Map<string, string[]>;
  nodes: Map<string, GraphNode>;
} {
  const paths = new Map<string, string[]>();
  const nodes = new Map<string, GraphNode>();
  const rootId = nodeId(root);
  paths.set(rootId, [displayName(root)]);
  nodes.set(rootId, root);

  const queue: GraphNode[] = [root];
  // Index cursor instead of shift() (O(n) → O(n²) BFS on a large dep tree).
  let head = 0;
  while (head < queue.length) {
    const n = queue[head++]!;
    const basePath = paths.get(nodeId(n))!;
    for (const edge of edgesOf(n).values()) {
      const to = edge.to;
      if (!to) continue;
      const id = nodeId(to);
      if (paths.has(id)) continue; // BFS => first time is shortest
      paths.set(id, [...basePath, displayName(to)]);
      nodes.set(id, to);
      queue.push(to);
    }
  }
  return { paths, nodes };
}
