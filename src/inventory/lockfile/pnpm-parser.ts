import { promises as fs } from 'node:fs';
import path from 'node:path';
import { parseAllDocuments } from 'yaml';
import {
  APP_PACKAGE_SENTINEL,
  APP_VERSION_SENTINEL,
  LockfileError,
  type NormalizedDependency,
  type UnresolvedDescriptor,
} from '../../core/index.js';
import { logger } from '../../util/logger.js';
import type { LockfileParser } from './parser.js';
import { normalizeTree, type GraphNode } from './graph.js';

/**
 * pnpm-lock.yaml parser supporting the two formats in the wild:
 *  - **v9** (`lockfileVersion: '9.0'`): the dependency graph lives in a separate
 *    `snapshots:` map (keyed `name@version(peers)`); `packages:` holds only
 *    metadata. Direct deps come from `importers:`.
 *  - **v6/v5** (`'6.0'`/`'5.x'`): `packages:` keys are `/name@version(peers)` and
 *    carry their `dependencies:` INLINE; direct deps come from `importers:` (v6
 *    monorepo) or the root `dependencies:`/`devDependencies:` (single package).
 *
 * pnpm records EXACT resolved versions (no range→version resolution needed, unlike
 * yarn). Peer-dependency variants are encoded as a `(…)` suffix on the version; the
 * clean semver (before the first `(`) is what we emit, while the full peer-qualified
 * coordinate is the graph-edge identity. We reconstruct a `GraphNode` tree and hand
 * it to the shared `normalizeTree`, so the output matches the npm/yarn parsers.
 */
export class PnpmLockfileParser implements LockfileParser {
  readonly type = 'pnpm' as const;
  /** Descriptors the last `parse` could not resolve (see LockfileParser). */
  unresolved: UnresolvedDescriptor[] = [];

  async supports(projectPath: string): Promise<boolean> {
    try {
      await fs.access(path.join(projectPath, 'pnpm-lock.yaml'));
      return true;
    } catch {
      return false;
    }
  }

  async parse(projectPath: string, importerPath = '.'): Promise<NormalizedDependency[]> {
    const content = await readFileOrThrow(path.join(projectPath, 'pnpm-lock.yaml'));
    let doc: PnpmLock;
    try {
      // A pnpm-lock.yaml is USUALLY one document, but pnpm can emit a leading
      // config document (`packageManagerDependencies`) separated by `---` before
      // the real graph. Parse ALL documents and union their sections so the real
      // importers/packages/snapshots are picked up regardless of ordering.
      const docs = parseAllDocuments(content)
        .map((d) => (d.toJS() as PnpmLock | null) ?? ({} as PnpmLock))
        .filter((d) => d && typeof d === 'object');
      doc = mergeLockDocs(docs);
    } catch (err) {
      throw new LockfileError(
        `Failed to parse pnpm-lock.yaml: ${(err as Error).message}`,
        undefined,
        { cause: err },
      );
    }
    // For a monorepo sub-package, its OWN package.json (name/version) lives at the
    // analyzed path, not the lockfile root — but we only need the lockfile's own
    // importer for its deps, so read package.json from the lockfile dir (root).
    const pkgJson = await readPackageJson(projectPath);
    const { root, unresolved } = buildGraph(doc, pkgJson, importerPath);
    this.unresolved = unresolved;
    return normalizeTree(root);
  }
}

// ---------------------------------------------------------------------------
// Types (the subset of pnpm-lock.yaml we read)
// ---------------------------------------------------------------------------

/** An importer/root dep value is `{ specifier, version }` (v6/v9) or a bare
 *  version string (older v5). */
type ImporterDep = { version?: string | number; specifier?: string } | string | number;

interface Importer {
  dependencies?: Record<string, ImporterDep>;
  devDependencies?: Record<string, ImporterDep>;
  optionalDependencies?: Record<string, ImporterDep>;
}

interface GraphEntry {
  dependencies?: Record<string, string | number>;
  optionalDependencies?: Record<string, string | number>;
}

interface PnpmLock {
  lockfileVersion?: string | number;
  importers?: Record<string, Importer>;
  packages?: Record<string, GraphEntry>;
  snapshots?: Record<string, GraphEntry>;
  // v5/v6 single-package roots put direct deps at the top level.
  dependencies?: Record<string, ImporterDep>;
  devDependencies?: Record<string, ImporterDep>;
  optionalDependencies?: Record<string, ImporterDep>;
}

/** Union the sections we read across multiple YAML documents (later documents win
 *  per-key for direct-dep importers; graph maps are merged as a union). */
function mergeLockDocs(docs: PnpmLock[]): PnpmLock {
  const out: PnpmLock = {};
  const mergeMap = <T>(key: 'importers' | 'packages' | 'snapshots' | 'dependencies' | 'devDependencies' | 'optionalDependencies') => {
    let acc: Record<string, T> | undefined;
    for (const d of docs) {
      const m = d[key] as Record<string, T> | undefined;
      if (m && typeof m === 'object') acc = { ...(acc ?? {}), ...m };
    }
    if (acc) (out as Record<string, unknown>)[key] = acc;
  };
  mergeMap('importers');
  mergeMap('packages');
  mergeMap('snapshots');
  mergeMap('dependencies');
  mergeMap('devDependencies');
  mergeMap('optionalDependencies');
  out.lockfileVersion = docs.map((d) => d.lockfileVersion).filter((v) => v != null).pop();
  return out;
}

// ---------------------------------------------------------------------------
// Coordinate parsing
// ---------------------------------------------------------------------------

/** Strip the peer-dependency suffix (and legacy `_peer` form) → clean semver. */
function cleanVersion(spec: string): string {
  const paren = spec.indexOf('(');
  const underscore = spec.indexOf('_');
  let cut = spec.length;
  if (paren >= 0) cut = Math.min(cut, paren);
  if (underscore >= 0) cut = Math.min(cut, underscore);
  return spec.slice(0, cut);
}

/** Parse a graph KEY (`/@scope/name@1.2.3(peers)` or `name@1.2.3`) into name +
 *  the full version spec. The peer suffix `(…@…)` itself contains `@`, so we split
 *  on the version `@` that sits BEFORE any `(` (else `lastIndexOf('@')` lands inside
 *  a `(react@18.3.1)` peer), then re-attach the peer suffix to the version. */
function parseKey(rawKey: string): { name: string; versionSpec: string } | undefined {
  const key = rawKey.startsWith('/') ? rawKey.slice(1) : rawKey;
  const paren = key.indexOf('(');
  const head = paren >= 0 ? key.slice(0, paren) : key; // `name@version`, no peers
  const peers = paren >= 0 ? key.slice(paren) : ''; // `(peer@x)(peer@y)`
  const at = head.lastIndexOf('@');
  if (at <= 0) return undefined; // no version, or a bare leading-@ scope
  const name = head.slice(0, at);
  const version = head.slice(at + 1);
  if (!name || !version) return undefined;
  return { name, versionSpec: version + peers };
}

/** The peer-qualified coordinate used as the graph-node identity. */
function coord(name: string, versionSpec: string): string {
  return `${name}@${versionSpec}`;
}

/**
 * Coordinate of a DEPENDENCY value. Usually the value is a version
 * (`4.2.3(peer@x)`) and the coordinate is `name@version`. An npm alias
 * (`string-width-cjs: npm:string-width@^4.2.0`) records the TARGET instead —
 * `string-width@4.2.3` (v9) or `/string-width@4.2.3` (v6/v5) — so the value is itself
 * a graph key and the dependency name is only the alias. Treating it as a version
 * produced a node named `string-width-cjs@string-width` with no entry, which both
 * mis-named the package for OSV and dropped its whole subtree.
 */
function depCoord(name: string, spec: string): string {
  const head = spec.split('(')[0] ?? spec;
  const isProtocol = /^(link|file|workspace|portal|patch):/.test(head);
  if (!isProtocol && (head.startsWith('/') || head.lastIndexOf('@') > 0)) {
    const target = parseKey(spec);
    if (target) return coord(target.name, target.versionSpec);
  }
  return coord(name, spec);
}

/** Extract a resolved version string from an importer dep value. */
function importerVersion(v: ImporterDep): string | undefined {
  if (v == null) return undefined;
  if (typeof v === 'string' || typeof v === 'number') return String(v);
  if (v.version != null) return String(v.version);
  return undefined;
}

// ---------------------------------------------------------------------------
// Graph construction
// ---------------------------------------------------------------------------

interface Entry {
  name: string;
  version: string;
  depCoords: string[];
}

function buildGraph(
  doc: PnpmLock,
  pkgJson: RootPackageJson,
  importerPath = '.',
): { root: GraphNode; unresolved: UnresolvedDescriptor[] } {
  const unresolved: UnresolvedDescriptor[] = [];
  // The transitive graph: v9 in `snapshots`, v6/v5 (deps inline) in `packages`.
  const graphSection =
    doc.snapshots && Object.keys(doc.snapshots).length > 0 ? doc.snapshots : (doc.packages ?? {});

  // Index every graph entry by its peer-qualified coordinate.
  const entryByCoord = new Map<string, Entry>();
  for (const [rawKey, val] of Object.entries(graphSection)) {
    const parsed = parseKey(rawKey);
    if (!parsed) continue;
    const c = coord(parsed.name, parsed.versionSpec);
    const depCoords: string[] = [];
    for (const [dName, dSpec] of Object.entries({
      ...(val?.dependencies ?? {}),
      ...(val?.optionalDependencies ?? {}),
    })) {
      depCoords.push(depCoord(dName, String(dSpec)));
    }
    entryByCoord.set(c, { name: parsed.name, version: cleanVersion(parsed.versionSpec), depCoords });
  }

  const nodesByCoord = new Map<string, GraphNode>();
  const getOrCreateNode = (c: string): GraphNode | null => {
    const existing = nodesByCoord.get(c);
    if (existing) return existing;
    const entry = entryByCoord.get(c);
    const parsed = parseKey(c);
    if (!entry && !parsed) {
      // Recorded, not just logged — the edge is now absent from the inventory.
      const at = c.lastIndexOf('@');
      unresolved.push({
        name: at > 0 ? c.slice(0, at) : c,
        range: at > 0 ? c.slice(at + 1) : '',
        lockfileType: 'pnpm',
      });
      return null;
    }
    const node: GraphNode = {
      name: entry?.name ?? parsed!.name,
      version: entry?.version ?? cleanVersion(parsed!.versionSpec),
      location: c,
      edgesOut: new Map(),
    };
    nodesByCoord.set(c, node);
    return node;
  };

  const root: GraphNode = {
    name: pkgJson.name ?? APP_PACKAGE_SENTINEL,
    version: pkgJson.version ?? APP_VERSION_SENTINEL,
    location: '',
    isRoot: true,
    edgesOut: new Map(),
  };

  // Direct deps: the analyzed importer (`.` for the lockfile's own project, or a
  // monorepo sub-package's relative path) merged with any root-level deps (v5).
  const rootImporter = doc.importers?.[importerPath] ?? doc.importers?.['.'];
  const directProd = { ...(rootImporter?.dependencies ?? {}), ...(doc.dependencies ?? {}) };
  const directOpt = {
    ...(rootImporter?.optionalDependencies ?? {}),
    ...(doc.optionalDependencies ?? {}),
  };
  const directDev = { ...(rootImporter?.devDependencies ?? {}), ...(doc.devDependencies ?? {}) };

  const wireDirect = (deps: Record<string, ImporterDep>, type: string): void => {
    for (const [name, val] of Object.entries(deps)) {
      const version = importerVersion(val);
      if (version === undefined) continue;
      const to = getOrCreateNode(depCoord(name, version));
      root.edgesOut.set(name, { type, to });
    }
  };
  wireDirect(directProd, 'prod');
  wireDirect(directDev, 'dev');
  wireDirect(directOpt, 'optional');

  // BFS the transitive graph, wiring each node's edges exactly once (cursor, not
  // shift(), so a large closure stays O(n)).
  const visited = new Set<string>();
  const queue: GraphNode[] = [];
  for (const e of root.edgesOut.values()) if (e.to) queue.push(e.to);
  let head = 0;
  while (head < queue.length) {
    const node = queue[head++]!;
    if (visited.has(node.location)) continue;
    visited.add(node.location);
    const entry = entryByCoord.get(node.location);
    if (!entry) continue; // a leaf / metadata-only package
    for (const depCoord of entry.depCoords) {
      const to = getOrCreateNode(depCoord);
      const depName = to?.name ?? parseKey(depCoord)?.name ?? depCoord;
      node.edgesOut.set(depName, { type: 'prod', to }); // transitive edges are prod
      if (to && !visited.has(to.location)) queue.push(to);
    }
  }

  return { root, unresolved };
}

// ---------------------------------------------------------------------------
// Filesystem helpers
// ---------------------------------------------------------------------------

interface RootPackageJson {
  name?: string;
  version?: string;
}

async function readFileOrThrow(file: string): Promise<string> {
  try {
    return await fs.readFile(file, 'utf8');
  } catch (err) {
    throw new LockfileError(
      `Could not read pnpm-lock.yaml: ${(err as Error).message}`,
      'Ensure the project has a pnpm-lock.yaml at its root.',
      { cause: err },
    );
  }
}

async function readPackageJson(projectPath: string): Promise<RootPackageJson> {
  try {
    const raw = await fs.readFile(path.join(projectPath, 'package.json'), 'utf8');
    return JSON.parse(raw) as RootPackageJson;
  } catch {
    return {};
  }
}
