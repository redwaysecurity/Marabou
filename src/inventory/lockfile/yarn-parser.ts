import { promises as fs } from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { parse as parseYaml } from 'yaml';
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

// @yarnpkg/lockfile is CommonJS; named ESM imports aren't detectable and the
// default-interop shape differs across runtimes (node vs vitest/Vite). Load it
// via createRequire so `.parse` is always the real function.
const require = createRequire(import.meta.url);
const yarnLockfile = require('@yarnpkg/lockfile') as typeof import('@yarnpkg/lockfile');

/** A single dependency requirement: a package name and its requested range. */
interface DepSpec {
  name: string;
  range: string;
}

/** A resolved lockfile entry, normalized across yarn v1 and Berry. */
interface ResolvedEntry {
  name: string;
  version: string;
  deps: DepSpec[];
  /**
   * Set when the descriptor used the `workspace:` protocol. A workspace member
   * is the repository's OWN package: the lock registers it as
   * `@acme/web@workspace:packages/web` while the consumer declares a plain
   * version (`"@acme/web": "1.0.1"`), so the keys never match and the member —
   * along with any subtree only reachable through it — was skipped.
   */
  workspaceName?: string;
}

/**
 * yarn.lock parser supporting BOTH formats:
 *  - Yarn v1 (classic): a bespoke text format, parsed via `@yarnpkg/lockfile`.
 *  - Yarn Berry (v2+):  YAML (detected by the `__metadata` key), parsed via `yaml`.
 *
 * Unlike npm, a yarn.lock is a FLAT resolution map (`name@range -> {version,
 * dependencies}`) and carries no tree, no direct/transitive distinction, and no
 * prod/dev scope. We reconstruct the graph from package.json (direct deps +
 * their scope) plus the lock entries (transitive edges), then hand it to the
 * shared `normalizeTree` so the output matches the npm parser exactly.
 */
export class YarnLockfileParser implements LockfileParser {
  readonly type = 'yarn' as const;
  /** Descriptors the last `parse` could not resolve (see LockfileParser). */
  unresolved: UnresolvedDescriptor[] = [];

  async supports(projectPath: string): Promise<boolean> {
    try {
      await fs.access(path.join(projectPath, 'yarn.lock'));
      return true;
    } catch {
      return false;
    }
  }

  async parse(projectPath: string): Promise<NormalizedDependency[]> {
    const lockContent = await readFileOrThrow(
      path.join(projectPath, 'yarn.lock'),
      'yarn.lock',
    );
    const pkgJson = await readPackageJson(projectPath);

    const resolutions = isBerryLockfile(lockContent)
      ? parseBerryLockfile(lockContent)
      : parseClassicLockfile(lockContent);

    const { root, unresolved } = buildGraph(pkgJson, resolutions);
    this.unresolved = unresolved;
    return normalizeTree(root);
  }
}

// ---------------------------------------------------------------------------
// Lockfile parsing → a uniform `Map<specifier, ResolvedEntry>`
// ---------------------------------------------------------------------------

/** Berry lockfiles are YAML and always contain a `__metadata` block. */
function isBerryLockfile(content: string): boolean {
  return /^__metadata:/m.test(content);
}

/** Parse a Yarn v1 (classic) lockfile via @yarnpkg/lockfile. */
function parseClassicLockfile(content: string): Map<string, ResolvedEntry> {
  let parsed: ReturnType<typeof yarnLockfile.parse>;
  try {
    parsed = yarnLockfile.parse(content);
  } catch (err) {
    throw new LockfileError(
      `Failed to parse yarn.lock (v1): ${(err as Error).message}`,
      undefined,
      { cause: err },
    );
  }
  if (parsed.type === 'conflict') {
    throw new LockfileError(
      'yarn.lock contains unresolved merge conflicts.',
      'Resolve the git merge conflict markers in yarn.lock and try again.',
    );
  }

  const resolutions = new Map<string, ResolvedEntry>();
  for (const [rawKey, entry] of Object.entries(parsed.object)) {
    // @yarnpkg/lockfile already splits multi-key headers into individual keys.
    const spec = parseSpecifier(rawKey);
    if (!spec) continue;
    const e = entry as { version: string; dependencies?: Record<string, string>; optionalDependencies?: Record<string, string> };
    resolutions.set(specKey(spec.name, spec.range), {
      // An alias resolves to the REAL package — that name is what reaches OSV.
      name: aliasTarget(spec.range) ?? spec.name,
      version: e.version,
      deps: toDepSpecs(e.dependencies, e.optionalDependencies),
    });
  }
  return resolutions;
}

/** Parse a Yarn Berry (v2+) lockfile (YAML). */
function parseBerryLockfile(content: string): Map<string, ResolvedEntry> {
  let doc: Record<string, unknown>;
  try {
    doc = parseYaml(content) as Record<string, unknown>;
  } catch (err) {
    throw new LockfileError(
      `Failed to parse yarn.lock (Berry/YAML): ${(err as Error).message}`,
      undefined,
      { cause: err },
    );
  }

  const resolutions = new Map<string, ResolvedEntry>();
  for (const [rawKeys, value] of Object.entries(doc)) {
    if (rawKeys === '__metadata') continue;
    const entry = value as {
      version?: string | number;
      dependencies?: Record<string, string>;
      optionalDependencies?: Record<string, string>;
    };
    if (!entry || entry.version == null) continue;
    // YAML may parse a bare version as a number (e.g. `version: 1.0`); coerce.
    const version = String(entry.version);
    const deps = toDepSpecs(entry.dependencies, entry.optionalDependencies);
    // A Berry header may bundle several comma-separated descriptors.
    for (const rawKey of rawKeys.split(',')) {
      const spec = parseSpecifier(rawKey.trim());
      if (!spec) continue;
      resolutions.set(specKey(spec.name, spec.range), {
        name: aliasTarget(spec.range) ?? spec.name,
        version,
        deps,
        ...(isWorkspaceRange(spec.range) ? { workspaceName: spec.name } : {}),
      });
    }
  }
  return resolutions;
}

// ---------------------------------------------------------------------------
// Specifier handling (shared by both formats)
// ---------------------------------------------------------------------------

/**
 * Split a descriptor like `lodash@^4.17.0`, `@scope/pkg@^1.0.0`, Berry's
 * `lodash@npm:^4.17.0`, or an ALIAS `string-width-cjs@npm:string-width@^4.2.0`
 * into { name, range }.
 *
 * Splits on the FIRST `@` after any leading scope, NOT the last. An alias
 * carries a second `@` inside its range (`npm:<real-pkg>@<range>`), so splitting
 * on the last one put `npm:string-width` inside the NAME on the lockfile side
 * while the dependency side kept it in the range — the two keys never matched,
 * the descriptor resolved to nothing, and the package was silently skipped.
 * Observed on a real app for `string-width-cjs`, `strip-ansi-cjs`,
 * `wrap-ansi-cjs`, `react-is-18` and `react-is-19`.
 */
function parseSpecifier(descriptor: string): DepSpec | undefined {
  const at = descriptor.startsWith('@')
    ? descriptor.indexOf('@', 1) // scoped: keep the leading '@' in the name
    : descriptor.indexOf('@');
  if (at <= 0) return undefined; // no '@', or leading '@' with no range
  const name = descriptor.slice(0, at);
  const range = stripProtocol(descriptor.slice(at + 1));
  if (!name || !range) return undefined;
  return { name, range };
}

/**
 * Remove a leading `npm:` protocol (Berry); leave other protocols as-is.
 * Applied identically on both sides so v1 and Berry descriptors, and both ends
 * of an alias, resolve through one keyspace.
 */
function stripProtocol(range: string): string {
  return range.startsWith('npm:') ? range.slice('npm:'.length) : range;
}

/**
 * The REAL package an alias points at: `npm:string-width@^4.2.0` →
 * `string-width`. Returns undefined for a plain range (`npm:^4.17.0`), which is
 * a protocol prefix rather than an alias.
 *
 * This matters beyond graph shape. The node's name is what Stage 1 sends to
 * OSV, so recording the alias (`string-width-cjs`) would query a package that
 * does not exist and report NO vulnerabilities for code that is really
 * `string-width` — a false negative dressed as a clean result.
 */
function aliasTarget(rangeAfterProtocolStrip: string): string | undefined {
  const rest = rangeAfterProtocolStrip;
  const at = rest.startsWith('@') ? rest.indexOf('@', 1) : rest.indexOf('@');
  if (at <= 0) return undefined;
  const target = rest.slice(0, at);
  // A version range never contains '/' and starts with a digit or a comparator;
  // a package name does not look like that.
  return /^[a-zA-Z@]/.test(target) ? target : undefined;
}

/** Is this descriptor a WORKSPACE member (the repo's own package)? */
function isWorkspaceRange(range: string): boolean {
  return range.startsWith('workspace:');
}

/** Canonical resolution-map key for a (name, range). */
function specKey(name: string, range: string): string {
  return `${name}@${stripProtocol(range)}`;
}

/** Merge dependencies + optionalDependencies into DepSpec[] (optional = prod). */
function toDepSpecs(
  dependencies?: Record<string, string>,
  optionalDependencies?: Record<string, string>,
): DepSpec[] {
  const out: DepSpec[] = [];
  for (const [name, range] of Object.entries(dependencies ?? {})) {
    out.push({ name, range: String(range) });
  }
  for (const [name, range] of Object.entries(optionalDependencies ?? {})) {
    out.push({ name, range: String(range) });
  }
  return out;
}

// ---------------------------------------------------------------------------
// Graph construction → GraphNode tree for the shared normalizer
// ---------------------------------------------------------------------------

interface RootPackageJson {
  name?: string;
  version?: string;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
}

/**
 * Build a GraphNode tree from the root package.json plus the resolution map.
 * One node per resolved `name@version` (deduped via `location`). Root edges
 * carry prod/dev/optional types from package.json; transitive edges are `prod`.
 * A descriptor that cannot be resolved in the lock yields no edge (skipped),
 * mirroring the npm parser's handling of unresolved edges.
 */
function buildGraph(
  pkgJson: RootPackageJson,
  resolutions: Map<string, ResolvedEntry>,
): { root: GraphNode; unresolved: UnresolvedDescriptor[] } {
  // Index entries by resolved `name@version` for O(1) transitive lookup.
  const entryByCoord = new Map<string, ResolvedEntry>();
  for (const entry of resolutions.values()) {
    entryByCoord.set(`${entry.name}@${entry.version}`, entry);
  }

  const nodesByCoord = new Map<string, GraphNode>();
  const getOrCreateNode = (name: string, version: string): GraphNode => {
    const loc = `${name}@${version}`;
    let node = nodesByCoord.get(loc);
    if (!node) {
      node = { name, version, location: loc, edgesOut: new Map() };
      nodesByCoord.set(loc, node);
    }
    return node;
  };

  const root: GraphNode = {
    name: pkgJson.name ?? APP_PACKAGE_SENTINEL,
    version: pkgJson.version ?? APP_VERSION_SENTINEL,
    location: '',
    isRoot: true,
    edgesOut: new Map(),
  };

  /**
   * Workspace members indexed by NAME. The lock registers them under the
   * `workspace:` protocol while a consumer declares a plain version, so the
   * exact key can never match — but a name is unique among them, which makes
   * the by-name fallback below exact rather than a guess.
   */
  const unresolved: UnresolvedDescriptor[] = [];
  const workspaceByName = new Map<string, ResolvedEntry>();
  for (const entry of resolutions.values()) {
    if (entry.workspaceName) workspaceByName.set(entry.workspaceName, entry);
  }

  /** Resolve a descriptor to its node, or null when not in the lock. */
  const resolveTo = (dep: DepSpec): GraphNode | null => {
    const resolved =
      resolutions.get(specKey(dep.name, dep.range)) ?? workspaceByName.get(dep.name);
    if (!resolved) {
      // Recorded, not just logged: this edge is now ABSENT from the inventory,
      // and a CVE in what it led to would never be reported.
      unresolved.push({ name: dep.name, range: dep.range, lockfileType: 'yarn' });
      return null;
    }
    // Use the RESOLVED name: an alias (`string-width-cjs`) must enter the graph
    // as the real package, since that name is what Stage 1 queries OSV with.
    return getOrCreateNode(resolved.name, resolved.version);
  };

  // BFS: wire each resolved node's transitive edges exactly once.
  const visited = new Set<string>();
  const queue: GraphNode[] = [];

  const wireEdges = (
    source: GraphNode,
    deps: Iterable<DepSpec>,
    typeFor: (dep: DepSpec) => string,
  ): void => {
    for (const dep of deps) {
      const to = resolveTo(dep);
      // Key edges by target name: a package depends on a given name at most once.
      source.edgesOut.set(dep.name, { type: typeFor(dep), to });
      if (to && !visited.has(to.location)) queue.push(to);
    }
  };

  // Root edges carry prod/dev/optional scope from package.json.
  wireEdges(root, asDepSpecs(pkgJson.dependencies), () => 'prod');
  wireEdges(root, asDepSpecs(pkgJson.devDependencies), () => 'dev');
  wireEdges(root, asDepSpecs(pkgJson.optionalDependencies), () => 'optional');

  // Index cursor instead of shift() (O(n) → O(n²) BFS on a large dep tree).
  let head = 0;
  while (head < queue.length) {
    const node = queue[head++]!;
    if (visited.has(node.location)) continue;
    visited.add(node.location);
    const entry = entryByCoord.get(node.location);
    if (!entry) continue;
    wireEdges(node, entry.deps, () => 'prod'); // transitive edges are always prod
  }

  return { root, unresolved };
}

/** package.json dependency record -> DepSpec[]. */
function asDepSpecs(deps: Record<string, string> | undefined): DepSpec[] {
  return Object.entries(deps ?? {}).map(([name, range]) => ({ name, range: String(range) }));
}

// ---------------------------------------------------------------------------
// File helpers
// ---------------------------------------------------------------------------

async function readFileOrThrow(file: string, label: string): Promise<string> {
  try {
    return await fs.readFile(file, 'utf8');
  } catch (err) {
    throw new LockfileError(`Cannot read ${label} at ${file}.`, undefined, { cause: err });
  }
}

async function readPackageJson(projectPath: string): Promise<RootPackageJson> {
  const file = path.join(projectPath, 'package.json');
  const raw = await readFileOrThrow(file, 'package.json');
  try {
    return JSON.parse(raw) as RootPackageJson;
  } catch (err) {
    throw new LockfileError(
      `package.json at ${file} is not valid JSON.`,
      'yarn dependency resolution needs a readable package.json for direct deps.',
      { cause: err },
    );
  }
}
