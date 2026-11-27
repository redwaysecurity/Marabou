/**
 * A single dependency, normalized across lockfile formats. Produced by any
 * LockfileParser and consumed by the OSV cross-reference step.
 */
export type DependencyScope = 'prod' | 'dev';

/**
 * A declared dependency the lockfile parser could not resolve to a lock entry,
 * so its edge — and any subtree only reachable through it — is ABSENT from the
 * inventory.
 *
 * This is a coverage hole, not a cosmetic warning: a CVE in a skipped package is
 * never reported, and absence in a vulnerability list reads exactly like
 * "analysed and safe". The usual cause is a lockfile out of step with its
 * manifest (a version bumped in package.json without an install).
 */
export interface UnresolvedDescriptor {
  /** Package name as the consumer declared it. */
  name: string;
  /** The declared range/version that matched no entry in the lockfile. */
  range: string;
  /** Which parser dropped it — the ecosystems differ in why they can. */
  lockfileType: 'npm' | 'yarn' | 'pnpm';
}

export interface NormalizedDependency {
  /** npm package name (may be scoped, e.g. "@react-native/metro-config"). */
  name: string;
  /** Resolved, concrete version (never a range). */
  version: string;
  /** True when listed in the root package.json dependencies/devDependencies. */
  isDirect: boolean;
  /** Convenience inverse of isDirect, kept explicit for the JSON output. */
  isTransitive: boolean;
  /**
   * `prod` if reachable through at least one non-dev dependency path,
   * `dev` if only reachable through devDependencies. The runtime app only ever
   * ships `prod` packages, so this lets reachability filter dev-only noise.
   */
  scope: DependencyScope;
  /**
   * A representative path from the root to this package, by package name,
   * e.g. ["<app>", "react-navigation", "lodash"]. Because npm hoists and
   * dedupes, a package can be reachable via many paths; this is one of them
   * (shortest found), not an exhaustive list.
   */
  pathInTree: string[];
}
