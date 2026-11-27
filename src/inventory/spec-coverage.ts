import semver from 'semver';
import type {
  InventoryReport,
  Severity,
  SpecCoverage,
  SpecGap,
  VulnerableDependency,
} from '../core/index.js';

/**
 * Spec COVERAGE — which OSV advisories the spec library can actually answer for.
 *
 * Stage 1 finds "package P at version V has advisory A". Stage 2 can only decide
 * reachability for an advisory it has a spec for; an advisory with no spec is
 * silently absent from every reachability report, which reads exactly like "not
 * a problem". This module makes that absence explicit.
 *
 * LAYERING: `inventory/` must never import `reachability/`, so specs arrive as
 * `SpecRef`, a structural subset that `VulnerableFunctionSpec` already satisfies.
 * Callers on both surfaces pass their real specs straight in.
 *
 * COMPUTED LIVE, never snapshotted. Coverage is a fact about the spec library at
 * the moment you ask, not about the scan — writing a spec must close the gap
 * without re-running OSV. This mirrors how the web joins a finding's
 * `description` from the effective spec at read time.
 */

/** The parts of a spec that decide whether it covers an advisory. */
export interface SpecRef {
  package: string;
  advisoryId: string;
  aliases?: string[];
  versionRange: string;
}

/**
 * The two gap reasons (`SpecGapReason` in `core/`) mean different work:
 *  - `no-spec`          — nothing names this (package, advisory). Author a spec.
 *  - `version-mismatch` — a spec names it, but its `versionRange` excludes the
 *    INSTALLED version, so Stage 2's version gate drops it and the advisory goes
 *    unanalyzed just the same. Widen the existing range instead.
 */

export interface SpecCoverageOptions {
  /** Ignore transitive dependencies. */
  directOnly?: boolean;
  /** Ignore dev-only dependencies (they never ship in the runtime bundle). */
  prodOnly?: boolean;
}

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  unknown: 4,
};

/**
 * Every id an advisory answers to, upper-cased.
 *
 * Matching on the id SET rather than one field is required in both directions:
 * OSV returns `GHSA-j8xg-fqg3-53r7` with `CVE-2023-26115` as an alias, while a
 * spec may be authored under either one. Comparing `osvId` to `advisoryId` alone
 * would report a gap for an advisory that IS covered, under its other name.
 */
function idSet(ids: (string | undefined)[]): Set<string> {
  const out = new Set<string>();
  for (const id of ids) if (id) out.add(id.toUpperCase());
  return out;
}

function intersects(a: Set<string>, b: Set<string>): boolean {
  for (const x of a) if (b.has(x)) return true;
  return false;
}

/**
 * Whether `installed` falls inside a spec's affected range. Mirrors Stage 2's
 * `isApplicable`: an UNPARSEABLE range counts as applicable, because the
 * over-approximation contract forbids silently dropping a possible vulnerability
 * — and here that means we must not report a gap that Stage 2 would in fact run.
 */
function rangeCovers(versionRange: string, installed: string[]): boolean {
  if (!semver.validRange(versionRange)) return true;
  return installed.some((v) => {
    const coerced = semver.valid(v) ?? semver.coerce(v)?.version;
    return coerced ? semver.satisfies(coerced, versionRange, { includePrerelease: true }) : false;
  });
}

function included(dep: VulnerableDependency, opts: SpecCoverageOptions): boolean {
  if (opts.directOnly && !dep.isDirect) return false;
  if (opts.prodOnly && dep.scope !== 'prod') return false;
  return true;
}

/**
 * Join Stage 1's OSV hits against the spec library and report what is NOT covered.
 *
 * One entry per (package, advisory) — an advisory affecting the same package at
 * two installed versions is ONE gap listing both versions, because one spec
 * closes it.
 */
export function computeSpecCoverage(
  report: InventoryReport,
  specs: SpecRef[],
  opts: SpecCoverageOptions = {},
): SpecCoverage {
  // Group the OSV hits by (package, advisory), collecting the affected versions.
  interface Acc {
    dep: VulnerableDependency;
    versions: Set<string>;
    advisoryIds: Set<string>;
    aliases: string[];
    osvId: string;
    summary: string;
    severity: Severity;
    scope: 'prod' | 'dev';
    isDirect: boolean;
  }
  const byKey = new Map<string, Acc>();
  for (const dep of report.dependencies) {
    if (dep.vulnerabilities.length === 0 || !included(dep, opts)) continue;
    for (const v of dep.vulnerabilities) {
      const key = `${dep.name}\0${v.osvId}`;
      let acc = byKey.get(key);
      if (!acc) {
        byKey.set(key, (acc = {
          dep,
          versions: new Set(),
          advisoryIds: idSet([v.osvId, ...v.aliases]),
          aliases: v.aliases,
          osvId: v.osvId,
          summary: v.summary,
          severity: v.severity ?? 'unknown',
          scope: dep.scope,
          isDirect: dep.isDirect,
        }));
      }
      acc.versions.add(dep.version);
      // A package can be installed twice at different scopes/depths; keep the
      // WIDEST claim (prod beats dev, direct beats transitive) so a gap is never
      // understated as dev-only when a prod copy is also affected.
      if (dep.scope === 'prod') acc.scope = 'prod';
      if (dep.isDirect) acc.isDirect = true;
    }
  }

  // Index the specs by package once — a library of a few hundred specs against a
  // tree of a few thousand deps otherwise costs a full scan per advisory.
  const specsByPackage = new Map<string, SpecRef[]>();
  for (const s of specs) {
    let list = specsByPackage.get(s.package);
    if (!list) specsByPackage.set(s.package, (list = []));
    list.push(s);
  }

  const gaps: SpecGap[] = [];
  let covered = 0;
  for (const acc of byKey.values()) {
    const versions = [...acc.versions].sort();
    const forPackage = specsByPackage.get(acc.dep.name) ?? [];
    const naming = forPackage.filter((s) => intersects(idSet([s.advisoryId, ...(s.aliases ?? [])]), acc.advisoryIds));
    const usable = naming.filter((s) => rangeCovers(s.versionRange, versions));

    if (usable.length > 0) {
      covered++;
      continue;
    }
    const cve = acc.aliases.find((a) => a.toUpperCase().startsWith('CVE-'));
    gaps.push({
      package: acc.dep.name,
      versions,
      advisoryId: acc.osvId,
      aliases: acc.aliases,
      ...(cve ? { cve } : {}),
      summary: acc.summary,
      severity: acc.severity,
      scope: acc.scope,
      isDirect: acc.isDirect,
      reason: naming.length > 0 ? 'version-mismatch' : 'no-spec',
      ...(naming.length > 0 ? { specVersionRanges: naming.map((s) => s.versionRange) } : {}),
    });
  }

  gaps.sort(
    (a, b) =>
      SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] ||
      a.package.localeCompare(b.package) ||
      a.advisoryId.localeCompare(b.advisoryId),
  );
  return { total: byKey.size, covered, gaps };
}
