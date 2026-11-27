import { APP_PACKAGE_SENTINEL, type InventoryReport } from '../../core/index.js';
import { callerPackages, type ReverseDepEdges } from '../dep-graph.js';
import { isApplicable, type ReachabilityReport, type VulnerableFunctionSpec } from '../index.js';
import { notLoadedByClosureReason } from '../analysis/verdict.js';

/**
 * How precisely a package can be analyzed:
 *  - `function`: a curated VulnerableFunctionSpec pinpoints the vulnerable API.
 *  - `package`:  no curated spec, so Marabou synthesizes a package-level pattern
 *               (`import <pkg>`) and reports whether the *vulnerable package* is
 *               reachable — a coarser but still useful signal.
 */
export type AnalysisPrecision = 'function' | 'package';

/**
 * A package is "dev-only" when every one of its OSV-flagged entries is reachable
 * only through devDependencies. Such packages are not in the app's runtime
 * bundle, so their vulnerable code cannot run at runtime. Requires OSV data
 * (filters on flagged vulnerabilities) — the server has it.
 */
export function packageScope(inventory: InventoryReport, pkg: string): 'prod' | 'dev' {
  const entries = inventory.dependencies.filter((d) => d.name === pkg && d.vulnerabilities.length > 0);
  return entries.length > 0 && entries.every((d) => d.scope === 'dev') ? 'dev' : 'prod';
}

/**
 * Dev-only classification WITHOUT OSV data: dev iff every graph entry for the
 * package is dev-scoped. Used by the CLI, which runs inventory with `skipOsv`
 * (no `vulnerabilities` to filter on) and drives analysis from the specs instead.
 */
export function packageScopeByName(inventory: InventoryReport, pkg: string): 'prod' | 'dev' {
  const entries = inventory.dependencies.filter((d) => d.name === pkg);
  return entries.length > 0 && entries.every((d) => d.scope === 'dev') ? 'dev' : 'prod';
}

/**
 * The minimal set of packages to analyze to trace a package's RUNTIME
 * reachability: every package on a prod (runtime) dependency path to it, plus
 * the package itself. This is what "deep analyze" descends into — bounded per
 * package (one path at a time), which is the strategy that avoids the OOM of
 * full-mode analyzing the whole tree at once. Dev-only intermediates are
 * excluded (they aren't in the runtime bundle).
 */
export function prodPathPackages(inventory: InventoryReport, pkg: string): string[] {
  const set = new Set<string>();
  for (const d of inventory.dependencies) {
    if (d.name === pkg && d.scope === 'prod') {
      for (const p of d.pathInTree) if (p !== APP_PACKAGE_SENTINEL) set.add(p);
    }
  }
  set.add(pkg);
  return [...set];
}

/**
 * The analysis scope for a package: its prod path(s) UNION its potential callers.
 *
 * `prodPathPackages` alone is incomplete because `pathInTree` keeps only ONE path
 * per `name@version` — see `dep-graph.ts` for the `form-data`/`axios` case where
 * the real caller is dropped and the verdict falls from `reachable` to
 * `used-in-app`. The caller closure restores those parents.
 *
 * Dev-only packages are excluded from the caller side, matching the prod-only
 * filter on the path side: they are not in the runtime bundle, so analyzing them
 * spends memory (the binding constraint) with no reachable code to find.
 *
 * `rev` is optional so callers that cannot build it (no `node_modules`) degrade to
 * exactly today's behaviour rather than failing.
 */
export function analysisScopePackages(
  inventory: InventoryReport,
  rev: ReverseDepEdges | undefined,
  pkg: string,
): string[] {
  const scope = new Set(prodPathPackages(inventory, pkg));
  if (rev) {
    const isDevOnly = (name: string): boolean => packageScopeByName(inventory, name) === 'dev';
    for (const caller of callerPackages(rev, pkg, isDevOnly)) scope.add(caller);
  }
  return [...scope];
}

/**
 * Build a definitive not-reachable report for a package WITHOUT running Jelly —
 * one finding per advisory, all `not-reachable`. Shared by the Jelly-less
 * fast-paths (dev-only scope, static load-closure proof); both rest on a sound
 * Stage-1/static fact, so `analysisReduced` is false (not subject to downgrade).
 */
function packageNotReachableReport(
  pkg: string,
  projectPath: string,
  advisories: { advisoryId: string; aliases: string[] }[],
  installedVersions: string[],
  reason: string,
): ReachabilityReport {
  const findings = advisories.map((v) => ({
    advisoryId: v.advisoryId,
    package: pkg,
    verdict: 'not-reachable' as const,
    reason,
    targets: [],
    aliases: v.aliases,
    versionRange: '',
    installedVersions,
    // Not reachable ⇒ never confirmed.
    confirmed: false,
    // A package-presence conclusion (dev-only / load-closure), not a matched call.
    informational: true,
  }));
  return {
    project: projectPath,
    generatedAt: new Date().toISOString(),
    entryPoints: [],
    scopeMode: 'include-packages',
    analysisReduced: false,
    includedPackages: [pkg],
    jelly: { analysisErrors: 0, analysisWarnings: 0, reachablePackages: 0, reachableUnresolvedCalls: 0, truncated: false, approx: false, approxDropped: false },
    specCount: advisories.length,
    applicableSpecCount: advisories.length,
    summary: { reachable: 0, 'used-in-app': 0, unknown: 0, 'not-reachable': findings.length },
    confirmedCount: 0,
    findings,
  };
}

/** Reason string for a dev-only package's not-reachable report. */
function devOnlyReason(pkg: string): string {
  return (
    `"${pkg}" is a dev-only dependency (reachable only through devDependencies). It is not ` +
    `shipped in the app's runtime bundle, so its code cannot run at runtime — not reachable.`
  );
}

/**
 * Build a definitive not-reachable report for a dev-only package WITHOUT running
 * Jelly (advisories from OSV data — the server path).
 */
export function devOnlyReport(
  inventory: InventoryReport,
  pkg: string,
  projectPath: string,
): ReachabilityReport {
  const dep = inventory.dependencies.find((d) => d.name === pkg && d.vulnerabilities.length > 0);
  const advisories = (dep?.vulnerabilities ?? []).map((v) => ({
    advisoryId: v.osvId,
    aliases: v.aliases,
  }));
  const installedVersions = [
    ...new Set(inventory.dependencies.filter((d) => d.name === pkg).map((d) => d.version)),
  ];
  return packageNotReachableReport(pkg, projectPath, advisories, installedVersions, devOnlyReason(pkg));
}

/**
 * Dev-only not-reachable report driven by the SPECS (no OSV needed) — the CLI
 * path. Mirrors `devOnlyReport` but derives advisories from the specs, so it
 * works with a `skipOsv` inventory.
 */
export function devOnlyReportFromSpecs(
  pkg: string,
  projectPath: string,
  specs: VulnerableFunctionSpec[],
  installedVersions: string[],
): ReachabilityReport {
  const advisories = specs.map((s) => ({ advisoryId: s.advisoryId, aliases: s.aliases ?? [] }));
  return packageNotReachableReport(pkg, projectPath, advisories, installedVersions, devOnlyReason(pkg));
}

/**
 * Build a definitive not-reachable report for a package the app's static
 * import/require closure proves it CANNOT LOAD — WITHOUT the expensive Jelly
 * descent into the package's (often build-tooling) dependency path. The
 * fast-path counterpart of the in-engine `staticLoadProof`.
 */
export function staticLoadNotReachableReport(
  pkg: string,
  projectPath: string,
  specs: VulnerableFunctionSpec[],
  installedVersions: string[],
): ReachabilityReport {
  const advisories = specs.map((s) => ({ advisoryId: s.advisoryId, aliases: s.aliases ?? [] }));
  return packageNotReachableReport(
    pkg,
    projectPath,
    advisories,
    installedVersions,
    notLoadedByClosureReason(pkg),
  );
}

/**
 * A spec is "function-level" when any of its patterns targets a member of the
 * package (e.g. `call <lodash>.template`) rather than the bare package (e.g.
 * `import <lodash>`). Function-level specs pinpoint the vulnerable API.
 */
export function isFunctionLevel(spec: VulnerableFunctionSpec): boolean {
  const patterns = Array.isArray(spec.apiPattern) ? spec.apiPattern : [spec.apiPattern];
  return patterns.some((p) => />\s*\./.test(p));
}

/**
 * Every spec a user can CHOOSE to run for a package: curated in-range specs (one
 * per advisory). Only CURATED (uploaded/generated) in-range specs make a package
 * analyzable — there is no synthesized package-level fallback.
 */
export function choosableSpecsForPackage(
  projectSpecs: VulnerableFunctionSpec[],
  pkg: string,
  installed: string[],
): { spec: VulnerableFunctionSpec; source: 'curated' }[] {
  return projectSpecs
    .filter((s) => s.package === pkg && isApplicable(s, installed))
    .map((spec) => ({ spec, source: 'curated' as const }));
}

/**
 * Resolve the specs to actually run for a package. By default prefers curated
 * in-range function-level specs; `advisoryIds` runs exactly the selected specs.
 * Returns no specs when the package has no associated spec — the caller must then
 * refuse to analyze it (deep analyze requires a spec).
 */
export function resolveSpecsForPackage(
  projectSpecs: VulnerableFunctionSpec[],
  pkg: string,
  installed: string[],
  advisoryIds?: string[],
): { specs: VulnerableFunctionSpec[]; precision: AnalysisPrecision } {
  const choosable = choosableSpecsForPackage(projectSpecs, pkg, installed);
  let picked = choosable;
  if (advisoryIds && advisoryIds.length > 0) {
    const want = new Set(advisoryIds);
    picked = choosable.filter((c) => want.has(c.spec.advisoryId));
  } else {
    // Default auto-selection: prefer the function-level specs.
    const fn = choosable.filter((c) => isFunctionLevel(c.spec));
    if (fn.length > 0) picked = fn;
  }
  const specs = picked.map((c) => c.spec);
  return { specs, precision: specs.some(isFunctionLevel) ? 'function' : 'package' };
}
