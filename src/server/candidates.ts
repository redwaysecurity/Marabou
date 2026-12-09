import { type InventoryReport, type Severity, type VulnerableDependency } from '../core/index.js';
import { apiPatternFor, isClientFactoryLib } from '../inventory/gen-specs.js';
import { type VulnerableFunctionSpec } from '../reachability/index.js';
import {
  type AnalysisPrecision,
  choosableSpecsForPackage,
  isFunctionLevel,
  packageScope,
  resolveSpecsForPackage,
} from '../reachability/per-package/scope.js';

// Re-export the per-package scoping/report helpers from their shared home so the
// server keeps importing them from `candidates.js` where convenient.
export {
  type AnalysisPrecision,
  choosableSpecsForPackage,
  devOnlyReport,
  isFunctionLevel,
  analysisScopePackages,
  analysisScope,
  configNamedPackages,
  packageScope,
  packageScopeByName,
  prodPathPackages,
  resolveSpecsForPackage,
  staticLoadNotReachableReport,
} from '../reachability/per-package/scope.js';

/** One advisory (OSV record) attached to a candidate package. */
export interface CandidateAdvisory {
  advisoryId: string;
  aliases: string[];
  summary: string;
  /** Qualitative severity, for prioritization (colors the advisory pill). */
  severity: Severity;
}

/** One spec the user can pick to drive a package's deep analysis. */
export interface CandidateSpec {
  /** Advisory id — the stable selection key (unique per package). */
  advisoryId: string;
  aliases: string[];
  /** `function` when this spec pinpoints the vulnerable API, else `package`. */
  precision: AnalysisPrecision;
  /** `curated` (a project spec) or `synthesized` (a coarse package-level pattern). */
  source: 'curated' | 'synthesized';
}

/** A vulnerable package the UI can offer for per-package reachability analysis. */
export interface Candidate {
  package: string;
  /** Installed versions of this package found in the lockfile. */
  installedVersions: string[];
  /** OSV advisories flagged for this package. */
  advisories: CandidateAdvisory[];
  /**
   * The specs the user can choose from for this package's deep analysis (curated
   * in-range specs, one per advisory; or synthesized package-level specs when
   * none is curated). Deep analyze runs ALL applicable by default, or only the
   * selected advisory(ies).
   */
  specs: CandidateSpec[];
  /**
   * `dev` when the package is reachable ONLY through devDependencies — it is not
   * shipped in the runtime bundle, so its analysis is a definitive not-reachable.
   */
  scope: 'prod' | 'dev';
  /** True when a curated, in-range spec exists (function-level precision). */
  hasCuratedSpec: boolean;
  precision: AnalysisPrecision;
  /**
   * Every OSV-flagged installed package is analyzable — with a curated spec when
   * one exists, otherwise a synthesized package-level pattern.
   */
  analyzable: boolean;
  /**
   * Confirmed-exploitable findings for this package from the latest deep analysis
   * (reachable/used-in-app + taint reaches). 0 until the package is analyzed.
   */
  confirmedCount: number;
  /**
   * Reachable findings from the latest deep analysis (verdict reachable or
   * used-in-app) — what the scan determined; human exploitability confirmation
   * (VEX) happens later. 0 until the package is analyzed.
   */
  reachableCount: number;
  /** Undetermined findings (verdict `unknown`) — reachability couldn't be decided. */
  unknownCount: number;
}

/**
 * Synthesize package-level specs from a dependency's OSV advisories: one coarse
 * spec per advisory matching any import of the package. The version range is
 * permissive because OSV already confirmed the installed version is affected.
 */
export function coarseSpecsForDep(dep: VulnerableDependency): VulnerableFunctionSpec[] {
  // For a known HTTP-client-factory lib (axios, …) emit the request + instance
  // (`create().method`) patterns — Jelly resolves configured clients only with the
  // instance form. Otherwise the coarse package-level import.
  const clientLib = isClientFactoryLib(dep.name);
  const apiPattern = apiPatternFor(dep.name);
  return dep.vulnerabilities.map((v) => ({
    advisoryId: v.osvId,
    aliases: v.aliases,
    package: dep.name,
    versionRange: '>=0.0.0',
    apiPattern,
    vulnerableSymbol: clientLib
      ? `${dep.name} — HTTP client request (incl. configured create() instances)`
      : `${dep.name} — package-level (any reachable import of the vulnerable package)`,
  }));
}

/**
 * Build the per-package candidate list by joining OSV-flagged dependencies with
 * curated specs and installed versions. Pure and trivially testable. A package is
 * `analyzable` ONLY when it has an associated (curated/uploaded) in-range spec —
 * deep analyze requires a spec.
 */
export function deriveCandidates(
  inventory: InventoryReport,
  specs: VulnerableFunctionSpec[],
  installedVersions: Map<string, string[]>,
  confirmedByPackage: Map<string, number> = new Map(),
  reachableByPackage: Map<string, number> = new Map(),
  unknownByPackage: Map<string, number> = new Map(),
): Candidate[] {
  // Group OSV-flagged dependencies by package, collecting advisories.
  const advisoriesByPackage = new Map<string, Map<string, CandidateAdvisory>>();
  for (const dep of inventory.dependencies) {
    if (dep.vulnerabilities.length === 0) continue;
    let byId = advisoriesByPackage.get(dep.name);
    if (!byId) advisoriesByPackage.set(dep.name, (byId = new Map()));
    for (const vuln of dep.vulnerabilities) {
      if (!byId.has(vuln.osvId)) {
        byId.set(vuln.osvId, {
          advisoryId: vuln.osvId,
          aliases: vuln.aliases,
          summary: vuln.summary,
          severity: vuln.severity ?? 'unknown',
        });
      }
    }
  }

  const candidates: Candidate[] = [];
  for (const [pkg, byId] of advisoriesByPackage) {
    const installed = installedVersions.get(pkg) ?? [];
    const choosable = choosableSpecsForPackage(specs, pkg, installed);
    const { precision } = resolveSpecsForPackage(specs, pkg, installed);
    // The dropdown lists the package's associated (curated/uploaded) specs. A
    // package with none has an empty list and is NOT analyzable — upload a spec
    // (project or global library) to enable deep analyze.
    const candidateSpecs: CandidateSpec[] = choosable.map(({ spec, source }) => ({
      advisoryId: spec.advisoryId,
      aliases: spec.aliases ?? [],
      precision: isFunctionLevel(spec) ? 'function' : 'package',
      source,
    }));
    candidates.push({
      package: pkg,
      installedVersions: installed,
      advisories: [...byId.values()],
      specs: candidateSpecs,
      scope: packageScope(inventory, pkg),
      hasCuratedSpec: precision === 'function',
      precision,
      analyzable: candidateSpecs.length > 0,
      confirmedCount: confirmedByPackage.get(pkg) ?? 0,
      reachableCount: reachableByPackage.get(pkg) ?? 0,
      unknownCount: unknownByPackage.get(pkg) ?? 0,
    });
  }

  // Curated (function-level) first, then alphabetical.
  candidates.sort(
    (a, b) =>
      Number(b.hasCuratedSpec) - Number(a.hasCuratedSpec) || a.package.localeCompare(b.package),
  );
  return candidates;
}

/**
 * Sentinel "packages" of the spec-less BUILT-IN checks (`runReachability` emits
 * these without an inventory dependency): DOM-XSS and the RN WebView-injection /
 * URL-open sinks. They are real confirmed-exploitable findings but have no npm
 * package, so `deriveCandidates` (inventory-driven) never lists them — which made
 * a project's candidate table under-count vs the dashboard card and the triage
 * list, both of which count every finding.
 */
export const BUILTIN_SENTINELS = new Set(['<dom>', '<webview>', '<linking>']);

/**
 * Synthesize candidate rows for the built-in checks that produced findings, so the
 * project page reflects them too. NOT analyzable (the check is always-on; there is
 * no per-package deep-analyze and no spec to choose), so the UI shows the finding
 * pills but no analyze action. `reachableCount` includes the confirmed ones (same
 * contract as `deriveCandidates`, so the web's `reachable - confirmed` split holds).
 */
export function builtinCandidates(
  vulns: Array<{
    package: string;
    advisoryId: string;
    aliases?: string[];
    verdict: string;
    confirmed?: boolean;
  }>,
): Candidate[] {
  const byPkg = new Map<string, Candidate>();
  for (const v of vulns) {
    if (!BUILTIN_SENTINELS.has(v.package)) continue;
    let c = byPkg.get(v.package);
    if (!c)
      byPkg.set(
        v.package,
        (c = {
          package: v.package,
          installedVersions: [],
          advisories: [],
          specs: [],
          scope: 'prod',
          hasCuratedSpec: false,
          precision: 'package',
          analyzable: false,
          confirmedCount: 0,
          reachableCount: 0,
          unknownCount: 0,
        }),
      );
    if (!c.advisories.some((a) => a.advisoryId === v.advisoryId))
      c.advisories.push({
        advisoryId: v.advisoryId,
        aliases: v.aliases ?? [],
        summary: '',
        severity: 'unknown',
      });
    if (v.confirmed) c.confirmedCount++;
    if (v.verdict === 'reachable' || v.verdict === 'used-in-app') c.reachableCount++;
    else if (v.verdict === 'unknown') c.unknownCount++;
  }
  return [...byPkg.values()].sort((a, b) => a.package.localeCompare(b.package));
}
