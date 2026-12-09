import type { ReachabilityReport, VulnerableFunctionSpec } from '../index.js';
import type { EntryPointError } from '../entrypoints/detect.js';
import { unknownReasonFor } from './verdict.js';

/**
 * The report for an app whose ENTRY POINT could not be determined: every
 * applicable spec is `unknown` with cause `no-entry-points`, and the detector's
 * message and hint are the reason. Nothing can be traced without an entry, but
 * the declared vulnerable packages are still there — an analysis that fails
 * outright persists nothing and the finding simply disappears (an RN library
 * declared without `react-native` in the corpus had its job error out). A
 * genuine error elsewhere still fails loudly; only the entry-point question is
 * answered this way.
 */
export function noEntryPointsReport(
  projectPath: string,
  /** Every spec the run loaded (for the counts). */
  specs: VulnerableFunctionSpec[],
  /** The version-gated subset — the findings. */
  applicable: VulnerableFunctionSpec[],
  installedVersions: Map<string, string[]>,
  err: EntryPointError,
  scopeMode: ReachabilityReport['scopeMode'] = 'include-packages',
): ReachabilityReport {
  const hint = err.hint ? ` ${err.hint}` : '';
  const findings = applicable.map((spec) => ({
    advisoryId: spec.advisoryId,
    package: spec.package,
    verdict: 'unknown' as const,
    reason:
      `No entry point could be determined for this app, so nothing can be traced: ${err.message}${hint} ` +
      `"${spec.package}" is installed at an affected version and is reported unknown rather than ` +
      `failing the analysis.`,
    targets: [],
    aliases: spec.aliases ?? [],
    versionRange: spec.versionRange,
    installedVersions: installedVersions.get(spec.package) ?? [],
    confirmed: false,
    // A real advisory on an installed package, not a package-presence note.
    informational: false,
    unknownReason: unknownReasonFor('no-entry-points'),
  }));
  return {
    project: projectPath,
    generatedAt: new Date().toISOString(),
    entryPoints: [],
    scopeMode,
    analysisReduced: true,
    includedPackages: [...new Set(applicable.map((s) => s.package))],
    jelly: { analysisErrors: 0, analysisWarnings: 0, reachablePackages: 0, reachableUnresolvedCalls: 0, truncated: false, approx: false, approxDropped: false },
    specCount: specs.length,
    applicableSpecCount: applicable.length,
    summary: { reachable: 0, 'used-in-app': 0, unknown: findings.length, 'not-reachable': 0 },
    confirmedCount: 0,
    findings,
  };
}
