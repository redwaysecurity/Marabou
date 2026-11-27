import { describe, expect, it } from 'vitest';
import {
  mergeReachabilityReports,
  worseApproxDropReason,
} from '../../src/reachability/per-package/merge.js';
import { confirmedCount } from '../../src/reachability/confirmed.js';
import { confirmedView } from '../../src/reachability/confirmed.js';
import { formatReachabilitySummary } from '../../src/reachability/report.js';
import type { ReachabilityReport } from '../../src/reachability/index.js';
import type { ReachabilityFindingFull } from '../../src/reachability/index.js';

function finding(partial: Partial<ReachabilityFindingFull> = {}): ReachabilityFindingFull {
  return {
    advisoryId: 'GHSA-x',
    package: 'p',
    verdict: 'unknown',
    reason: 'r',
    targets: [],
    aliases: [],
    versionRange: '<1',
    installedVersions: ['0.9'],
    confirmed: false,
    informational: false,
    ...partial,
  };
}

function report(partial: Partial<ReachabilityReport> = {}): ReachabilityReport {
  return {
    project: '/proj',
    generatedAt: '2020-01-01T00:00:00Z',
    entryPoints: ['index.js'],
    scopeMode: 'include-packages',
    analysisReduced: true,
    includedPackages: ['p'],
    jelly: {
      analysisErrors: 0,
      analysisWarnings: 0,
      reachablePackages: 0,
      reachableUnresolvedCalls: 0,
      truncated: false,
      approx: false,
    },
    specCount: 1,
    applicableSpecCount: 1,
    summary: { reachable: 0, 'used-in-app': 0, unknown: 0, 'not-reachable': 0 },
    confirmedCount: 0,
    findings: [],
    ...partial,
  };
}

describe('mergeReachabilityReports', () => {
  const meta = { project: '/proj', entryPoints: ['index.js'], includedPackages: ['b', 'a'] };

  it('sums summary + confirmedCount and concatenates findings', () => {
    const a = report({
      includedPackages: ['a'],
      summary: { reachable: 1, 'used-in-app': 0, unknown: 2, 'not-reachable': 0 },
      confirmedCount: 1,
      findings: [
        finding({ package: 'a', verdict: 'reachable', confirmed: true }),
        finding({ package: 'a', verdict: 'unknown' }),
        finding({ package: 'a', verdict: 'unknown' }),
      ],
    });
    const b = report({
      includedPackages: ['b'],
      summary: { reachable: 0, 'used-in-app': 1, unknown: 0, 'not-reachable': 3 },
      confirmedCount: 0,
      findings: [
        finding({ package: 'b', verdict: 'used-in-app' }),
        ...Array.from({ length: 3 }, () => finding({ package: 'b', verdict: 'not-reachable' })),
      ],
    });

    const merged = mergeReachabilityReports([a, b], meta);
    expect(merged.summary).toEqual({ reachable: 1, 'used-in-app': 1, unknown: 2, 'not-reachable': 3 });
    expect(merged.confirmedCount).toBe(1);
    expect(merged.findings).toHaveLength(7);
    // confirmedCount must agree with the concatenated findings.
    expect(confirmedCount(merged.findings)).toBe(merged.confirmedCount);
    expect(merged.includedPackages).toEqual(['a', 'b']); // sorted union
    expect(merged.specCount).toBe(2);
    expect(merged.scopeMode).toBe('include-packages');
    expect(merged.analysisReduced).toBe(true);
  });

  it('maxes per-app-closure taint quantities but sums reaches', () => {
    const a = report({
      taint: { enabled: true, sourcesDetected: 99, reaches: 1, sourcesUnresolved: 2, filesSkipped: 1 },
    });
    const b = report({
      taint: { enabled: true, sourcesDetected: 99, reaches: 2, sourcesUnresolved: 0, filesSkipped: 3 },
    });
    const merged = mergeReachabilityReports([a, b], meta);
    expect(merged.taint).toEqual({
      enabled: true,
      // No sub-report recorded a scope → the conservative reading, app-only.
      scope: 'app-only',
      sourcesDetected: 99, // maxed (same app closure, not summed)
      reaches: 3, // summed (per-finding)
      sourcesUnresolved: 2,
      filesSkipped: 3,
    });
  });

  /**
   * Provenance must report the SHALLOWEST depth any package ran with. Claiming the
   * deepest would overstate the analysis for the packages that only got the
   * app-only pass — and the whole point of recording the scope is that a
   * `no-path` must never look deeper than it actually was.
   */
  it('reports the shallowest taint scope across sub-reports', () => {
    const deep = report({
      taint: { enabled: true, scope: 'include-packages', sourcesDetected: 5, reaches: 1 },
    });
    const shallow = report({
      taint: { enabled: true, scope: 'app-only', sourcesDetected: 5, reaches: 0 },
    });
    expect(mergeReachabilityReports([deep, shallow], meta).taint?.scope).toBe('app-only');
    // All deep → the deep label is earned.
    expect(mergeReachabilityReports([deep, deep], meta).taint?.scope).toBe('include-packages');
  });

  it('omits taint when no sub-report ran it', () => {
    const merged = mergeReachabilityReports([report(), report()], meta);
    expect(merged.taint).toBeUndefined();
  });

  it('preserves a -1 (unknown) reachableUnresolvedCalls rather than summing', () => {
    const a = report({ jelly: { ...report().jelly, reachableUnresolvedCalls: 5 } });
    const b = report({ jelly: { ...report().jelly, reachableUnresolvedCalls: -1 } });
    const merged = mergeReachabilityReports([a, b], meta);
    expect(merged.jelly.reachableUnresolvedCalls).toBe(-1);
  });

  it('ORs truncated/approx and sums the other jelly counters', () => {
    const a = report({ jelly: { ...report().jelly, analysisWarnings: 3, truncated: true, approx: false } });
    const b = report({ jelly: { ...report().jelly, analysisWarnings: 4, truncated: false, approx: true } });
    const merged = mergeReachabilityReports([a, b], meta);
    expect(merged.jelly.analysisWarnings).toBe(7);
    expect(merged.jelly.truncated).toBe(true);
    expect(merged.jelly.approx).toBe(true);
  });

  it('drops callGraph (per-scope subgraphs do not compose)', () => {
    const a = report({ callGraph: { files: [], functions: [], calls: [] } as never });
    const merged = mergeReachabilityReports([a], meta);
    expect(merged.callGraph).toBeUndefined();
  });

  it('empty input yields a valid zero report that renders', () => {
    const merged = mergeReachabilityReports([], { project: '/p', entryPoints: [], includedPackages: [] });
    expect(merged.findings).toEqual([]);
    expect(merged.confirmedCount).toBe(0);
    expect(merged.applicableSpecCount).toBe(0);
    expect(merged.summary).toEqual({ reachable: 0, 'used-in-app': 0, unknown: 0, 'not-reachable': 0 });
    // Consumable by the presentation layer unchanged.
    const view = confirmedView(merged, false);
    expect(() => formatReachabilitySummary(view)).not.toThrow();
  });
});

describe('app-closure findings are not multiplied per fork', () => {
  // Spec-less built-in sinks (RN URL-open / WebView-inject, DOM-XSS) come from the
  // APP CLOSURE, which every fork rescans identically — unlike advisory findings,
  // which are partitioned by package. Concatenating them multiplied one finding by
  // the fork count: measured on rocketchat-rn as MARABOU-RN-OPEN-URL appearing 26
  // times for the same 2 sink sites, taking confirmedCount from 1 to 26 and with it
  // the exit-3 CI gate.
  const builtin = (sinks: Array<{ file: string; line: number }>) =>
    finding({
      advisoryId: 'MARABOU-RN-OPEN-URL',
      package: '<linking>',
      verdict: 'used-in-app',
      versionRange: '',
      installedVersions: [],
      confirmed: true,
      taint: { status: 'reaches', sinks } as ReachabilityFindingFull['taint'],
    });

  const forkReport = (f: ReachabilityFindingFull) =>
    report({
      findings: [f],
      summary: { reachable: 0, 'used-in-app': 1, unknown: 0, 'not-reachable': 0 },
      confirmedCount: 1,
    });

  const merge = (reports: ReachabilityReport[]) =>
    mergeReachabilityReports(reports, { project: '/proj', entryPoints: [], includedPackages: [] });

  it('collapses the identical built-in finding emitted by every fork', () => {
    const sinks = [
      { file: 'a.tsx', line: 55 },
      { file: 'b.tsx', line: 99 },
    ];
    const merged = merge([forkReport(builtin(sinks)), forkReport(builtin(sinks)), forkReport(builtin(sinks))]);
    expect(merged.findings).toHaveLength(1);
    expect(merged.confirmedCount).toBe(1);
    expect(merged.summary['used-in-app']).toBe(1);
  });

  it('keeps built-in findings that report DIFFERENT sink sites', () => {
    // Dropping a real finding is the one error this must not make.
    const merged = merge([
      forkReport(builtin([{ file: 'a.tsx', line: 55 }])),
      forkReport(builtin([{ file: 'c.tsx', line: 12 }])),
    ]);
    expect(merged.findings).toHaveLength(2);
    expect(merged.confirmedCount).toBe(2);
  });

  it('never dedupes advisory findings, which are partitioned per package', () => {
    const merged = merge([
      forkReport(finding({ advisoryId: 'GHSA-a', package: 'lodash', verdict: 'used-in-app', confirmed: true })),
      forkReport(finding({ advisoryId: 'GHSA-a', package: 'axios', verdict: 'used-in-app', confirmed: true })),
    ]);
    expect(merged.findings).toHaveLength(2);
    expect(merged.confirmedCount).toBe(2);
  });
});

describe('worseApproxDropReason — one cause for a merged run', () => {
  it('keeps whichever side is defined', () => {
    expect(worseApproxDropReason(undefined, 'timeout')).toBe('timeout');
    expect(worseApproxDropReason('timeout', undefined)).toBe('timeout');
    expect(worseApproxDropReason(undefined, undefined)).toBeUndefined();
  });

  it('lets a HOST out-of-memory outrank a per-package timeout', () => {
    // The merged report shows one cause, and os-oom's remedy (lower the
    // footprint) contradicts the others. Showing "timeout" over a host OOM would
    // send the analyst to raise a budget on a machine already out of RAM.
    expect(worseApproxDropReason('timeout', 'os-oom')).toBe('os-oom');
    expect(worseApproxDropReason('os-oom', 'heap-cap')).toBe('os-oom');
    expect(worseApproxDropReason('native-abort', 'os-oom')).toBe('os-oom');
  });

  it('is symmetric — merge order must not change the reported cause', () => {
    const kinds = ['os-oom', 'heap-cap', 'native-abort', 'timeout', 'unknown'] as const;
    for (const a of kinds)
      for (const b of kinds)
        expect(worseApproxDropReason(a, b)).toBe(worseApproxDropReason(b, a));
  });

  it('prefers a real cause over "unknown"', () => {
    expect(worseApproxDropReason('unknown', 'timeout')).toBe('timeout');
  });
});
