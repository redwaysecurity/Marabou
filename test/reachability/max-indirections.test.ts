import { describe, expect, it } from 'vitest';
import { DEFAULT_MAX_INDIRECTIONS, effectiveMaxIndirections } from '../../src/reachability/index.js';
import { mergeReachabilityReports } from '../../src/reachability/per-package/merge.js';
import type { ReachabilityReport } from '../../src/reachability/index.js';

/**
 * ONE fixpoint bound for both surfaces. The server always applied
 * `DEFAULT_MAX_INDIRECTIONS`; the CLI ran unbounded unless told otherwise, and
 * the 2026-12-02 CLI-vs-web audit traced every taint-level difference between
 * them to that gap (semver CVE-2022-25883 no-path vs reaches, immutable
 * CVE-2026-59880 reaches vs unknown). The rule now lives in the engine module
 * both import, and the value a run used travels in `jelly.maxIndirections`.
 */
describe('effectiveMaxIndirections — the shared default', () => {
  it('is the server default when nothing is requested or stored', () => {
    expect(effectiveMaxIndirections(undefined)).toBe(DEFAULT_MAX_INDIRECTIONS);
    expect(effectiveMaxIndirections(undefined, null)).toBe(DEFAULT_MAX_INDIRECTIONS);
  });
  it('spells 0 as "no bound" (undefined), never as a zero-round fixpoint', () => {
    expect(effectiveMaxIndirections(0)).toBeUndefined();
    expect(effectiveMaxIndirections(0, 10)).toBeUndefined();
    expect(effectiveMaxIndirections(undefined, 0)).toBeUndefined();
  });
  it('request wins over the stored value, which wins over the default', () => {
    expect(effectiveMaxIndirections(5, 10)).toBe(5);
    expect(effectiveMaxIndirections(undefined, 10)).toBe(10);
    expect(effectiveMaxIndirections(2)).toBe(2);
  });
  it('ignores a non-integer or negative request', () => {
    expect(effectiveMaxIndirections(1.5)).toBe(DEFAULT_MAX_INDIRECTIONS);
    expect(effectiveMaxIndirections(-1)).toBe(DEFAULT_MAX_INDIRECTIONS);
  });
});

function sub(pkg: string, jelly: Partial<ReachabilityReport['jelly']>): ReachabilityReport {
  return {
    project: '/app',
    generatedAt: '2020-01-01T00:00:00Z',
    entryPoints: [],
    scopeMode: 'include-packages',
    analysisReduced: true,
    includedPackages: [pkg],
    jelly: { analysisErrors: 0, analysisWarnings: 0, reachablePackages: 0, reachableUnresolvedCalls: 0, truncated: false, approx: false, approxDropped: false, ...jelly },
    specCount: 0,
    applicableSpecCount: 0,
    summary: { reachable: 0, 'used-in-app': 0, unknown: 0, 'not-reachable': 0 },
    confirmedCount: 0,
    findings: [],
  };
}

describe('the merged report carries the bound the forks ran with', () => {
  it('takes it from the first sub-report that ran Jelly; fast paths carry none', () => {
    const merged = mergeReachabilityReports(
      [sub('dev-only', {}), sub('lodash', { maxIndirections: 3 }), sub('axios', { maxIndirections: 3 })],
      { project: '/app', entryPoints: [], includedPackages: ['dev-only', 'lodash', 'axios'] },
    );
    expect(merged.jelly.maxIndirections).toBe(3);
  });
  it('keeps "unbounded" (null) distinct from "no Jelly run" (absent)', () => {
    expect(mergeReachabilityReports([sub('a', { maxIndirections: null })], { project: '/app', entryPoints: [], includedPackages: ['a'] }).jelly.maxIndirections).toBeNull();
    expect(mergeReachabilityReports([sub('a', {})], { project: '/app', entryPoints: [], includedPackages: ['a'] }).jelly.maxIndirections).toBeUndefined();
  });
});
