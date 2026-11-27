import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runPerPackageReachability } from '../../src/reachability/per-package/orchestrator.js';
import type { ForkRunner } from '../../src/reachability/per-package/fork-runner.js';
import type { PackageAnalysisParams } from '../../src/reachability/per-package/protocol.js';
import type { ReachabilityReport } from '../../src/reachability/index.js';

const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/rn-vulnerable-app',
);
const specs = path.join(fixture, 'specs.yaml');

/** Canned per-package report the fake fork returns (no real Jelly). */
function canned(pkg: string): ReachabilityReport {
  return {
    project: fixture,
    generatedAt: '2020-01-01T00:00:00Z',
    entryPoints: ['index.js'],
    scopeMode: 'include-packages',
    analysisReduced: true,
    includedPackages: [pkg],
    jelly: { analysisErrors: 0, analysisWarnings: 1, reachablePackages: 1, reachableUnresolvedCalls: 0, truncated: false, approx: true },
    specCount: 3,
    applicableSpecCount: 3,
    summary: { reachable: 1, 'used-in-app': 0, unknown: 1, 'not-reachable': 0 },
    confirmedCount: 0,
    findings: [
      { advisoryId: 'GHSA-35jh-r3h4-6jhm', package: pkg, verdict: 'reachable', reason: 'r', targets: [], aliases: [], versionRange: '<4.17.21', installedVersions: ['4.17.15'], confirmed: false, informational: false },
      { advisoryId: 'MARABOU-DEMO-CLONEDEEP', package: pkg, verdict: 'unknown', reason: 'r', targets: [], aliases: [], versionRange: '<4.17.21', installedVersions: ['4.17.15'], confirmed: false, informational: false },
    ],
  };
}

describe('runPerPackageReachability (fake fork — no Jelly)', () => {
  it('forks the loaded prod package with its prod-path scope and merges the result', async () => {
    const calls: PackageAnalysisParams[] = [];
    const fakeFork: ForkRunner = (params) => {
      calls.push(params);
      return Promise.resolve(canned(params.package));
    };

    const report = await runPerPackageReachability({
      projectPath: fixture,
      specsPath: specs,
      taint: false,
      forkRunner: fakeFork,
    });

    // lodash is the only spec'd + loaded package → exactly one fork.
    expect(calls).toHaveLength(1);
    expect(calls[0]!.package).toBe('lodash');
    expect(calls[0]!.includePackages).toContain('lodash');
    // All three lodash specs are handed to the one fork.
    expect(calls[0]!.specs).toHaveLength(3);

    // Merged report reflects the canned sub-report.
    expect(report.scopeMode).toBe('include-packages');
    expect(report.includedPackages).toEqual(['lodash']);
    expect(report.summary).toEqual({ reachable: 1, 'used-in-app': 0, unknown: 1, 'not-reachable': 0 });
    expect(report.findings).toHaveLength(2);
  });

  it('returns a valid zero report when no spec is applicable', async () => {
    const fakeFork: ForkRunner = () => {
      throw new Error('fork should not be called');
    };
    const report = await runPerPackageReachability({
      projectPath: fixture,
      // A spec for a package that is not installed → version-gated out, no fork.
      specs: [{ advisoryId: 'GHSA-z', aliases: [], package: 'not-installed-pkg', versionRange: '<1', apiPattern: 'call <not-installed-pkg>.x' }],
      forkRunner: fakeFork,
    });
    expect(report.findings).toEqual([]);
    expect(report.summary['not-reachable']).toBe(0);
    expect(report.confirmedCount).toBe(0);
  });
});
