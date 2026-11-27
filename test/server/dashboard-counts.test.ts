import { describe, expect, it } from 'vitest';
import type { ReachabilityReport } from '../../src/reachability/index.js';
import { FakeRepo } from './fake-repo.js';

/** A report with one CONFIRMED finding (reachable + taint reaches) and two that
 * are not confirmed (used-in-app without taint; unknown). */
function report(): ReachabilityReport {
  const base = { reason: 'r', targets: [], aliases: [] as string[], versionRange: '<1', installedVersions: ['1.0.0'] };
  return {
    project: '/app',
    generatedAt: new Date().toISOString(),
    entryPoints: ['index.ts'],
    scopeMode: 'include-packages',
    analysisReduced: true,
    jelly: { analysisErrors: 0, analysisWarnings: 0, reachablePackages: 1, reachableUnresolvedCalls: 0, truncated: false, approx: true },
    specCount: 3,
    applicableSpecCount: 3,
    summary: { reachable: 1, 'used-in-app': 1, unknown: 1, 'not-reachable': 0 },
    confirmedCount: 1,
    findings: [
      { ...base, package: 'axios', advisoryId: 'GHSA-a', verdict: 'reachable', confirmed: true,
        taint: { status: 'reaches', sources: ['TextInput'], reason: 'flow', sinks: [] } },
      { ...base, package: 'lodash', advisoryId: 'GHSA-b', verdict: 'used-in-app', confirmed: false,
        taint: { status: 'no-path', sources: [], reason: 'no path' } },
      { ...base, package: 'tar', advisoryId: 'GHSA-c', verdict: 'unknown', confirmed: false },
    ],
  } as ReachabilityReport;
}

describe('listProjects confirmedCount (dashboard)', () => {
  it('counts only confirmed-exploitable findings', async () => {
    const repo = new FakeRepo();
    const project = await repo.upsertProject('app', '/app');
    const analysisId = await repo.createAnalysis(project.id, 'axios');
    await repo.completeAnalysis(analysisId, report());

    const [row] = await repo.listProjects();
    expect(row?.confirmedCount).toBe(1); // only the axios reachable+reaches finding
  });

  it('is 0 for a project with no analyses', async () => {
    const repo = new FakeRepo();
    const project = await repo.upsertProject('empty', '/empty');
    const [row] = await repo.listProjects();
    expect(row?.id).toBe(project.id);
    expect(row?.confirmedCount).toBe(0);
  });
});
