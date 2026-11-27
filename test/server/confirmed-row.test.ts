import { describe, expect, it } from 'vitest';
import type { ReachabilityReport } from '../../src/reachability/index.js';
import { FakeRepo } from './fake-repo.js';

/** The DrizzleRepo and FakeRepo both derive VulnerabilityRow.confirmed the same
 * way (verdict reachable AND taint reaches). This exercises that derivation
 * hermetically through the in-memory repo. */
function reportWith(): ReachabilityReport {
  const base = {
    package: 'axios',
    reason: 'r',
    targets: [],
    aliases: [] as string[],
    versionRange: '<1.8.0',
    installedVersions: ['1.7.0'],
  };
  return {
    project: '/app',
    generatedAt: new Date().toISOString(),
    entryPoints: ['index.ts'],
    scopeMode: 'include-packages',
    analysisReduced: true,
    jelly: {
      analysisErrors: 0,
      analysisWarnings: 0,
      reachablePackages: 1,
      reachableUnresolvedCalls: 0,
      truncated: false,
      approx: true,
    },
    specCount: 3,
    applicableSpecCount: 3,
    summary: { reachable: 2, 'used-in-app': 0, unknown: 1, 'not-reachable': 0 },
    confirmedCount: 1,
    findings: [
      { ...base, advisoryId: 'CONFIRMED', verdict: 'reachable', confirmed: true,
        taint: { status: 'reaches', sources: ['TextInput'], reason: 'flow' } },
      // The real RN case: framework-mediated sink (used-in-app) + user input → confirmed.
      { ...base, advisoryId: 'USED-IN-APP-REACHES', verdict: 'used-in-app', confirmed: true,
        taint: { status: 'reaches', sources: ['TextInput'], reason: 'flow' } },
      { ...base, advisoryId: 'REACHABLE-NO-FLOW', verdict: 'reachable', confirmed: false,
        taint: { status: 'no-path', sources: ['TextInput'], reason: 'no flow' } },
      { ...base, advisoryId: 'UNKNOWN', verdict: 'unknown', confirmed: false },
    ],
  } as ReachabilityReport;
}

describe('VulnerabilityRow.confirmed (server derivation)', () => {
  it('marks only reachable + taint reaches as confirmed', async () => {
    const repo = new FakeRepo();
    const project = await repo.upsertProject('app', '/app');
    const analysisId = await repo.createAnalysis(project.id, 'axios');
    await repo.completeAnalysis(analysisId, reportWith());

    const rows = await repo.listVulnerabilities(project.id);
    const byId = new Map(rows.map((r) => [r.advisoryId, r]));

    expect(byId.get('CONFIRMED')!.confirmed).toBe(true);
    expect(byId.get('CONFIRMED')!.taintStatus).toBe('reaches');
    expect(byId.get('USED-IN-APP-REACHES')!.confirmed).toBe(true);
    expect(byId.get('REACHABLE-NO-FLOW')!.confirmed).toBe(false);
    expect(byId.get('REACHABLE-NO-FLOW')!.taintStatus).toBe('no-path');
    expect(byId.get('UNKNOWN')!.confirmed).toBe(false);
    expect(byId.get('UNKNOWN')!.taintStatus).toBeNull();
  });
});
