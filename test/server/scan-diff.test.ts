import { describe, expect, it } from 'vitest';
import type { InventoryReport } from '../../src/core/index.js';
import type { ReachabilityReport } from '../../src/reachability/index.js';
import { FakeRepo } from './fake-repo.js';

const inventory = { lockfileType: 'npm', dependencyCount: 1, vulnerableCount: 1 } as InventoryReport;

const finding = (
  pkg: string,
  advisoryId: string,
  verdict: string,
  taintStatus: 'reaches' | 'no-path' | 'unknown' | null,
  confirmed: boolean,
) => ({
  package: pkg,
  advisoryId,
  verdict,
  confirmed,
  reason: 'r',
  targets: [],
  aliases: [] as string[],
  versionRange: '<1',
  installedVersions: ['1.0.0'],
  ...(taintStatus ? { taint: { status: taintStatus, sources: [], reason: 'x' } } : {}),
});

const report = (findings: unknown[]): ReachabilityReport =>
  ({
    project: '/app',
    generatedAt: new Date().toISOString(),
    entryPoints: ['index.ts'],
    scopeMode: 'include-packages',
    analysisReduced: true,
    jelly: { analysisErrors: 0, analysisWarnings: 0, reachablePackages: 1, reachableUnresolvedCalls: 0, truncated: false, approx: true },
    specCount: 1,
    applicableSpecCount: 1,
    summary: { reachable: 0, 'used-in-app': 0, unknown: 0, 'not-reachable': 0 },
    confirmedCount: 0,
    findings,
  }) as ReachabilityReport;

describe('diffScans', () => {
  it('classifies added / removed / changed between two scans', async () => {
    const repo = new FakeRepo();
    const project = await repo.upsertProject('app', '/app');

    // Base scan: axios (confirmed) + lodash (present).
    const baseScan = await repo.saveScan(project.id, inventory);
    const a1 = await repo.createAnalysis(project.id, 'axios', baseScan);
    await repo.completeAnalysis(
      a1,
      report([
        finding('axios', 'GHSA-a', 'reachable', 'reaches', true),
        finding('lodash', 'GHSA-b', 'used-in-app', 'no-path', false),
      ]),
    );

    // Head scan: axios downgraded (changed), lodash gone (resolved), tar new.
    const headScan = await repo.saveScan(project.id, inventory);
    const a2 = await repo.createAnalysis(project.id, 'axios', headScan);
    await repo.completeAnalysis(
      a2,
      report([
        finding('axios', 'GHSA-a', 'used-in-app', 'no-path', false),
        finding('tar', 'GHSA-c', 'unknown', null, false),
      ]),
    );

    const diff = await repo.diffScans(project.id, baseScan, headScan);
    expect(diff).toBeDefined();
    expect(diff!.added.map((e) => e.package)).toEqual(['tar']);
    expect(diff!.removed.map((e) => e.package)).toEqual(['lodash']);
    expect(diff!.changed.map((e) => e.package)).toEqual(['axios']);
    expect(diff!.unchangedCount).toBe(0);

    // The changed entry carries both states for the UI to render base → head.
    const axios = diff!.changed[0]!;
    expect(axios.base).toMatchObject({ verdict: 'reachable', confirmed: true });
    expect(axios.head).toMatchObject({ verdict: 'used-in-app', confirmed: false });
  });

  it('returns undefined when a scan id is unknown', async () => {
    const repo = new FakeRepo();
    const project = await repo.upsertProject('app', '/app');
    const scan = await repo.saveScan(project.id, inventory);
    expect(await repo.diffScans(project.id, scan, 'missing')).toBeUndefined();
  });
});
