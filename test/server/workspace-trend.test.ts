import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { FastifyInstance } from 'fastify';
import type { InventoryReport } from '../../src/core/index.js';
import type { ReachabilityReport } from '../../src/reachability/index.js';
import { createServer } from '../../src/server/index.js';
import { buildWorkspaceTrend, type WorkspaceScanPoint } from '../../src/server/workspace-trend.js';
import { FakeRepo } from './fake-repo.js';

/**
 * The workspace history (projects page): every project's LATEST scan summed at
 * each scan event. The fold is a pure function, pinned here on literals; the
 * repo methods are pinned on FakeRepo for shape and in `drizzle-repo.test.ts`
 * for the SQL.
 */
const point = (
  o: Partial<WorkspaceScanPoint> & { id: string; projectId: string; createdAt: string },
): WorkspaceScanPoint => ({
  projectName: o.projectId,
  lockfileType: 'npm',
  dependencyCount: 0,
  vulnerableCount: 0,
  gitCommit: null,
  gitBranch: null,
  gitDirty: null,
  lockfileHash: null,
  analyzed: false,
  confirmedCount: 0,
  reachableCount: 0,
  unknownCount: 0,
  notReachableCount: 0,
  ...o,
});

describe('buildWorkspaceTrend', () => {
  it('carries every other project’s latest scan forward at each scan event, oldest first', () => {
    const trend = buildWorkspaceTrend([
      // Given out of order on purpose: the fold sorts by time.
      point({ id: 'b1', projectId: 'B', createdAt: '2026-01-02T00:00:00.000Z', dependencyCount: 50, vulnerableCount: 2, analyzed: true, reachableCount: 2, confirmedCount: 1 }),
      point({ id: 'a1', projectId: 'A', createdAt: '2026-01-01T00:00:00.000Z', dependencyCount: 100, vulnerableCount: 3, analyzed: true, reachableCount: 1, unknownCount: 1, notReachableCount: 1 }),
      point({ id: 'a2', projectId: 'A', createdAt: '2026-01-03T00:00:00.000Z', dependencyCount: 110, vulnerableCount: 1, analyzed: true, notReachableCount: 1 }),
    ]);
    expect(trend.map((t) => t.scanId)).toEqual(['a1', 'b1', 'a2']);
    // After A's first scan: A alone.
    expect(trend[0]).toMatchObject({ projectsScanned: 1, projectsAnalyzed: 1, dependencyCount: 100, vulnerableCount: 3, findingCount: 3, confirmedCount: 0 });
    // After B's scan: A's latest (a1) + B.
    expect(trend[1]).toMatchObject({ projectsScanned: 2, projectsAnalyzed: 2, dependencyCount: 150, vulnerableCount: 5, findingCount: 5, confirmedCount: 1, reachableCount: 3, unknownCount: 1, notReachableCount: 1 });
    // After A's second scan: a2 REPLACES a1, B carried forward.
    expect(trend[2]).toMatchObject({ projectName: 'A', projectsScanned: 2, dependencyCount: 160, vulnerableCount: 3, findingCount: 3, confirmedCount: 1, reachableCount: 2, notReachableCount: 1 });
  });

  it('a project whose latest scan is not analysed adds inventory but no findings, and says so', () => {
    const trend = buildWorkspaceTrend([
      point({ id: 'a1', projectId: 'A', createdAt: '2026-01-01T00:00:00.000Z', vulnerableCount: 4, analyzed: true, reachableCount: 4, confirmedCount: 2 }),
      point({ id: 'a2', projectId: 'A', createdAt: '2026-01-02T00:00:00.000Z', vulnerableCount: 4 }),
    ]);
    // A re-scan with no analysis yet: the confirmed count must NOT read as a drop to zero.
    expect(trend[1]).toMatchObject({ analyzed: false, projectsScanned: 1, projectsAnalyzed: 0, vulnerableCount: 4, confirmedCount: 0, findingCount: 0 });
    expect(trend[0]!.analyzed).toBe(true);
  });

  it('is empty for an empty workspace', () => {
    expect(buildWorkspaceTrend([])).toEqual([]);
  });
});

const inventory = (deps: number, vulnerable: number) =>
  ({ lockfileType: 'npm', dependencyCount: deps, vulnerableCount: vulnerable }) as InventoryReport;
const finding = (advisoryId: string, verdict: string, taintStatus: string | null) => ({
  package: 'lodash',
  advisoryId,
  verdict,
  reason: 'r',
  aliases: [] as string[],
  ...(taintStatus ? { taint: { status: taintStatus, sources: [], reason: 'x' } } : {}),
});
const report = (findings: unknown[]): ReachabilityReport =>
  ({ scopeMode: 'include-packages', analysisReduced: true, jelly: {}, findings }) as unknown as ReachabilityReport;

describe('FakeRepo.workspaceTrend', () => {
  it('sums the projects’ latest scans and names the project that moved the state', async () => {
    const repo = new FakeRepo();
    const a = await repo.upsertProject('alpha', '/tmp/alpha');
    const b = await repo.upsertProject('beta', '/tmp/beta');
    const sa = await repo.saveScan(a.id, inventory(100, 2));
    await repo.completeAnalysis(await repo.createAnalysis(a.id, 'lodash', sa), report([finding('CVE-1', 'reachable', 'reaches'), finding('CVE-2', 'unknown', null)]));
    const sb = await repo.saveScan(b.id, inventory(40, 1));
    await repo.completeAnalysis(await repo.createAnalysis(b.id, 'lodash', sb), report([finding('CVE-3', 'not-reachable', null)]));

    const trend = await repo.workspaceTrend();
    expect(trend).toHaveLength(2);
    const last = trend[trend.length - 1]!;
    expect(last).toMatchObject({ projectsScanned: 2, projectsAnalyzed: 2, dependencyCount: 140, vulnerableCount: 3, findingCount: 3, confirmedCount: 1, reachableCount: 1, unknownCount: 1, notReachableCount: 1 });
    expect(['alpha', 'beta']).toContain(last.projectName);
  });
});

describe('GET /api/workspace/trend', () => {
  let app: FastifyInstance;
  const repo = new FakeRepo();
  beforeAll(async () => {
    app = createServer({ concurrency: 1, logger: false, serveWeb: false }, { repo });
  });
  afterAll(async () => {
    await app.close();
  });

  it('returns the workspace series, oldest first', async () => {
    const empty = await app.inject({ method: 'GET', url: '/api/workspace/trend' });
    expect(empty.statusCode).toBe(200);
    expect(empty.json()).toEqual([]);

    const p = await repo.upsertProject('alpha', '/tmp/alpha');
    const s1 = await repo.saveScan(p.id, inventory(10, 1));
    await repo.completeAnalysis(await repo.createAnalysis(p.id, 'lodash', s1), report([finding('CVE-1', 'used-in-app', 'reaches')]));
    await repo.saveScan(p.id, inventory(12, 0));

    const res = await app.inject({ method: 'GET', url: '/api/workspace/trend' });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body).toHaveLength(2);
    expect(body[0]).toMatchObject({ scanId: s1, projectName: 'alpha', projectsScanned: 1, analyzed: true, confirmedCount: 1, vulnerableCount: 1 });
    expect(body[1]).toMatchObject({ projectsScanned: 1, projectsAnalyzed: 0, analyzed: false, vulnerableCount: 0 });
  });
});
