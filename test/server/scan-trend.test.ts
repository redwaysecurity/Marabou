import { describe, expect, it } from 'vitest';
import type { InventoryReport } from '../../src/core/index.js';
import type { ReachabilityReport } from '../../src/reachability/index.js';
import { FakeRepo } from './fake-repo.js';

/**
 * The history chart's data source. What matters here is the SHAPE the chart
 * relies on: oldest first, one point per scan, and `analyzed` distinguishing
 * "nothing found" from "nobody looked" — a distinction the chart draws as a gap
 * rather than a zero, because a dip to zero reads as good news.
 *
 * The SQL itself is covered in `drizzle-repo.test.ts` against real Postgres;
 * FakeRepo cannot catch a query bug and is not asked to.
 */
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

describe('scanTrend', () => {
  it('returns one point per scan, OLDEST first', async () => {
    const repo = new FakeRepo();
    const p = await repo.upsertProject('demo', '/tmp/demo');
    const first = await repo.saveScan(p.id, inventory(100, 2));
    const second = await repo.saveScan(p.id, inventory(120, 5));

    const trend = await repo.scanTrend(p.id);
    expect(trend.map((t) => t.id)).toEqual([first, second]);
    expect(trend.map((t) => t.dependencyCount)).toEqual([100, 120]);
  });

  it('counts confirmed / reachable / unknown / not-reachable per scan', async () => {
    const repo = new FakeRepo();
    const p = await repo.upsertProject('demo', '/tmp/demo');
    const scanId = await repo.saveScan(p.id, inventory(10, 4));
    const a = await repo.createAnalysis(p.id, 'lodash', scanId);
    await repo.completeAnalysis(
      a,
      report([
        finding('CVE-1', 'used-in-app', 'reaches'), // confirmed AND reachable
        finding('CVE-2', 'reachable', 'no-path'), // reachable, not confirmed
        finding('CVE-3', 'unknown', null),
        finding('CVE-4', 'not-reachable', null),
      ]),
    );

    const [point] = await repo.scanTrend(p.id);
    expect(point).toMatchObject({
      analyzed: true,
      confirmedCount: 1,
      // `reachable` INCLUDES the confirmed one — confirmed is a subset, not a
      // sibling. Anything that stacks these two would double-count.
      reachableCount: 2,
      unknownCount: 1,
      notReachableCount: 1,
    });
  });

  it('reports `analyzed: false` for a scan nobody analysed — not an analysed zero', async () => {
    const repo = new FakeRepo();
    const p = await repo.upsertProject('demo', '/tmp/demo');
    await repo.saveScan(p.id, inventory(10, 4));
    const [point] = await repo.scanTrend(p.id);
    expect(point).toMatchObject({ vulnerableCount: 4, analyzed: false, confirmedCount: 0 });
  });

  it('takes the LATEST finding per (package, advisory) within a scan', async () => {
    const repo = new FakeRepo();
    const p = await repo.upsertProject('demo', '/tmp/demo');
    const scanId = await repo.saveScan(p.id, inventory(10, 1));
    const first = await repo.createAnalysis(p.id, 'lodash', scanId);
    await repo.completeAnalysis(first, report([finding('CVE-1', 'unknown', null)]));
    const second = await repo.createAnalysis(p.id, 'lodash', scanId);
    await repo.completeAnalysis(second, report([finding('CVE-1', 'used-in-app', 'reaches')]));

    const [point] = await repo.scanTrend(p.id);
    // One advisory, analysed twice: one finding, and the re-run's verdict wins.
    expect(point).toMatchObject({ confirmedCount: 1, reachableCount: 1, unknownCount: 0 });
  });

  it('keeps each project separate', async () => {
    const repo = new FakeRepo();
    const mine = await repo.upsertProject('mine', '/tmp/mine');
    const other = await repo.upsertProject('other', '/tmp/other');
    await repo.saveScan(mine.id, inventory(10, 1));
    const otherScan = await repo.saveScan(other.id, inventory(99, 9));
    const a = await repo.createAnalysis(other.id, 'lodash', otherScan);
    await repo.completeAnalysis(a, report([finding('CVE-X', 'used-in-app', 'reaches')]));

    const trend = await repo.scanTrend(mine.id);
    expect(trend).toHaveLength(1);
    expect(trend[0]).toMatchObject({ dependencyCount: 10, confirmedCount: 0 });
  });
});
