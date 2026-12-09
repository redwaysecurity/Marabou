import { describe, expect, it } from 'vitest';
import type { ProjectWithCounts, WorkspaceTrendPoint } from '../../web/src/types';
import { workspaceSeries, workspaceTotals } from '../../web/src/workspace';

/** The arithmetic behind the projects page's "All projects" summary. */
const project = (o: Partial<ProjectWithCounts> & { id: string }): ProjectWithCounts =>
  ({
    name: o.id,
    rootPath: `/tmp/${o.id}`,
    appPackages: [],
    statusCounts: { under_investigation: 0, affected: 0, not_affected: 0, fixed: 0 },
    confirmedCount: 0,
    verdictCounts: { exploitable: 0, reachable: 0, unknown: 0, notReachable: 0 },
    lastScannedAt: null,
    ...o,
  }) as ProjectWithCounts;

describe('workspaceTotals', () => {
  it('adds the cards up: tiers, VEX counts, scanned projects and the latest scan', () => {
    const t = workspaceTotals([
      project({
        id: 'a',
        lastScannedAt: '2026-01-02T00:00:00.000Z',
        verdictCounts: { exploitable: 1, reachable: 2, unknown: 0, notReachable: 3 },
        statusCounts: { under_investigation: 4, affected: 1, not_affected: 1, fixed: 0 },
      }),
      project({
        id: 'b',
        lastScannedAt: '2026-01-05T00:00:00.000Z',
        verdictCounts: { exploitable: 0, reachable: 1, unknown: 2, notReachable: 0 },
        statusCounts: { under_investigation: 2, affected: 0, not_affected: 0, fixed: 1 },
      }),
      project({ id: 'never' }),
    ]);
    expect(t).toMatchObject({
      projects: 3,
      scanned: 2,
      verdict: { exploitable: 1, reachable: 3, unknown: 2, notReachable: 3 },
      analysed: 9,
      vex: { under_investigation: 6, affected: 1, not_affected: 1, fixed: 1 },
      triaged: 9,
      lastScannedAt: '2026-01-05T00:00:00.000Z',
    });
  });

  it('tolerates a card from an older server without verdictCounts', () => {
    const legacy = project({ id: 'old', confirmedCount: 2 });
    delete (legacy as Partial<ProjectWithCounts>).verdictCounts;
    expect(workspaceTotals([legacy]).verdict).toEqual({ exploitable: 2, reachable: 0, unknown: 0, notReachable: 0 });
  });

  it('is all zeros for an empty workspace', () => {
    expect(workspaceTotals([])).toMatchObject({ projects: 0, scanned: 0, analysed: 0, triaged: 0, lastScannedAt: null });
  });
});

describe('workspaceSeries', () => {
  const point = (o: Partial<WorkspaceTrendPoint>): WorkspaceTrendPoint =>
    ({
      at: '2026-01-01T00:00:00.000Z',
      scanId: 's',
      projectId: 'p',
      projectName: 'p',
      projectsScanned: 1,
      projectsAnalyzed: 1,
      dependencyCount: 10,
      vulnerableCount: 2,
      analyzed: true,
      findingCount: 2,
      confirmedCount: 1,
      reachableCount: 1,
      unknownCount: 1,
      notReachableCount: 0,
      ...o,
    }) as WorkspaceTrendPoint;

  it('plots the inventory row everywhere and gaps the analysis rows where nothing was analysed', () => {
    const rows = workspaceSeries([point({}), point({ analyzed: false, projectsAnalyzed: 0, findingCount: 0, confirmedCount: 0, vulnerableCount: 3 })]);
    expect(rows.map((r) => r.key)).toEqual(['findingCount', 'vulnerableCount', 'confirmedCount']);
    expect(rows[0]!.values).toEqual([2, null]);
    expect(rows[1]!.values).toEqual([2, 3]);
    expect(rows[2]!.values).toEqual([1, null]);
  });
});
