import type { ScanTrendPoint } from './repo.js';

/** A project's scan point, tagged with the project it belongs to. */
export interface WorkspaceScanPoint extends ScanTrendPoint {
  projectId: string;
  projectName: string;
}

/**
 * The workspace's vulnerability state right after one scan event: the SUM over
 * every project of that project's latest scan at that moment.
 *
 * Projects are scanned on their own schedules, so the raw scan rows of the
 * workspace do not form one history: a point per scan would alternate between
 * projects of different sizes and read as noise. Carrying every other project's
 * latest scan forward gives the honest "what did the whole workspace look like
 * then" — the same reading a person gets from the dashboard cards, taken at
 * each moment a card changed.
 *
 * The analysis-side counts sum only the scans that WERE analysed; `projectsAnalyzed`
 * says how many of the `projectsScanned` contributed, so a drop in confirmed
 * findings can be told apart from a project re-scanned and not yet analysed.
 */
export interface WorkspaceTrendPoint {
  /** When the scan that moved the state ran (ISO). */
  at: string;
  /** The scan that moved the state, and whose project. */
  scanId: string;
  projectId: string;
  projectName: string;
  /** Projects with at least one scan at this moment, and how many of those had
   *  a deep analysis against their latest scan. */
  projectsScanned: number;
  projectsAnalyzed: number;
  /** Inventory side, summed over every project's latest scan. */
  dependencyCount: number;
  vulnerableCount: number;
  /** Whether ANY project's latest scan was analysed — false draws a gap, never a zero. */
  analyzed: boolean;
  /** Analysis side, summed over the analysed latest scans (latest finding per
   *  package × advisory within each scan, the rule every other count applies). */
  findingCount: number;
  confirmedCount: number;
  reachableCount: number;
  unknownCount: number;
  notReachableCount: number;
}

/**
 * Fold the per-project scan points into the workspace series, oldest first.
 * Pure: the repos feed it their rows, the tests feed it literals.
 */
export function buildWorkspaceTrend(points: WorkspaceScanPoint[]): WorkspaceTrendPoint[] {
  const ordered = [...points].sort(
    (a, b) => a.createdAt.localeCompare(b.createdAt) || a.id.localeCompare(b.id),
  );
  const latest = new Map<string, WorkspaceScanPoint>();
  return ordered.map((p) => {
    latest.set(p.projectId, p);
    const out: WorkspaceTrendPoint = {
      at: p.createdAt,
      scanId: p.id,
      projectId: p.projectId,
      projectName: p.projectName,
      projectsScanned: latest.size,
      projectsAnalyzed: 0,
      dependencyCount: 0,
      vulnerableCount: 0,
      analyzed: false,
      findingCount: 0,
      confirmedCount: 0,
      reachableCount: 0,
      unknownCount: 0,
      notReachableCount: 0,
    };
    for (const s of latest.values()) {
      out.dependencyCount += s.dependencyCount;
      out.vulnerableCount += s.vulnerableCount;
      if (!s.analyzed) continue;
      out.analyzed = true;
      out.projectsAnalyzed++;
      out.confirmedCount += s.confirmedCount;
      out.reachableCount += s.reachableCount;
      out.unknownCount += s.unknownCount;
      out.notReachableCount += s.notReachableCount;
      out.findingCount += s.reachableCount + s.unknownCount + s.notReachableCount;
    }
    return out;
  });
}
