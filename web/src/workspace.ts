import type { ProjectWithCounts, VexStatus, WorkspaceTrendPoint } from './types';
import { VEX_ORDER } from './vex';

/**
 * Pure helpers behind the workspace summary on the projects page. Kept out of
 * the component so `test/web` can pin the arithmetic.
 */

export interface WorkspaceTotals {
  projects: number;
  /** Projects scanned at least once. */
  scanned: number;
  /** The four verdict tiers summed over the project cards — each finding in
   *  exactly one tier, so they add up to `analysed`. */
  verdict: { exploitable: number; reachable: number; unknown: number; notReachable: number };
  /** Vulnerabilities with a deep-analysis verdict (the sum of the tiers). */
  analysed: number;
  /** VEX triage counts summed over the projects. */
  vex: Record<VexStatus, number>;
  /** Vulnerabilities triaged (the sum of the VEX counts). */
  triaged: number;
  /** The most recent scan anywhere in the workspace. */
  lastScannedAt: string | null;
}

/**
 * Totals over the project cards — the SAME numbers the cards show, added up, so
 * a reader can check the summary against the grid below it. (A project card's
 * tiers count the latest finding per package × advisory across all its scans;
 * the history chart's last point counts the latest SCAN's findings. The two
 * can differ when a package was analysed on an older scan only.)
 */
export function workspaceTotals(projects: ProjectWithCounts[]): WorkspaceTotals {
  const verdict = { exploitable: 0, reachable: 0, unknown: 0, notReachable: 0 };
  const vex = Object.fromEntries(VEX_ORDER.map((s) => [s, 0])) as Record<VexStatus, number>;
  let scanned = 0;
  let lastScannedAt: string | null = null;
  for (const p of projects) {
    // A server not yet restarted after the tiers shipped omits verdictCounts;
    // fall back to the confirmed count rather than crash the summary.
    const vc = p.verdictCounts ?? { exploitable: p.confirmedCount, reachable: 0, unknown: 0, notReachable: 0 };
    verdict.exploitable += vc.exploitable;
    verdict.reachable += vc.reachable;
    verdict.unknown += vc.unknown;
    verdict.notReachable += vc.notReachable;
    for (const s of VEX_ORDER) vex[s] += p.statusCounts?.[s] ?? 0;
    if (p.lastScannedAt) {
      scanned++;
      if (!lastScannedAt || p.lastScannedAt > lastScannedAt) lastScannedAt = p.lastScannedAt;
    }
  }
  return {
    projects: projects.length,
    scanned,
    verdict,
    analysed: verdict.exploitable + verdict.reachable + verdict.unknown + verdict.notReachable,
    vex,
    triaged: VEX_ORDER.reduce((n, s) => n + vex[s], 0),
    lastScannedAt,
  };
}

/**
 * The three rows of the workspace history. Same colours as the per-project
 * chart, same meaning for the two they share (`With advisories`, `Confirmed`);
 * the volume row is the analysed findings instead of the dependencies, because
 * this chart is about vulnerabilities, not package counts — the dependency
 * total stays in the readout and the table.
 */
export const WORKSPACE_SERIES = [
  { key: 'findingCount', label: 'Findings analysed', color: '#0f9c8e', needsAnalysis: true },
  { key: 'vulnerableCount', label: 'With advisories', color: '#DB7A0E', needsAnalysis: false },
  { key: 'confirmedCount', label: 'Confirmed', color: '#B4121B', needsAnalysis: true },
] as const;

/** The plotted values per row: a `null` gap where no project's latest scan was analysed. */
export function workspaceSeries(points: WorkspaceTrendPoint[]) {
  return WORKSPACE_SERIES.map((s) => ({
    key: s.key,
    label: s.label,
    color: s.color,
    values: points.map((p) => (s.needsAnalysis && !p.analyzed ? null : (p[s.key] as number))),
  }));
}
