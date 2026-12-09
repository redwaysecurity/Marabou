import { useState } from 'react';
import type { ProjectWithCounts, WorkspaceTrendPoint } from '../types';
import { workspaceTotals } from '../workspace';
import { Ledger, VerdictTiers } from './Ledger';
import { WorkspaceTrend, WorkspaceTrendTable } from './WorkspaceTrend';

/**
 * The projects page's total: every project card added up, the VEX ledger of the
 * whole workspace, and the vulnerability history across all projects.
 *
 * The tiles are the SUM OF THE CARDS below, so the reader can check them; the
 * dependency and advisory totals come from the history's last point (the latest
 * scan of every project), which is where those numbers live.
 */
interface Props {
  projects: ProjectWithCounts[];
  trend: WorkspaceTrendPoint[];
  trendError: string | null;
}

export function WorkspaceSummary({ projects, trend, trendError }: Props) {
  const [table, setTable] = useState(false);
  const t = workspaceTotals(projects);
  const now = trend[trend.length - 1];

  return (
    <div className="card ws-summary">
      <div className="row spread" style={{ alignItems: 'baseline' }}>
        <h3 style={{ margin: 0 }}>All projects</h3>
        <span className="muted small">
          {t.lastScannedAt ? `Last scan ${new Date(t.lastScannedAt).toLocaleString()}` : 'Nothing scanned yet'}
        </span>
      </div>

      <div className="scan-stats ws-stats">
        <div className="metric" title="Projects in the workspace, and how many were scanned at least once">
          <b>{t.projects}</b>
          <span className="muted small">
            {t.projects === 1 ? 'project' : 'projects'} · {t.scanned} scanned
          </span>
        </div>
        <div className="metric" title="Dependencies across every project's latest scan">
          <b>{now ? now.dependencyCount.toLocaleString() : '—'}</b>
          <span className="muted small">dependencies</span>
        </div>
        <div className="metric" title="Packages with at least one advisory, across every project's latest scan">
          <b className={now && now.vulnerableCount ? 'hot' : now ? 'ok' : undefined}>
            {now ? now.vulnerableCount.toLocaleString() : '—'}
          </b>
          <span className="muted small">with advisories</span>
        </div>
        <div className="metric" title="Vulnerabilities with a deep-analysis verdict, summed over the project cards">
          <b className={t.verdict.exploitable ? 'hot' : undefined}>{t.analysed.toLocaleString()}</b>
          <span className="muted small">vulnerabilities analysed</span>
        </div>
      </div>

      <VerdictTiers counts={t.verdict} className="project-verdicts ws-verdicts" />

      <div className="ws-ledger">
        <p className="eyebrow" style={{ margin: '0 0 8px' }}>
          Triage · {t.triaged.toLocaleString()} {t.triaged === 1 ? 'vulnerability' : 'vulnerabilities'}
        </p>
        <Ledger counts={t.vex} emptyText="No vulnerabilities triaged yet in any project." />
      </div>

      <WorkspaceTrend points={trend} error={trendError} showTable={table} onToggleTable={() => setTable((v) => !v)} />
      {table && <WorkspaceTrendTable points={trend} />}
    </div>
  );
}
