import type { ProjectWithCounts, WorkspaceTrendPoint } from '../types';
import { workspaceTotals } from '../workspace';
import { Ledger, VerdictTiers } from './Ledger';
import { WorkspaceTrend } from './WorkspaceTrend';

/**
 * The projects page's total: every project card added up, the VEX ledger of the
 * whole workspace, and the vulnerability history across all projects.
 *
 * The tiles are the SUM OF THE CARDS below, so the reader can check them; the
 * dependency and advisory totals come from the history's last point (the latest
 * scan of every project), which is where those numbers live.
 *
 * Laid out as two panes — the numbers as a grid of stat tiles, the history
 * chart beside them — which stack, numbers first, on a narrow screen
 * (`.ws-body` in styles.css). The triage ledger runs under both.
 */
interface Props {
  projects: ProjectWithCounts[];
  trend: WorkspaceTrendPoint[];
  trendError: string | null;
}

export function WorkspaceSummary({ projects, trend, trendError }: Props) {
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

      <div className="ws-body">
        <div className="ws-figures">
          <div className="ws-tiles">
            <div className="ws-tile" title="Projects in the workspace, and how many were scanned at least once">
              <span className="ws-tile-label">
                {t.projects === 1 ? 'project' : 'projects'} · {t.scanned} scanned
              </span>
              <b>{t.projects}</b>
            </div>
            <div className="ws-tile" title="Dependencies across every project's latest scan">
              <span className="ws-tile-label">dependencies</span>
              <b>{now ? now.dependencyCount.toLocaleString() : '—'}</b>
            </div>
            <div className="ws-tile" title="Packages with at least one advisory, across every project's latest scan">
              <span className="ws-tile-label">with advisories</span>
              <b className={now && now.vulnerableCount ? 'hot' : now ? 'ok' : undefined}>{now ? now.vulnerableCount.toLocaleString() : '—'}</b>
            </div>
            <div className="ws-tile" title="Vulnerabilities with a deep-analysis verdict, summed over the project cards">
              <span className="ws-tile-label">vulnerabilities analysed</span>
              <b className={t.verdict.exploitable ? 'hot' : undefined}>{t.analysed.toLocaleString()}</b>
            </div>
          </div>
          <VerdictTiers counts={t.verdict} className="project-verdicts ws-verdicts" />
        </div>
        <WorkspaceTrend points={trend} error={trendError} />
      </div>

      <div className="ws-ledger">
        <p className="eyebrow" style={{ margin: 0 }}>
          Triage · {t.triaged.toLocaleString()} {t.triaged === 1 ? 'vulnerability' : 'vulnerabilities'}
        </p>
        <div className="ws-ledger-meter">
          <Ledger counts={t.vex} emptyText="No vulnerabilities triaged yet in any project." />
        </div>
      </div>
    </div>
  );
}
