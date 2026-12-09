import type { WorkspaceTrendPoint } from "../types";
import { WORKSPACE_SERIES, workspaceSeries } from "../workspace";
import { TrendChart, fmt } from "./TrendChart";

/**
 * The workspace's vulnerability history on the projects page: every project's
 * latest scan summed at each scan event (see `src/server/workspace-trend.ts`
 * for why the points are carried forward rather than plotted per scan).
 */
interface Props {
  /** Oldest first — the order the server returns and the order plotted. */
  points: WorkspaceTrendPoint[];
  /** Why the history could not be loaded, if it could not — reported rather
   *  than swallowed, so an old server build does not read as "no history". */
  error?: string | null;
  showTable: boolean;
  onToggleTable: () => void;
}

export function WorkspaceTrend({ points, error, showTable, onToggleTable }: Props) {
  if (error) {
    return (
      <p className="muted small" style={{ margin: "14px 0 0" }}>
        Workspace history unavailable — {error}. If the server was updated, restart it (
        <code>scripts/marabou.sh restart</code>).
      </p>
    );
  }
  // One scan event is a state, not a history; the tiles above already show it.
  if (points.length < 2) {
    return (
      <p className="muted small" style={{ margin: "14px 0 0" }}>
        The history chart appears once the workspace has two scans.
      </p>
    );
  }

  return (
    <TrendChart
      className="scan-trend ws-trend"
      rowH={34}
      plotH={26}
      labelW={110}
      n={points.length}
      series={workspaceSeries(points)}
      dateAt={(i) => points[i]!.at}
      ariaLabel={`Workspace vulnerability history across ${points.length} scans`}
      head={
        <>
          <p className="eyebrow" style={{ margin: 0 }}>
            Vulnerability history · {points.length} scans across all projects
          </p>
          <button
            className="btn-sm ghost"
            onClick={onToggleTable}
            aria-pressed={showTable}
            title="Every value as a table — the same numbers without hovering"
          >
            {showTable ? "Hide table" : "Table"}
          </button>
        </>
      }
      readout={(i) => {
        const r = points[i]!;
        return (
          <>
            <div className="scan-trend-readout-head">
              {new Date(r.at).toLocaleString()} · <b>{r.projectName}</b> scanned
            </div>
            {WORKSPACE_SERIES.map((s) => {
              const v = s.needsAnalysis && !r.analyzed ? null : (r[s.key] as number);
              return (
                <div className="scan-trend-readout-row" key={s.key}>
                  <span className="scan-trend-key" style={{ background: s.color }} />
                  <b>{v === null ? "—" : fmt(v)}</b>
                  <span>{s.label}</span>
                </div>
              );
            })}
            <div className="scan-trend-readout-sub">
              {r.analyzed
                ? `${fmt(r.reachableCount)} reachable · ${fmt(r.unknownCount)} unknown · ${fmt(r.notReachableCount)} not reachable`
                : "No project's latest scan had a deep analysis."}
            </div>
            <div className="scan-trend-readout-sub">
              {fmt(r.dependencyCount)} dependencies · {r.projectsAnalyzed} of {r.projectsScanned} scanned{" "}
              {r.projectsScanned === 1 ? "project" : "projects"} analysed
            </div>
          </>
        );
      }}
    />
  );
}

/** The chart's table-view twin — every value without hovering, newest first. */
export function WorkspaceTrendTable({ points }: { points: WorkspaceTrendPoint[] }) {
  if (points.length < 2) return null;
  return (
    <div className="scan-trend-table">
      <table>
        <thead>
          <tr>
            <th>Scan</th>
            <th>Project</th>
            <th className="num">Projects</th>
            <th className="num">Dependencies</th>
            <th className="num">With advisories</th>
            <th className="num">Findings</th>
            <th className="num">Confirmed</th>
            <th className="num">Reachable</th>
            <th className="num">Unknown</th>
            <th className="num">Not reachable</th>
          </tr>
        </thead>
        <tbody>
          {[...points].reverse().map((p) => (
            <tr key={p.scanId}>
              <td>{new Date(p.at).toLocaleString()}</td>
              <td>{p.projectName}</td>
              <td className="num" title={`${p.projectsAnalyzed} of ${p.projectsScanned} analysed`}>
                {p.projectsAnalyzed}/{p.projectsScanned}
              </td>
              <td className="num">{fmt(p.dependencyCount)}</td>
              <td className="num">{fmt(p.vulnerableCount)}</td>
              {p.analyzed ? (
                <>
                  <td className="num">{fmt(p.findingCount)}</td>
                  <td className="num">{fmt(p.confirmedCount)}</td>
                  <td className="num">{fmt(p.reachableCount)}</td>
                  <td className="num">{fmt(p.unknownCount)}</td>
                  <td className="num">{fmt(p.notReachableCount)}</td>
                </>
              ) : (
                // Dashes, not zeros: nothing was analysed here.
                <td className="num muted" colSpan={5}>
                  not analysed
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
