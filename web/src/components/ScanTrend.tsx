import type { ScanTrendPoint } from "../types";
import { TrendChart, fmt } from "./TrendChart";

/**
 * Scan-to-scan history for the "Dependency scan" card — three small multiples
 * drawn by `TrendChart` (the rationale for the form lives there).
 */

interface Props {
  /** Oldest first — the order the server returns and the order plotted. */
  points: ScanTrendPoint[];
  /**
   * Why the history could not be loaded, if it could not.
   *
   * Reported rather than swallowed, because "the endpoint is broken" and "this
   * project has only one scan" both render nothing, and the reader cannot tell
   * them apart. The first time this shipped the server was running an older
   * build without the route: every project silently showed no chart, which read
   * exactly like there being nothing to show.
   */
  error?: string | null;
  /** Whether the parent is currently showing `ScanTrendTable` instead. */
  showTable: boolean;
  /** Toggle the table. Owned by the parent because the TABLE renders outside
   *  this component — see `ScanTrendTable`. */
  onToggleTable: () => void;
}

/**
 * Validated with the dataviz palette checker (light mode, `--pairs all`): all of
 * lightness band, chroma floor, CVD separation, normal-vision floor and 3:1
 * contrast PASS. Three slots is also the cap for an all-pairs form like small
 * multiples — a fourth row (`unknown`, amber) collided with `with advisories`
 * at ΔE 0.5 under protanopia, so `unknown` lives in the readout and the table
 * instead of getting a row of its own.
 *
 * `#B4121B` is deliberately the SAME crimson the confirmed badge uses elsewhere
 * in the UI: a reader who learned that colour on a finding must not have to
 * learn it again here. `#0f9c8e` is the chart step of the app's accent teal —
 * `--accent` itself is 2.45:1 on white, below the contrast floor.
 */
export const SERIES = [
  {
    key: "dependencyCount",
    label: "Dependencies",
    color: "#0f9c8e",
    /** Inventory-derived: known for every scan, so this row never has a gap. */
    needsAnalysis: false,
  },
  {
    key: "vulnerableCount",
    label: "With advisories",
    color: "#DB7A0E",
    needsAnalysis: false,
  },
  {
    key: "confirmedCount",
    label: "Confirmed",
    color: "#B4121B",
    /** Analysis-derived: a scan nobody analysed gets a GAP, never a zero. */
    needsAnalysis: true,
  },
] as const;

export function ScanTrend({ points, error, showTable, onToggleTable }: Props) {
  // Say so, quietly, instead of rendering nothing — see `Props.error`. Held
  // above the length check because a failed load has no points either.
  if (error) {
    return (
      <div className="scan-trend">
        <p className="muted small" style={{ margin: 0 }}>
          Scan history unavailable — {error}. If the server was updated, restart
          it (<code>scripts/marabou.sh restart</code>).
        </p>
      </div>
    );
  }

  // A trend needs two points. One scan is a state, not a history — and the card
  // already shows that state as its metrics, so a one-point chart would restate
  // it in a worse form.
  if (points.length < 2) return null;

  const series = SERIES.map((s) => ({
    key: s.key,
    label: s.label,
    color: s.color,
    values: points.map((p) => (s.needsAnalysis && !p.analyzed ? null : (p[s.key] as number))),
  }));

  return (
    <TrendChart
      n={points.length}
      series={series}
      dateAt={(i) => points[i]!.createdAt}
      ariaLabel={`Scan history across ${points.length} scans`}
      head={
        <>
          <p className="eyebrow" style={{ margin: 0 }}>
            Scan history · {points.length} scans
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
        const readout = points[i]!;
        return (
          <>
            <div className="scan-trend-readout-head">
              {new Date(readout.createdAt).toLocaleString()}
              {readout.gitCommit && (
                <span className="mono">
                  {" "}
                  · {readout.gitCommit.slice(0, 7)}
                  {readout.gitDirty ? "*" : ""}
                </span>
              )}
            </div>
            {SERIES.map((s) => {
              const v = s.needsAnalysis && !readout.analyzed ? null : (readout[s.key] as number);
              return (
                <div className="scan-trend-readout-row" key={s.key}>
                  <span className="scan-trend-key" style={{ background: s.color }} />
                  <b>{v === null ? "—" : fmt(v)}</b>
                  <span>{s.label}</span>
                </div>
              );
            })}
            {readout.analyzed ? (
              <div className="scan-trend-readout-sub">
                {fmt(readout.reachableCount)} reachable · {fmt(readout.unknownCount)} unknown ·{" "}
                {fmt(readout.notReachableCount)} not reachable
              </div>
            ) : (
              <div className="scan-trend-readout-sub">No deep analysis ran against this scan.</div>
            )}
          </>
        );
      }}
    />
  );
}

/**
 * The chart's table-view twin — every value without hovering.
 *
 * A SEPARATE component, rendered by the parent BELOW the stats row rather than
 * inside it. The chart is compact enough to sit between the metrics and the scan
 * metadata; seven columns of numbers are not, and squeezing them into that slot
 * clipped the last three headers behind a horizontal scrollbar. Same data, the
 * width it actually needs.
 */
export function ScanTrendTable({ points }: { points: ScanTrendPoint[] }) {
  if (points.length < 2) return null;
  return (
    <div className="scan-trend-table">
      <table>
        <thead>
          <tr>
            <th>Scan</th>
            <th className="num">Dependencies</th>
            <th className="num">With advisories</th>
            <th className="num">Confirmed</th>
            <th className="num">Reachable</th>
            <th className="num">Unknown</th>
            <th className="num">Not reachable</th>
          </tr>
        </thead>
        <tbody>
          {[...points].reverse().map((p) => (
            <tr key={p.id}>
              <td>
                {new Date(p.createdAt).toLocaleString()}
                {p.gitCommit && (
                  <span className="muted mono small">
                    {" "}
                    · {p.gitCommit.slice(0, 7)}
                  </span>
                )}
              </td>
              <td className="num">{fmt(p.dependencyCount)}</td>
              <td className="num">{fmt(p.vulnerableCount)}</td>
              {p.analyzed ? (
                <>
                  <td className="num">{fmt(p.confirmedCount)}</td>
                  <td className="num">{fmt(p.reachableCount)}</td>
                  <td className="num">{fmt(p.unknownCount)}</td>
                  <td className="num">{fmt(p.notReachableCount)}</td>
                </>
              ) : (
                // Four dashes, not four zeros: nothing was analysed here, and
                // a zero would read as "analysed, nothing found".
                <td className="num muted" colSpan={4}>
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
