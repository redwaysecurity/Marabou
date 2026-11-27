import { useEffect, useRef, useState } from "react";
import type { ScanTrendPoint } from "../types";

/**
 * Scan-to-scan history for the "Dependency scan" card.
 *
 * THREE SMALL MULTIPLES, NOT ONE PLOT. Dependencies run to four digits while
 * confirmed findings run to one, so a single plot would either flatten the
 * findings into the axis or need a second y-scale — and a dual-axis chart
 * invents a correlation that is not in the data. Small multiples share the X
 * (and the crosshair) while each keeps its own Y, which is the honest way to put
 * measures of different magnitude side by side.
 *
 * EVERY ROW STARTS AT ZERO. A 1300 → 1309 dependency change therefore looks
 * flat, which is what it is; the alternative — scaling each row to its own
 * min/max — would make routine noise look like a cliff. The exact numbers are on
 * the crosshair and in the table view.
 *
 * X IS THE SCAN INDEX, NOT THE CLOCK. Scans are irregular events: three in one
 * afternoon and then nothing for a month is normal, and time-spacing would
 * squash the afternoon into a single pixel. Equal spacing makes every scan
 * equally readable; the dates are on the axis and in the readout.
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
const SERIES = [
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

/**
 * Compact by design: this sits INSIDE the card's stats row, between the metrics
 * and the scan metadata, so its height has to sit near a metric's rather than
 * claim a band of its own. Three rows at 22px plus the date band come to 80px
 * against the metrics' ~64px — the tallest thing in the row, but only just.
 */
const ROW_H = 22;
const PLOT_H = 16;
/** Tall enough that the date labels clear the last row's baseline. Sizing the
 *  container to include this band is what keeps the card from growing a tiny
 *  nested scrollbar around a plot that "fits". */
const AXIS_H = 14;
const LABEL_W = 96;
const VALUE_W = 40;
/** Keeps the end marker and its 2px surface ring inside the plot box. */
const EDGE = 6;

const SURFACE = "#ffffff";
const GRID = "#e4e8ee";
const TEXT = "#10151d";
const TEXT_2 = "#48505d";

const fmt = (n: number): string => n.toLocaleString();
const shortDate = (iso: string): string =>
  new Date(iso).toLocaleDateString(undefined, {
    day: "2-digit",
    month: "short",
  });

/** Container width in CSS pixels, so marks render at their true spec (a scaled
 *  viewBox would stretch a 2px line and the type scale along with it). */
function useWidth<T extends HTMLElement>(): [React.RefObject<T>, number] {
  const ref = useRef<T>(null as unknown as T);
  const [w, setW] = useState(0);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    setW(el.clientWidth);
    const ro = new ResizeObserver((entries) => {
      const box = entries[0]?.contentRect;
      if (box) setW(box.width);
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return [ref, w];
}

/** Contiguous runs of plottable indices — the breaks are where the gaps go. */
function segments(values: (number | null)[]): number[][] {
  const out: number[][] = [];
  let run: number[] = [];
  values.forEach((v, i) => {
    if (v === null) {
      if (run.length) out.push(run);
      run = [];
    } else run.push(i);
  });
  if (run.length) out.push(run);
  return out;
}

export function ScanTrend({ points, error, showTable, onToggleTable }: Props) {
  const [box, width] = useWidth<HTMLDivElement>();
  const [hover, setHover] = useState<number | null>(null);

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

  const plotW = Math.max(80, width - LABEL_W - VALUE_W);
  const innerW = Math.max(1, plotW - EDGE * 2);
  const height = SERIES.length * ROW_H + AXIS_H;
  const xOf = (i: number) =>
    LABEL_W +
    EDGE +
    (points.length === 1 ? innerW / 2 : (i / (points.length - 1)) * innerW);

  const rows = SERIES.map((s, r) => {
    const values = points.map((p) =>
      s.needsAnalysis && !p.analyzed ? null : (p[s.key] as number),
    );
    const max = Math.max(1, ...values.map((v) => v ?? 0));
    const top = r * ROW_H + (ROW_H - PLOT_H);
    const yOf = (v: number) => top + PLOT_H - (v / max) * PLOT_H;
    const last = [...values].reverse().find((v) => v !== null) ?? null;
    return { ...s, values, max, top, yOf, last };
  });

  const readout = hover !== null ? points[hover] : undefined;

  return (
    <div className="scan-trend" ref={box}>
      <div className="scan-trend-head">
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
      </div>

      <div className="scan-trend-plot">
        <svg
          width={width || undefined}
          height={height}
          role="img"
          aria-label={`Scan history across ${points.length} scans`}
          tabIndex={0}
          onPointerMove={(e) => {
            const rect = e.currentTarget.getBoundingClientRect();
            const x = e.clientX - rect.left - LABEL_W - EDGE;
            const i = Math.round((x / innerW) * (points.length - 1));
            setHover(Math.min(points.length - 1, Math.max(0, i)));
          }}
          onPointerLeave={() => setHover(null)}
          onFocus={() => setHover((h) => h ?? points.length - 1)}
          onBlur={() => setHover(null)}
          // Keyboard reaches the same readout as the pointer — the tooltip
          // enhances, it never gates.
          onKeyDown={(e) => {
            if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
            e.preventDefault();
            setHover((h) => {
              const cur = h ?? points.length - 1;
              const next = cur + (e.key === "ArrowRight" ? 1 : -1);
              return Math.min(points.length - 1, Math.max(0, next));
            });
          }}
        >
          {rows.map((row) => {
            const pts = row.values.map((v, i) =>
              v === null ? null : ([xOf(i), row.yOf(v)] as const),
            );
            const line = (idx: number[]) =>
              idx
                .map(
                  (i, k) => `${k === 0 ? "M" : "L"}${pts[i]![0]},${pts[i]![1]}`,
                )
                .join(" ");
            const runs = segments(row.values);
            const lastIdx = [...row.values].reduce<number | null>(
              (acc, v, i) => (v === null ? acc : i),
              null,
            );
            return (
              <g key={row.key}>
                {/* Zero baseline — a solid hairline, one step off the surface.
                      It is the only rule drawn: a grid would out-ink the data at
                      this size. */}
                <line
                  x1={LABEL_W}
                  y1={row.top + PLOT_H}
                  x2={LABEL_W + plotW}
                  y2={row.top + PLOT_H}
                  stroke={GRID}
                  strokeWidth={1}
                />
                {runs.map((idx) =>
                  idx.length > 1 ? (
                    <path
                      key={`l${idx[0]}`}
                      d={line(idx)}
                      fill="none"
                      stroke={row.color}
                      strokeWidth={2}
                      strokeLinecap="round"
                      strokeLinejoin="round"
                    />
                  ) : null,
                )}
                {/* A run of one has no line to draw, so the point IS the mark. */}
                {runs.map((idx) =>
                  idx.length === 1 ? (
                    <circle
                      key={`d${idx[0]}`}
                      cx={pts[idx[0]!]![0]}
                      cy={pts[idx[0]!]![1]}
                      r={3}
                      fill={row.color}
                    />
                  ) : null,
                )}
                {lastIdx !== null && (
                  <circle
                    cx={pts[lastIdx]![0]}
                    cy={pts[lastIdx]![1]}
                    r={3.5}
                    fill={row.color}
                    stroke={SURFACE}
                    strokeWidth={2}
                  />
                )}
                {/* Centred in the row's band, NOT on its baseline: a label
                      sitting on the baseline reads as belonging to the row
                      below it, which is the one association this chart cannot
                      afford to get wrong. */}
                <text
                  x={0}
                  y={row.top + PLOT_H / 2 + 3.5}
                  fontSize={10}
                  fill={TEXT_2}
                >
                  {row.label}
                </text>
                {/* The value wears a TEXT token, never the series colour — the
                      coloured line beside it is what carries identity. */}
                <text
                  x={LABEL_W + plotW + VALUE_W - 2}
                  y={row.top + PLOT_H / 2 + 3.5}
                  fontSize={11}
                  textAnchor="end"
                  fill={TEXT}
                  fontWeight={600}
                >
                  {row.last === null ? "—" : fmt(row.last)}
                </text>
              </g>
            );
          })}

          {hover !== null && (
            <>
              <line
                x1={xOf(hover)}
                y1={0}
                x2={xOf(hover)}
                y2={SERIES.length * ROW_H}
                stroke={TEXT_2}
                strokeWidth={1}
                opacity={0.35}
              />
              {rows.map((row) => {
                const v = row.values[hover];
                // `== null` covers both the deliberate gap (null) and an index
                // out of range (undefined) — neither has a dot to draw.
                return v == null ? null : (
                  <circle
                    key={row.key}
                    cx={xOf(hover)}
                    cy={row.yOf(v)}
                    r={3.5}
                    fill={row.color}
                    stroke={SURFACE}
                    strokeWidth={2}
                  />
                );
              })}
            </>
          )}

          {/* Only the ends are dated. Labelling every scan would collide the
                moment a project has more than a handful; the crosshair readout
                and the table carry the rest. */}
          <text x={LABEL_W} y={height - 3} fontSize={9} fill={TEXT_2}>
            {shortDate(points[0]!.createdAt)}
          </text>
          <text
            x={LABEL_W + plotW}
            y={height - 3}
            fontSize={9}
            textAnchor="end"
            fill={TEXT_2}
          >
            {shortDate(points[points.length - 1]!.createdAt)}
          </text>
        </svg>

        {readout && (
          <div
            className="scan-trend-readout"
            style={{
              // Flip to the left half once the crosshair passes the middle, so
              // the readout never hangs off the card.
              left: hover! > points.length / 2 ? undefined : xOf(hover!) + 12,
              right:
                hover! > points.length / 2
                  ? Math.max(0, width - xOf(hover!) + 12)
                  : undefined,
            }}
          >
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
              const v =
                s.needsAnalysis && !readout.analyzed
                  ? null
                  : (readout[s.key] as number);
              return (
                <div className="scan-trend-readout-row" key={s.key}>
                  <span
                    className="scan-trend-key"
                    style={{ background: s.color }}
                  />
                  <b>{v === null ? "—" : fmt(v)}</b>
                  <span>{s.label}</span>
                </div>
              );
            })}
            {readout.analyzed ? (
              <div className="scan-trend-readout-sub">
                {fmt(readout.reachableCount)} reachable ·{" "}
                {fmt(readout.unknownCount)} unknown ·{" "}
                {fmt(readout.notReachableCount)} not reachable
              </div>
            ) : (
              <div className="scan-trend-readout-sub">
                No deep analysis ran against this scan.
              </div>
            )}
          </div>
        )}
      </div>
    </div>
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
