import { useEffect, useRef, useState, type ReactNode } from "react";

/**
 * Small multiples over an ordered series of events — the chart behind the
 * per-project scan history (`ScanTrend`) and the workspace history
 * (`WorkspaceTrend`). Those two own WHAT is plotted (series, readout, header);
 * this owns HOW: rows that share X and the crosshair while each keeps its own Y.
 *
 * THREE SMALL MULTIPLES, NOT ONE PLOT. Dependencies run to four digits while
 * confirmed findings run to one, so a single plot would either flatten the
 * findings into the axis or need a second y-scale — and a dual-axis chart
 * invents a correlation that is not in the data.
 *
 * EVERY ROW STARTS AT ZERO. A 1300 → 1309 change therefore looks flat, which
 * is what it is; scaling each row to its own min/max would make routine noise
 * look like a cliff. The exact numbers are on the crosshair and in the table.
 *
 * X IS THE EVENT INDEX, NOT THE CLOCK. Scans are irregular events: three in one
 * afternoon and then nothing for a month is normal, and time-spacing would
 * squash the afternoon into a single pixel. The dates are on the axis and in
 * the readout.
 *
 * A `null` value is a GAP (nothing measured there), never a zero.
 */
export interface TrendSeries {
  key: string;
  label: string;
  color: string;
  /** One entry per event, in plot order; `null` draws a gap. */
  values: (number | null)[];
}

interface Props {
  /** Number of events (every series has this many values). */
  n: number;
  series: TrendSeries[];
  /** ISO timestamp of event `i`, for the axis ends. */
  dateAt: (i: number) => string;
  ariaLabel: string;
  /** Header row content (eyebrow + controls), rendered above the plot. */
  head: ReactNode;
  /** The crosshair readout for event `i`. */
  readout: (i: number) => ReactNode;
  className?: string;
  /** Row band and plot heights. Compact by default: `ScanTrend` sits INSIDE a
   *  stats row, so its height has to stay near a metric's. */
  rowH?: number;
  plotH?: number;
  labelW?: number;
}

/** Tall enough that the date labels clear the last row's baseline. */
const AXIS_H = 14;
const VALUE_W = 40;
/** Keeps the end marker and its 2px surface ring inside the plot box. */
const EDGE = 6;

const SURFACE = "#ffffff";
const GRID = "#e4e8ee";
const TEXT = "#10151d";
const TEXT_2 = "#48505d";

export const fmt = (n: number): string => n.toLocaleString();
const shortDate = (iso: string): string =>
  new Date(iso).toLocaleDateString(undefined, { day: "2-digit", month: "short" });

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
export function segments(values: (number | null)[]): number[][] {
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

export function TrendChart({
  n,
  series,
  dateAt,
  ariaLabel,
  head,
  readout,
  className = "scan-trend",
  rowH = 22,
  plotH = 16,
  labelW = 96,
}: Props) {
  const [box, width] = useWidth<HTMLDivElement>();
  const [hover, setHover] = useState<number | null>(null);

  const plotW = Math.max(80, width - labelW - VALUE_W);
  const innerW = Math.max(1, plotW - EDGE * 2);
  const height = series.length * rowH + AXIS_H;
  const xOf = (i: number) => labelW + EDGE + (n === 1 ? innerW / 2 : (i / (n - 1)) * innerW);

  const rows = series.map((s, r) => {
    const max = Math.max(1, ...s.values.map((v) => v ?? 0));
    const top = r * rowH + (rowH - plotH);
    const yOf = (v: number) => top + plotH - (v / max) * plotH;
    const last = [...s.values].reverse().find((v) => v !== null) ?? null;
    return { ...s, max, top, yOf, last };
  });

  return (
    <div className={className} ref={box}>
      <div className="scan-trend-head">{head}</div>

      <div className="scan-trend-plot">
        <svg
          width={width || undefined}
          height={height}
          role="img"
          aria-label={ariaLabel}
          tabIndex={0}
          onPointerMove={(e) => {
            const rect = e.currentTarget.getBoundingClientRect();
            const x = e.clientX - rect.left - labelW - EDGE;
            const i = Math.round((x / innerW) * (n - 1));
            setHover(Math.min(n - 1, Math.max(0, i)));
          }}
          onPointerLeave={() => setHover(null)}
          onFocus={() => setHover((h) => h ?? n - 1)}
          onBlur={() => setHover(null)}
          // Keyboard reaches the same readout as the pointer — the tooltip
          // enhances, it never gates.
          onKeyDown={(e) => {
            if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
            e.preventDefault();
            setHover((h) => {
              const cur = h ?? n - 1;
              const next = cur + (e.key === "ArrowRight" ? 1 : -1);
              return Math.min(n - 1, Math.max(0, next));
            });
          }}
        >
          {rows.map((row) => {
            const pts = row.values.map((v, i) => (v === null ? null : ([xOf(i), row.yOf(v)] as const)));
            const line = (idx: number[]) =>
              idx.map((i, k) => `${k === 0 ? "M" : "L"}${pts[i]![0]},${pts[i]![1]}`).join(" ");
            const runs = segments(row.values);
            const lastIdx = [...row.values].reduce<number | null>((acc, v, i) => (v === null ? acc : i), null);
            return (
              <g key={row.key}>
                {/* Zero baseline — a solid hairline, one step off the surface.
                    It is the only rule drawn: a grid would out-ink the data at
                    this size. */}
                <line x1={labelW} y1={row.top + plotH} x2={labelW + plotW} y2={row.top + plotH} stroke={GRID} strokeWidth={1} />
                {runs.map((idx) =>
                  idx.length > 1 ? (
                    <path key={`l${idx[0]}`} d={line(idx)} fill="none" stroke={row.color} strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" />
                  ) : null,
                )}
                {/* A run of one has no line to draw, so the point IS the mark. */}
                {runs.map((idx) =>
                  idx.length === 1 ? <circle key={`d${idx[0]}`} cx={pts[idx[0]!]![0]} cy={pts[idx[0]!]![1]} r={3} fill={row.color} /> : null,
                )}
                {lastIdx !== null && (
                  <circle cx={pts[lastIdx]![0]} cy={pts[lastIdx]![1]} r={3.5} fill={row.color} stroke={SURFACE} strokeWidth={2} />
                )}
                {/* Centred in the row's band, NOT on its baseline: a label
                    sitting on the baseline reads as belonging to the row below
                    it, which is the one association this chart cannot afford
                    to get wrong. */}
                <text x={0} y={row.top + plotH / 2 + 3.5} fontSize={10} fill={TEXT_2}>
                  {row.label}
                </text>
                {/* The value wears a TEXT token, never the series colour — the
                    coloured line beside it is what carries identity. */}
                <text x={labelW + plotW + VALUE_W - 2} y={row.top + plotH / 2 + 3.5} fontSize={11} textAnchor="end" fill={TEXT} fontWeight={600}>
                  {row.last === null ? "—" : fmt(row.last)}
                </text>
              </g>
            );
          })}

          {hover !== null && (
            <>
              <line x1={xOf(hover)} y1={0} x2={xOf(hover)} y2={series.length * rowH} stroke={TEXT_2} strokeWidth={1} opacity={0.35} />
              {rows.map((row) => {
                const v = row.values[hover];
                // `== null` covers both the deliberate gap (null) and an index
                // out of range (undefined) — neither has a dot to draw.
                return v == null ? null : (
                  <circle key={row.key} cx={xOf(hover)} cy={row.yOf(v)} r={3.5} fill={row.color} stroke={SURFACE} strokeWidth={2} />
                );
              })}
            </>
          )}

          {/* Only the ends are dated. Labelling every event would collide the
              moment there are more than a handful; the crosshair readout and
              the table carry the rest. */}
          <text x={labelW} y={height - 3} fontSize={9} fill={TEXT_2}>
            {shortDate(dateAt(0))}
          </text>
          <text x={labelW + plotW} y={height - 3} fontSize={9} textAnchor="end" fill={TEXT_2}>
            {shortDate(dateAt(n - 1))}
          </text>
        </svg>

        {hover !== null && (
          <div
            className="scan-trend-readout"
            style={{
              // Flip to the left half once the crosshair passes the middle, so
              // the readout never hangs off the card.
              left: hover > n / 2 ? undefined : xOf(hover) + 12,
              right: hover > n / 2 ? Math.max(0, width - xOf(hover) + 12) : undefined,
            }}
          >
            {readout(hover)}
          </div>
        )}
      </div>
    </div>
  );
}
