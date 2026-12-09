import path from 'node:path';
import type { Verdict } from '../core/index.js';
import type { ReachabilityFindingFull, ReachabilityReport } from './index.js';
import type { TaintFindingInfo } from './taint/index.js';

/**
 * "Confirmed exploitable" is a DERIVED, high-precision cut over the existing
 * verdict ladder — NOT a fifth verdict, and it does not touch the
 * over-approximation contract or persistence.
 *
 * It is **anchored on the data flow**, not on call-graph `reachable`: a finding
 * is confirmed when USER INPUT reaches a vulnerable call site that lives in the
 * app's own shipped code:
 *
 *   - the taint pass proved user input reaches the call's argument
 *     (`taint.status === 'reaches'`), AND
 *   - that sink is app code that runs — `reachable` (traced) OR `used-in-app`
 *     (framework-mediated, e.g. a React `onPress`/`onChangeText` handler).
 *
 * Anchoring on taint (rather than on call-graph `reachable`) is deliberate: in
 * React Native the genuinely exploitable paths are almost always framework-
 * mediated (`used-in-app`), while call-graph `reachable` can be satisfied by
 * guarded/dead code the static analysis cannot prove dead (a load-time call with
 * a constant argument). Requiring only `reachable` would miss the real exploits
 * and confirm the decoys — the exact inversion we avoid here.
 *
 * The trade is accepting false negatives (a vulnerable call with no identified
 * user-input source is not confirmed) — for PRESENTATION only; the underlying
 * analysis still keeps every finding (`--all` / "Show all").
 */
export function isConfirmed(f: { verdict: Verdict; taint?: TaintFindingInfo }): boolean {
  return (
    f.taint?.status === 'reaches' &&
    // Reached only from stored data (opt-in storage sources): lower trust, never confirmed.
    f.taint.trust !== 'stored' &&
    (f.verdict === 'reachable' || f.verdict === 'used-in-app')
  );
}

/**
 * REVIEW level: the vulnerable call is reached ONLY from stored data
 * (`taint.trust === 'stored'`, localStorage / sessionStorage). Reported and
 * labelled, never confirmed — it counts toward no exit code.
 */
export function isStoredReview(f: { verdict: Verdict; taint?: TaintFindingInfo }): boolean {
  return (
    f.taint?.status === 'reaches' &&
    f.taint.trust === 'stored' &&
    (f.verdict === 'reachable' || f.verdict === 'used-in-app')
  );
}

/** The label every surface shows for a review-level finding. */
export const STORED_REVIEW_LABEL = 'stored, lower trust — review';

/** A report narrowed to confirmed findings, tagged with how many were hidden. */
export interface ConfirmedReportView extends ReachabilityReport {
  /** Non-confirmed findings hidden by the cut (0 when showAll). */
  suppressedCount: number;
  /**
   * Review-level content, listed whatever the cut hides: findings reached only
   * from stored data, and findings that reach normally but have further sinks
   * only stored data reaches (`storedOnlySinks` = how many).
   */
  review: { advisoryId: string; package: string; storedOnlySinks?: number }[];
}

/**
 * Presentation-layer cut. Unless `showAll`:
 *  - `findings` is filtered to the confirmed set, and
 *  - each confirmed finding is narrowed to the tainted call site (the site the
 *    user input actually reaches) — its code context is trimmed to that site's
 *    file and the call-graph evidence path is dropped when it points elsewhere
 *    (e.g. a reachable-but-untainted decoy), so the output shows only the
 *    input-driven site.
 *
 * The underlying report is never mutated; `summary` stays complete.
 */
export function confirmedView(report: ReachabilityReport, showAll: boolean): ConfirmedReportView {
  const review = report.findings
    .filter((f) => isStoredReview(f) || (f.taint?.reviewSinks?.length ?? 0) > 0)
    .map((f) => ({
      advisoryId: f.advisoryId,
      package: f.package,
      ...(f.taint?.reviewSinks?.length ? { storedOnlySinks: f.taint.reviewSinks.length } : {}),
    }));
  if (showAll) return { ...report, suppressedCount: 0, review };
  const confirmed = report.findings.filter((f) => f.confirmed).map(narrowToTaintSite);
  return {
    ...report,
    findings: confirmed,
    suppressedCount: report.findings.length - confirmed.length,
    review,
  };
}

/** Count of confirmed findings in a report. */
export function confirmedCount(findings: ReachabilityFindingFull[]): number {
  return findings.reduce((n, f) => n + (f.confirmed ? 1 : 0), 0);
}

/** Basenames of ALL tainted sink files (each sink's path ends at its call site). */
function taintSinkBases(f: ReachabilityFindingFull): Set<string> {
  const bases = new Set<string>();
  const paths = f.taint?.sinks?.map((s) => s.path) ?? (f.taint?.path ? [f.taint.path] : []);
  for (const p of paths) {
    const last = p.length > 0 ? p[p.length - 1] : undefined;
    if (last) bases.add(path.basename(last.file));
  }
  return bases;
}

/**
 * Narrow a confirmed finding to the tainted call site(s): keep only code snippets
 * in a tainted sink's file, and drop the call-graph evidence path unless it
 * targets one of those files (otherwise it traces a different, untainted site —
 * e.g. a guarded decoy — which would be misleading here).
 */
function narrowToTaintSite(f: ReachabilityFindingFull): ReachabilityFindingFull {
  const sinkBases = taintSinkBases(f);
  if (sinkBases.size === 0) return f;

  const narrowedContext = f.codeContext?.filter((s) => sinkBases.has(path.basename(s.file)));
  const codeContext =
    narrowedContext && narrowedContext.length > 0 ? narrowedContext : f.codeContext;

  const evidenceTargetsSink =
    f.evidencePath &&
    f.evidencePath.length > 0 &&
    sinkBases.has(path.basename(f.evidencePath[f.evidencePath.length - 1]!.file));

  const next: ReachabilityFindingFull = { ...f, codeContext };
  if (!evidenceTargetsSink) delete next.evidencePath;
  return next;
}
