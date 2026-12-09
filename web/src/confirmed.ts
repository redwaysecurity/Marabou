import { isOpenableNode } from './taint';
import type { FindingDetail, VulnerabilityRow } from './types';

/**
 * "Confirmed exploitable" = the high-precision cut the platform focuses on:
 * a finding whose verdict is `reachable` OR `used-in-app` (the vulnerable API is
 * called in app code — RN handlers are framework-mediated) AND whose taint is
 * `reaches` (user input flows into the vulnerable argument). Derived, not
 * a verdict — falls back to computing from verdict + taintStatus if the server
 * did not send the flag.
 */
/**
 * REVIEW level: the vulnerable call is reached ONLY from stored data
 * (localStorage / sessionStorage). Shown, labelled and filterable — never
 * confirmed, in no confirmed count.
 */
export const STORED_REVIEW_META = {
  label: 'stored, lower trust — review',
  color: '#B0831F',
  title:
    'Reached only from stored data (localStorage / sessionStorage), and by no direct user-input source. ' +
    'Exploitable only if an attacker can write that storage key. Review level: not counted as confirmed.',
};

/** A row with review-level content: reached only from stored data, or with further stored-only sinks. */
export function isReviewRow(r: Pick<VulnerabilityRow, 'review' | 'reviewSinks'>): boolean {
  return r.review === true || (r.reviewSinks ?? 0) > 0;
}

/** The chip text for a row's review-level content. */
export function reviewChipLabel(r: Pick<VulnerabilityRow, 'review' | 'reviewSinks'>): string {
  return r.review ? STORED_REVIEW_META.label : `+${r.reviewSinks} stored-only sink${r.reviewSinks === 1 ? '' : 's'} — review`;
}

export function isReviewFinding(f: Pick<FindingDetail, 'verdict' | 'taint'>): boolean {
  return (
    (f.verdict === 'reachable' || f.verdict === 'used-in-app') &&
    f.taint?.status === 'reaches' &&
    (f.taint as { trust?: string }).trust === 'stored'
  );
}

export function isConfirmedRow(r: VulnerabilityRow): boolean {
  if (typeof r.confirmed === 'boolean') return r.confirmed;
  if (r.review) return false;
  return (
    (r.verdict === 'reachable' || r.verdict === 'used-in-app') && r.taintStatus === 'reaches'
  );
}

/** A finding is confirmed-exploitable when user input reaches a vulnerable call
 * in shipped app code (verdict reachable/used-in-app AND taint reaches). */
export function isConfirmedFinding(f: Pick<FindingDetail, 'verdict' | 'taint'>): boolean {
  return (
    (f.verdict === 'reachable' || f.verdict === 'used-in-app') &&
    f.taint?.status === 'reaches' &&
    (f.taint as { trust?: string }).trust !== 'stored'
  );
}

/**
 * Where the code viewer should open first. For a confirmed finding, this is the
 * TAINTED sink (the confirmed vulnerable call), NOT a reachable-but-untainted
 * decoy that may sit earlier in `codeContext`. Falls back to the first vulnerable
 * call site when there is no taint path.
 */
export function initialCodeLocation(f: FindingDetail): { file: string; line?: number } | null {
  const path = f.taint?.status === 'reaches' ? f.taint.path : undefined;
  const sink = path && path.length > 0 ? path[path.length - 1] : undefined;
  // A synthetic sink hop (`(unknown)`) has no file — fall through to codeContext
  // rather than auto-opening a path that 404s.
  if (sink && isOpenableNode(sink)) {
    const base = sink.file.split('/').pop();
    // Prefer a real-file snippet; else a beautified (de-minified) one — the viewer
    // now renders beautified snippets inline in the main panel.
    const snip =
      f.codeContext?.find((s) => s.file.split('/').pop() === base && !s.beautified) ??
      f.codeContext?.find((s) => s.file.split('/').pop() === base && s.beautified);
    if (snip) return { file: snip.file, line: snip.focusLine };
    return { file: sink.file, line: sink.line >= 0 ? sink.line : undefined };
  }
  // Auto-open the first snippet — a real app file when there is one, otherwise a
  // beautified (de-minified) bundle snippet, which the main viewer now renders.
  const first = f.codeContext?.find((s) => !s.beautified) ?? f.codeContext?.[0];
  return first ? { file: first.file, line: first.focusLine } : null;
}

export const CONFIRMED_META = {
  label: 'Confirmed exploitable',
  short: 'Confirmed',
  /** Deep crimson — distinct from reachable (#E5484D) and taint reaches. */
  color: '#B4121B',
  title:
    'User input reaches a vulnerable call in your app code (data-flow confirmed; ' +
    'the sink is reachable or framework-invoked). Highest-priority to fix.',
};
