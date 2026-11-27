import type { ScanLogDigestEntry, ScanLogLevel } from './types';

/**
 * Presentation vocabulary for the scan log, kept OUT of the component so it can
 * be tested directly. The filter logic in particular has a history on this
 * codebase: every filter bug found on the flow-graph page came from predicates
 * written inline in a render, where nothing could exercise them.
 */
export const LEVEL_META: Record<ScanLogLevel, { label: string; color: string; title: string }> = {
  error: {
    label: 'Errors',
    color: '#E5484D',
    title: 'Something failed. On a failed analysis this is where it starts.',
  },
  warn: {
    label: 'Warnings',
    color: '#B0831F',
    title:
      'The analysis continued but something was degraded — a dropped --approx, an unresolved ' +
      'import, an unbounded load closure.',
  },
  step: {
    label: 'Steps',
    color: '#10b7a6',
    title: 'A stage of the scan: who ran it, how, and how long it took.',
  },
  info: { label: 'Info', color: '#7A8290', title: "Progress and Jelly's own output." },
  debug: { label: 'Debug', color: '#7A8290', title: 'Detail, recorded regardless of verbosity.' },
};

/** Order used for the level chips — the levels you debug with come first. */
export const LEVEL_ORDER: ScanLogLevel[] = ['error', 'warn', 'step', 'info', 'debug'];

export interface LogFilter {
  /** Empty = no level filter (show all), NOT "show none". */
  levels: ReadonlySet<ScanLogLevel>;
  /** Empty string = every actor. */
  actor: string;
  /** Free-text match over the displayed text, the step id and the actor. */
  query: string;
}

/**
 * Filter entries for display. Every dimension is independent and an EMPTY
 * dimension means "no constraint" — the mistake worth guarding against is the
 * one where an empty selection silently means "match nothing" and the page goes
 * blank with no explanation.
 *
 * Matching runs against `sample` (the raw first occurrence) rather than
 * `message` (the normalized grouping key): a reader searching for a path or a
 * line number would otherwise find nothing, because normalization is exactly
 * what removed them.
 */
export function filterLogEntries(
  entries: readonly ScanLogDigestEntry[],
  filter: LogFilter,
): ScanLogDigestEntry[] {
  const q = filter.query.trim().toLowerCase();
  return entries.filter((e) => {
    if (filter.levels.size > 0 && !filter.levels.has(e.level)) return false;
    if (filter.actor && e.actor !== filter.actor) return false;
    if (!q) return true;
    return (
      e.sample.toLowerCase().includes(q) ||
      e.actor.toLowerCase().includes(q) ||
      (e.step ?? '').toLowerCase().includes(q) ||
      JSON.stringify(e.detail ?? {}).toLowerCase().includes(q)
    );
  });
}

/**
 * Why a filtered view came out empty. A blank list with no explanation is the
 * failure mode this page most needs to avoid — the reader cannot tell "nothing
 * matched" from "the log is broken".
 */
export function emptyReason(
  entries: readonly ScanLogDigestEntry[],
  filter: LogFilter,
): string | undefined {
  if (entries.length === 0) return 'This log has no records.';
  const q = filter.query.trim();
  const parts: string[] = [];
  if (filter.levels.size > 0)
    parts.push(`level ${[...filter.levels].map((l) => LEVEL_META[l].label).join('/')}`);
  if (filter.actor) parts.push(`actor "${filter.actor}"`);
  if (q) parts.push(`text "${q}"`);
  if (parts.length === 0) return undefined;
  return `No record matches ${parts.join(' + ')}. Clear a filter to widen the view.`;
}

/**
 * The Jelly command line, when this entry carries one.
 *
 * NOT directly re-runnable: it names a temp directory the run deletes on the way
 * out. The `vulnFile` in the same `detail` is what that directory held, so a
 * reader who wants to re-run it writes that back to a fresh directory and
 * re-points the paths. Reproducing it is rare; carrying a second copy of a
 * 233 KB command line in every record, to save that, is not worth it.
 */
export function commandLineOf(entry: ScanLogDigestEntry): string | undefined {
  const cl = entry.detail?.commandLine;
  return typeof cl === 'string' ? cl : undefined;
}

export function formatDuration(ms: number): string {
  if (ms < 1000) return `${ms}ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)}s`;
  const m = Math.floor(ms / 60_000);
  return `${m}m ${Math.round((ms % 60_000) / 1000)}s`;
}

/** Entries whose `detail` is worth an expander (anything beyond a command line). */
export function hasDetail(entry: ScanLogDigestEntry): boolean {
  return Boolean(entry.detail && Object.keys(entry.detail).length > 0);
}
