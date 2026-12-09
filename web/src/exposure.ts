import type { ExposureOutcome } from './types';

/** Framework exposure (Next.js): presentation only — it never changes a verdict or a counter. */
export const EXPOSURE_META: Record<ExposureOutcome, { label: string; color: string; title: string }> = {
  exposed: { label: 'exposed', color: '#b7791f', title: 'The framework feature this advisory needs is enabled in this project.' },
  'not-exposed': { label: 'not exposed', color: '#2f855a', title: 'The framework feature this advisory needs is off in this project.' },
  unknown: { label: 'exposure unknown', color: '#8A93A6', title: 'Whether the feature is enabled could not be decided (computed config, incomplete scan, or a deployment fact).' },
};

/**
 * How the list treats NOT-EXPOSED findings (the framework feature the advisory
 * needs is off here). A VIEW only: they stay in every count and badge, the
 * confirmed cut does not look at exposure, and nothing is un-persisted.
 */
export type NotExposedView = 'all' | 'only' | 'hide';

export const NOT_EXPOSED_VIEWS: { view: NotExposedView; label: string; title: string }[] = [
  { view: 'all', label: 'shown last', title: 'Not-exposed findings are listed below the others (the default).' },
  { view: 'only', label: 'only', title: 'Show only the not-exposed findings.' },
  { view: 'hide', label: 'hidden', title: 'Hide the not-exposed findings from this list. They still count in every total.' },
];

export function parseNotExposedView(v: string | null | undefined): NotExposedView {
  return v === 'only' || v === 'hide' ? v : 'all';
}

type WithExposure = { exposure?: ExposureOutcome | null };
export const isNotExposedRow = (r: WithExposure): boolean => r.exposure === 'not-exposed';

/** Only / hide / all. */
export function applyNotExposedView<T extends WithExposure>(rows: T[], view: NotExposedView): T[] {
  if (view === 'only') return rows.filter(isNotExposedRow);
  if (view === 'hide') return rows.filter((r) => !isNotExposedRow(r));
  return rows;
}

/** STABLE partition: every other finding first, in its order, then the not-exposed ones, in theirs. */
export function notExposedLast<T extends WithExposure>(rows: T[]): T[] {
  return [...rows.filter((r) => !isNotExposedRow(r)), ...rows.filter(isNotExposedRow)];
}
