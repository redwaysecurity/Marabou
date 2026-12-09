/**
 * The vulnerability list's treatment of NOT-EXPOSED findings — a sort and a
 * filter over the rows, nothing else. The rows, every count and the confirmed
 * cut are what they were; without a parameter the response is unchanged.
 *
 *   ?notExposed=only   only the not-exposed findings
 *   ?notExposed=hide   everything else
 *   ?sort=exposure     all of them, the not-exposed ones last (stable)
 */
export type NotExposedView = 'all' | 'only' | 'hide';

export function parseNotExposedView(v: string | undefined): NotExposedView | undefined {
  if (v === undefined || v === '' || v === 'all') return 'all';
  return v === 'only' || v === 'hide' ? v : undefined;
}

type WithExposure = { exposure?: string | null };
const notExposed = (r: WithExposure): boolean => r.exposure === 'not-exposed';

export function applyNotExposedView<T extends WithExposure>(rows: T[], view: NotExposedView): T[] {
  if (view === 'only') return rows.filter(notExposed);
  if (view === 'hide') return rows.filter((r) => !notExposed(r));
  return rows;
}

export function notExposedLast<T extends WithExposure>(rows: T[]): T[] {
  return [...rows.filter((r) => !notExposed(r)), ...rows.filter(notExposed)];
}
