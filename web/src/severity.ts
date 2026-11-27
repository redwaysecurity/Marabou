import type { Severity } from './types';

/** Color + label + rank per severity level (for the advisory pills). */
export const SEVERITY_META: Record<Severity, { label: string; color: string; rank: number }> = {
  critical: { label: 'Critical', color: '#9b1c2e', rank: 4 },
  high: { label: 'High', color: '#e5484d', rank: 3 },
  medium: { label: 'Medium', color: '#e8850c', rank: 2 },
  low: { label: 'Low', color: '#4c8db8', rank: 1 },
  unknown: { label: 'Unknown', color: '#6e7686', rank: 0 },
};

/** Sort advisories most-severe first (for showing the worst pills first). */
export function bySeverityDesc<T extends { severity: Severity }>(a: T, b: T): number {
  return SEVERITY_META[b.severity].rank - SEVERITY_META[a.severity].rank;
}
