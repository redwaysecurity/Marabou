import type { VexStatus } from './types';

/** VEX triage status presentation (label + color). */
export const VEX_META: Record<VexStatus, { label: string; short: string; color: string }> = {
  under_investigation: { label: 'Under investigation', short: 'Investigating', color: '#6E7686' },
  affected: { label: 'Confirmed', short: 'Confirmed', color: '#E5484D' },
  not_affected: { label: 'False Positive', short: 'False positive', color: '#46A758' },
  fixed: { label: 'Fixed', short: 'Fixed', color: '#3B82F6' },
};

export const VEX_ORDER: VexStatus[] = ['under_investigation', 'affected', 'not_affected', 'fixed'];
