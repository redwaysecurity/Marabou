import type { SinkStatus } from './types';

/** Per-sink verdict presentation (label + color). Marks drive the advisory VEX:
 * ≥1 vulnerable → affected, all not-vulnerable → not_affected, else under_investigation. */
export const SINK_STATUS_META: Record<
  SinkStatus,
  { label: string; short: string; color: string }
> = {
  undetermined: { label: 'Undetermined', short: 'Undetermined', color: '#6E7686' },
  vulnerable: { label: 'Vulnerable', short: 'Vulnerable', color: '#E5484D' },
  not_vulnerable: { label: 'Not vulnerable', short: 'Not vulnerable', color: '#46A758' },
};

export const SINK_STATUS_ORDER: SinkStatus[] = ['vulnerable', 'not_vulnerable', 'undetermined'];
