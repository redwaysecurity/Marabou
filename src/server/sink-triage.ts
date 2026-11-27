import type { VexStatus } from './repo.js';

/** Per-sink human verdict. */
export type SinkStatus = 'undetermined' | 'vulnerable' | 'not_vulnerable';

export const SINK_STATUSES: readonly SinkStatus[] = ['undetermined', 'vulnerable', 'not_vulnerable'];

export interface SinkMark {
  sinkKey: string;
  status: SinkStatus;
}

/** One comment in a sink's incremental thread. */
export interface SinkComment {
  id: string;
  sinkKey: string;
  body: string;
  createdAt: string;
}

/** Minimal sink shape (from `taint.sinks[]`) needed to key + derive. */
export interface SinkRef {
  file: string;
  line: number;
  label: string;
}

/** Stable id for a taint sink — its call site, surviving re-analysis. */
export function sinkKeyOf(sink: SinkRef): string {
  return `${sink.file}:${sink.line}:${sink.label}`;
}

/**
 * Derive the advisory VEX status from the per-sink marks over the finding's full
 * sink list:
 *   - any sink `vulnerable`                    → `affected`
 *   - all sinks `not_vulnerable`               → `not_affected`
 *   - otherwise (some `undetermined`)          → `under_investigation`
 * With no sinks there is nothing to derive (caller keeps the manual VEX).
 */
export function deriveVex(sinks: SinkRef[], marks: Map<string, SinkStatus>): VexStatus {
  if (sinks.length === 0) return 'under_investigation';
  let anyVulnerable = false;
  let allNotVulnerable = true;
  for (const s of sinks) {
    const st = marks.get(sinkKeyOf(s)) ?? 'undetermined';
    if (st === 'vulnerable') anyVulnerable = true;
    if (st !== 'not_vulnerable') allNotVulnerable = false;
  }
  if (anyVulnerable) return 'affected';
  if (allNotVulnerable) return 'not_affected';
  return 'under_investigation';
}

/** The sinks array carried inside a finding's `taint` jsonb blob (untyped at the DB boundary). */
export function sinksOfTaint(taint: unknown): SinkRef[] {
  const sinks = (taint as { sinks?: unknown } | null)?.sinks;
  if (!Array.isArray(sinks)) return [];
  return sinks
    .filter((s): s is SinkRef => !!s && typeof s.file === 'string' && typeof s.line === 'number')
    .map((s) => ({ file: s.file, line: s.line, label: String(s.label ?? '') }));
}
