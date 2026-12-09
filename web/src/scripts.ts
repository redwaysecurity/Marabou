import type { AnalysisContextRow, VulnerabilityRow } from './types';

/**
 * npm-script contexts, presentation helpers. A script context is separate from
 * the app runtime: nothing here feeds the default list, the confirmed cut or a
 * counter — these only label and filter.
 */

/** Not reachable by the deployed app (dev-only included), but an npm script loads it. */
export function isScriptOnlyRow(r: Pick<VulnerabilityRow, 'verdict' | 'scriptExposure'>): boolean {
  return r.verdict === 'not-reachable' && (r.scriptExposure?.length ?? 0) > 0;
}

/** `script:build:css` → `build:css`. */
export const scriptName = (context: string): string => context.replace(/^script:/, '');

export const CONTEXT_KIND_LABEL: Record<AnalysisContextRow['kind'], string> = {
  'node-script': 'node script',
  bin: 'tool command',
  opaque: 'not followed',
};

/** What the context is rooted at, in one cell. */
export function contextEntryLabel(c: AnalysisContextRow): string {
  if (c.kind === 'bin') return c.binPackage ? `${c.binPackage} (bin)` : (c.entry ?? '—');
  return c.entry ?? '—';
}

/** `41 files · bounded`, or a dash when the context has no closure (opaque). */
export function contextClosureLabel(c: AnalysisContextRow): string {
  if (!c.closure) return '—';
  return `${c.closure.files} file${c.closure.files === 1 ? '' : 's'} · ${c.closure.bounded ? 'bounded' : 'unbounded'}`;
}

/** Contexts that expose something first (reachable, then unknown), then by name. */
export function sortContexts(rows: AnalysisContextRow[]): AnalysisContextRow[] {
  return [...rows].sort(
    (a, b) => b.counts.reachable - a.counts.reachable || b.counts.unknown - a.counts.unknown || a.name.localeCompare(b.name),
  );
}
