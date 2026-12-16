/**
 * Multi-select delete on the home page: the pure parts (the selection set, the
 * confirmation text, the summary of what the server removed).
 */

/** How many names the confirmation spells out before "and N more". */
export const CONFIRM_NAMES_MAX = 10;

/** The selection after ticking or unticking one project. */
export function toggleSelected(selected: ReadonlySet<string>, id: string): Set<string> {
  const next = new Set(selected);
  if (!next.delete(id)) next.add(id);
  return next;
}

/** Keep only ids that still exist (after a reload or a delete). */
export function pruneSelected(selected: ReadonlySet<string>, existing: Iterable<string>): Set<string> {
  const alive = new Set(existing);
  return new Set([...selected].filter((id) => alive.has(id)));
}

/** `all` | `some` | `none` — drives the "select all" box, indeterminate on `some`. */
export function selectionState(selected: ReadonlySet<string>, total: number): 'all' | 'some' | 'none' {
  if (selected.size === 0 || total === 0) return 'none';
  return selected.size >= total ? 'all' : 'some';
}

/** What the viewer confirms: how many, which (the first few by name), what goes, and that it is final. */
export function confirmDeleteMessage(projects: ReadonlyArray<{ name: string; running?: boolean }>): string {
  const n = projects.length;
  const names = projects.slice(0, CONFIRM_NAMES_MAX).map((p) => `  • ${p.name}`);
  if (n > CONFIRM_NAMES_MAX) names.push(`  … and ${n - CONFIRM_NAMES_MAX} more`);
  const running = projects.filter((p) => p.running).length;
  return [
    `Delete ${n} project${n === 1 ? '' : 's'}?`,
    '',
    ...names,
    '',
    'This removes their scans, analyses, findings, triage decisions, project specs and debug logs.',
    ...(running > 0 ? [`${running} of them ${running === 1 ? 'has an analysis' : 'have analyses'} running — it will be cancelled.`] : []),
    "The project folders on disk are not touched. This can't be undone.",
  ].join('\n');
}

/** One line for after the delete. */
export function deleteSummary(r: { deleted: ReadonlyArray<{ analyses: number; findings: number }>; notFound: readonly string[]; cancelledJobs: number }): string {
  const n = r.deleted.length;
  const analyses = r.deleted.reduce((s, d) => s + d.analyses, 0);
  const findings = r.deleted.reduce((s, d) => s + d.findings, 0);
  const parts = [`Deleted ${n} project${n === 1 ? '' : 's'} (${analyses} analyses, ${findings} findings)`];
  if (r.cancelledJobs > 0) parts.push(`${r.cancelledJobs} running analysis job${r.cancelledJobs === 1 ? '' : 's'} cancelled`);
  if (r.notFound.length > 0) parts.push(`${r.notFound.length} already gone`);
  return parts.join(' · ') + '.';
}
