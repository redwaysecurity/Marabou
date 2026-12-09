import type { FindingContextRow, VulnerabilityRow } from './repo.js';

/**
 * Derived views over the npm-script contexts (item 4): presentation only. The
 * default lists and counters stay app-runtime; these answer "what do the build
 * and dev scripts expose that the deployed app does not".
 */

/** Verdict counts of one script context over an analysis's findings. */
export interface ContextVerdictCounts {
  reachable: number;
  unknown: number;
  notReachable: number;
}

/** A context as the analysis saw it (`report.contexts`), plus its verdict counts. */
export interface AnalysisContextRow {
  name: string;
  command: string;
  kind: 'node-script' | 'bin' | 'opaque';
  entry?: string;
  binPackage?: string;
  configNamed?: string[];
  via?: string[];
  serverLike?: string;
  closure?: { bounded: boolean; files: number; packages: number };
  counts: ContextVerdictCounts;
}

/**
 * A "script-only exposure": the deployed app cannot reach it (`not-reachable`,
 * which includes dev-only packages), but at least one npm script loads the
 * package without a proof of absence.
 */
export function isScriptOnlyExposure(row: Pick<VulnerabilityRow, 'verdict' | 'scriptExposure'>): boolean {
  return row.verdict === 'not-reachable' && (row.scriptExposure?.length ?? 0) > 0;
}

/** Per-context verdict counts over the `contexts` of a set of findings. */
export function contextVerdictCounts(findingContexts: (FindingContextRow[] | null | undefined)[]): Record<string, ContextVerdictCounts> {
  const out: Record<string, ContextVerdictCounts> = {};
  for (const list of findingContexts) {
    for (const c of list ?? []) {
      const name = c.context.replace(/^script:/, '');
      const row = out[name] ?? (out[name] = { reachable: 0, unknown: 0, notReachable: 0 });
      // `reachable` arrives with phase B; phase A only produces the other two.
      if ((c.verdict as string) === 'reachable') row.reachable++;
      else if (c.verdict === 'unknown') row.unknown++;
      else row.notReachable++;
    }
  }
  return out;
}

/** Join an analysis's contexts with their counts (a context no finding mentions has zeros). */
export function analysisContextRows(contexts: unknown, findingContexts: (FindingContextRow[] | null | undefined)[]): AnalysisContextRow[] {
  const counts = contextVerdictCounts(findingContexts);
  const list = Array.isArray(contexts) ? (contexts as Omit<AnalysisContextRow, 'counts'>[]) : [];
  return list.map((c) => ({ ...c, counts: counts[c.name] ?? { reachable: 0, unknown: 0, notReachable: 0 } }));
}
