import type { Verdict } from './types';

/**
 * Confidence-ladder presentation. Order/labels match the CLI's contract:
 * `reachable` > `used-in-app` > `unknown` > `not-reachable`. Only `reachable`
 * is a proven path (the CI gate); `unknown` is never "safe".
 */
export const VERDICT_META: Record<Verdict, { label: string; color: string; rank: number }> = {
  reachable: { label: 'Reachable', color: '#E5484D', rank: 0 },
  'used-in-app': { label: 'Used in app', color: '#DB7A0E', rank: 1 },
  unknown: { label: 'Unknown', color: '#B0831F', rank: 2 },
  'not-reachable': { label: 'Not reachable', color: '#46A758', rank: 3 },
};

export function verdictRank(v: Verdict): number {
  return VERDICT_META[v].rank;
}

/** Verdicts in confidence-ladder order (for the Triage verdict filter buttons). */
export const VERDICT_ORDER: Verdict[] = ['reachable', 'used-in-app', 'unknown', 'not-reachable'];
