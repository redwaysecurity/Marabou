import type { VexStatus } from '../types';
import { VEX_META, VEX_ORDER } from '../vex';

/** A stacked meter of VEX triage counts (the "status ledger") — one project's
 *  on its card, the whole workspace's in the summary. */
export function Ledger({ counts, emptyText = 'No vulnerabilities triaged yet.' }: { counts: Record<VexStatus, number>; emptyText?: string }) {
  const total = VEX_ORDER.reduce((n, s) => n + counts[s], 0);
  if (total === 0) return <div className="ledger-empty">{emptyText}</div>;
  return (
    <>
      <div className="ledger" title={`${total} vulnerabilities`}>
        {VEX_ORDER.map((s) =>
          counts[s] > 0 ? (
            <span key={s} style={{ width: `${(counts[s] / total) * 100}%`, background: VEX_META[s].color }} />
          ) : null,
        )}
      </div>
      <div className="ledger-legend">
        {VEX_ORDER.filter((s) => counts[s] > 0).map((s) => (
          <span key={s} className="ledger-key">
            <span className="ledger-dot" style={{ background: VEX_META[s].color }} />
            {counts[s]} {VEX_META[s].short}
          </span>
        ))}
      </div>
    </>
  );
}

/** The four verdict tiers as cells (`--pv` = the tier colour). Shared by the
 *  project card and the workspace summary so the two read the same. */
export const VERDICT_TIERS = [
  {
    key: 'exploitable',
    label: 'exploitable',
    color: '#E5484D',
    title: 'Confirmed exploitable: a vulnerable call is reachable in shipped app code AND user input reaches it.',
  },
  {
    key: 'reachable',
    label: 'reachable',
    color: '#DB7A0E',
    title: 'Reachable / used-in-app but NOT confirmed exploitable — the vulnerable code is used, no user-input flow proven.',
  },
  {
    key: 'unknown',
    label: 'unknown',
    color: '#B0831F',
    title: 'Could not be decided (ambiguity, loaded-but-unmatched, framework-internal, …).',
  },
  {
    key: 'notReachable',
    label: 'not reachable',
    color: '#46A758',
    title: 'Provably not loadable / not called from the app.',
  },
] as const;

export function VerdictTiers({ counts, className = 'project-verdicts' }: { counts: Record<(typeof VERDICT_TIERS)[number]['key'], number>; className?: string }) {
  return (
    <div className={className}>
      {VERDICT_TIERS.map((t) => (
        <span key={t.key} className={`pv-cell${counts[t.key] > 0 ? ' hot' : ''}`} style={{ ['--pv' as string]: t.color }} title={t.title}>
          <b className="pv-num">{counts[t.key]}</b>
          <span className="pv-label">{t.label}</span>
        </span>
      ))}
    </div>
  );
}
