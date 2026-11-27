import { useEffect, useState } from 'react';
import { Link, useParams, useSearchParams } from 'react-router-dom';
import { getScanDiff, listScans } from '../api';
import type { Scan, ScanDiff as ScanDiffData, ScanDiffEntry, ScanDiffState } from '../types';
import { VERDICT_META } from '../verdict';
import { TAINT_META } from '../taint';
import { AdvisoryLink } from '../components/AdvisoryLink';
import { CONFIRMED_META } from '../confirmed';

const scanLabel = (s: Scan): string => {
  const when = new Date(s.createdAt).toLocaleString();
  const git = s.gitCommit ? ` · ${s.gitCommit.slice(0, 7)}${s.gitDirty ? '*' : ''}` : '';
  return `${when}${git}`;
};

const advisory = (e: ScanDiffEntry): string => e.aliases[0] ?? e.advisoryId;

/** Verdict/exploitability badges for one scan's state of a vulnerability. */
function StateBadges({ state }: { state: ScanDiffState }) {
  return (
    <span className="row" style={{ gap: 6, display: 'inline-flex', alignItems: 'center' }}>
      {state.confirmed ? (
        <span className="badge" style={{ background: CONFIRMED_META.color }} title={CONFIRMED_META.title}>
          Exploitable
        </span>
      ) : (
        <span className="badge" style={{ background: VERDICT_META[state.verdict].color }}>
          {VERDICT_META[state.verdict].label}
        </span>
      )}
      {state.taintStatus && (
        <span
          className="tag"
          style={{ borderColor: TAINT_META[state.taintStatus].color, color: TAINT_META[state.taintStatus].color }}
          title={TAINT_META[state.taintStatus].title}
        >
          {TAINT_META[state.taintStatus].short}
        </span>
      )}
    </span>
  );
}

function EntryRows({ entries, side }: { entries: ScanDiffEntry[]; side: 'head' | 'base' | 'both' }) {
  const emptyCell = <span className="muted">—</span>;
  return (
    <tbody>
      {entries.map((e) => (
        <tr key={`${e.package} ${e.advisoryId}`}>
          <td>
            {e.package}
            {e.vulnerableSymbol && <div className="muted small">{e.vulnerableSymbol}</div>}
          </td>
          <td>
            <AdvisoryLink id={advisory(e)} />
          </td>
          {side === 'both' ? (
            // Changed: separate "Before" and "Now" columns.
            <>
              <td>{e.base ? <StateBadges state={e.base} /> : emptyCell}</td>
              <td>{e.head ? <StateBadges state={e.head} /> : emptyCell}</td>
            </>
          ) : side === 'head' ? (
            <td>{e.head ? <StateBadges state={e.head} /> : emptyCell}</td>
          ) : (
            <td>{e.base ? <StateBadges state={e.base} /> : emptyCell}</td>
          )}
        </tr>
      ))}
    </tbody>
  );
}

function Section({
  title,
  color,
  entries,
  side,
  emptyNote,
}: {
  title: string;
  color: string;
  entries: ScanDiffEntry[];
  side: 'head' | 'base' | 'both';
  emptyNote: string;
}) {
  return (
    <div className="card">
      <h2 style={{ margin: '0 0 8px' }}>
        <span className="badge" style={{ background: color }}>{entries.length}</span> {title}
      </h2>
      {entries.length === 0 ? (
        <p className="muted small" style={{ margin: 0 }}>{emptyNote}</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Package</th>
              <th>Advisory</th>
              {side === 'both' ? (
                <>
                  <th>Before</th>
                  <th>Now</th>
                </>
              ) : (
                <th>{side === 'head' ? 'Now' : 'Before'}</th>
              )}
            </tr>
          </thead>
          <EntryRows entries={entries} side={side} />
        </table>
      )}
    </div>
  );
}

/** Compare two scans: what vulnerabilities appeared, were resolved, or changed
 * exploitability between them. Resolved is only meaningful for full scan runs. */
export function ScanDiffScreen() {
  const { id } = useParams<{ id: string }>();
  const [params, setParams] = useSearchParams();
  const [scans, setScans] = useState<Scan[]>([]);
  const [diff, setDiff] = useState<ScanDiffData | null>(null);
  const [error, setError] = useState<string | null>(null);

  const base = params.get('base') ?? undefined;
  const head = params.get('head') ?? undefined;

  // Load scan history; default to comparing the two most recent scans.
  useEffect(() => {
    if (!id) return;
    listScans(id)
      .then((list) => {
        setScans(list);
        if ((!base || !head) && list.length >= 2) {
          const next = new URLSearchParams(params);
          if (!head) next.set('head', list[0]!.id);
          if (!base) next.set('base', list[1]!.id);
          setParams(next, { replace: true });
        }
      })
      .catch((e) => setError((e as Error).message));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id]);

  // Fetch the diff whenever both endpoints are chosen.
  useEffect(() => {
    if (!id || !base || !head) return;
    setError(null);
    getScanDiff(id, base, head)
      .then(setDiff)
      .catch((e) => setError((e as Error).message));
  }, [id, base, head]);

  const pick = (which: 'base' | 'head', value: string) => {
    const next = new URLSearchParams(params);
    next.set(which, value);
    setParams(next, { replace: true });
  };

  return (
    <div>
      <div className="crumbs">
        <Link to="/">Projects</Link> / <Link to={`/projects/${id}`}>Project</Link> /{' '}
        <strong>Compare scans</strong>
      </div>

      <h1>Compare scans</h1>

      {error && <p className="error">{error}</p>}

      {scans.length < 2 ? (
        <div className="card">
          <p className="muted" style={{ margin: 0 }}>
            Need at least two scans to compare. Run another scan on the{' '}
            <Link to={`/projects/${id}`}>project page</Link>.
          </p>
        </div>
      ) : (
        <>
          <div className="card">
            <div className="row" style={{ gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
              <span className="muted small">Base</span>
              <select className="spec-select" value={base ?? ''} onChange={(e) => pick('base', e.target.value)}>
                {scans.map((s) => (
                  <option key={s.id} value={s.id}>{scanLabel(s)}</option>
                ))}
              </select>
              <span className="muted">→</span>
              <span className="muted small">Head</span>
              <select className="spec-select" value={head ?? ''} onChange={(e) => pick('head', e.target.value)}>
                {scans.map((s) => (
                  <option key={s.id} value={s.id}>{scanLabel(s)}</option>
                ))}
              </select>
            </div>
            {diff && (
              <p className="muted small" style={{ margin: '10px 0 0' }}>
                <b className="hot">+{diff.added.length}</b> new · <b className="ok">−{diff.removed.length}</b> resolved
                · <b>~{diff.changed.length}</b> changed · {diff.unchangedCount} unchanged. Resolved is reliable only
                when the newer scan deep-analyzed every package (a full “Run scan”).
              </p>
            )}
          </div>

          {diff && (
            <>
              <Section title="New" color="#E5484D" entries={diff.added} side="head" emptyNote="No new vulnerabilities." />
              <Section title="Changed exploitability" color="#B0831F" entries={diff.changed} side="both" emptyNote="No verdict or data-flow changes." />
              <Section title="Resolved" color="#46A758" entries={diff.removed} side="base" emptyNote="Nothing resolved between these scans." />
            </>
          )}
        </>
      )}
    </div>
  );
}
