import { useEffect, useMemo, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { analysisLogDownloadUrl, getAnalysisContexts, getAnalysisLog, getAnalysisLogRaw } from '../api';
import { ScriptContextsTable } from '../components/ScriptContextsTable';
import type { AnalysisContexts, AnalysisLog, ScanLogDigestEntry, ScanLogLevel } from '../types';
import {
  LEVEL_META,
  LEVEL_ORDER,
  commandLineOf,
  emptyReason,
  filterLogEntries,
  formatDuration,
  hasDetail,
} from '../scanlog';

/**
 * The debug log of ONE package analysis.
 *
 * The file on disk is the truth and it is mostly repetition — measured, a real
 * deep-analyze wrote 1906 lines of which only 146 were distinct messages. So the
 * default view GROUPS: one row per distinct message, carrying its occurrence
 * count and the raw text of its first occurrence (the one that names a real
 * file and line). Nothing is discarded to achieve that — "Raw" serves the whole
 * file, and the download button hands over every byte.
 */
export function ScanLogView() {
  const { id } = useParams<{ id: string }>();
  const [log, setLog] = useState<AnalysisLog | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [contexts, setContexts] = useState<AnalysisContexts | null>(null);
  const [view, setView] = useState<'digest' | 'raw'>('digest');
  const [raw, setRaw] = useState<string | null>(null);
  const [rawError, setRawError] = useState<string | null>(null);
  const [levels, setLevels] = useState<Set<ScanLogLevel>>(new Set());
  const [actor, setActor] = useState('');
  const [query, setQuery] = useState('');
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [copied, setCopied] = useState<string | null>(null);

  useEffect(() => {
    if (!id) return;
    setError(null);
    getAnalysisLog(id)
      .then(setLog)
      .catch((e: Error) => setError(e.message));
    // Best-effort: an analysis from before script contexts simply has none.
    getAnalysisContexts(id).then(setContexts).catch(() => setContexts(null));
  }, [id]);

  // The raw text is the whole file, so it is fetched only when asked for.
  useEffect(() => {
    if (view !== 'raw' || raw !== null || !id) return;
    getAnalysisLogRaw(id)
      .then(setRaw)
      .catch((e: Error) => setRawError(e.message));
  }, [view, raw, id]);

  const filter = useMemo(() => ({ levels, actor, query }), [levels, actor, query]);
  const entries = log?.available ? log.digest.entries : [];
  const visible = useMemo(() => filterLogEntries(entries, filter), [entries, filter]);

  if (error) return <div className="error">{error}</div>;
  if (!log) return <div className="muted">Loading the scan log…</div>;

  const toggleLevel = (l: ScanLogLevel) =>
    setLevels((prev) => {
      const next = new Set(prev);
      if (next.has(l)) next.delete(l);
      else next.add(l);
      return next;
    });

  const copy = (text: string, key: string) => {
    void navigator.clipboard.writeText(text).then(() => {
      setCopied(key);
      setTimeout(() => setCopied(null), 1500);
    });
  };

  return (
    <div className="stack">
      <div className="row" style={{ justifyContent: 'space-between', alignItems: 'baseline' }}>
        <div>
          <h2 style={{ marginBottom: 2 }}>Scan log — {log.package}</h2>
          <div className="muted">
            Analysis {log.analysisId.slice(0, 8)} · status {log.status}
          </div>
        </div>
        <div className="row" style={{ gap: 6 }}>
          <a className="btn-sm secondary" href={analysisLogDownloadUrl(log.analysisId)} download>
            Download
          </a>
          <Link className="btn-sm secondary" to={`/projects/${log.projectId}`}>
            ← Project
          </Link>
        </div>
      </div>

      {contexts && contexts.contexts.length > 0 && (
        <ScriptContextsTable contexts={contexts.contexts} projectId={log.projectId} />
      )}

      {!log.available && (
        <div className="card">
          <strong>No log for this analysis.</strong>
          <p className="muted" style={{ marginBottom: 0 }}>
            {log.reason}
          </p>
        </div>
      )}

      {log.available && (
        <>
          <div className="card">
            <div className="row" style={{ gap: 14, flexWrap: 'wrap', alignItems: 'center' }}>
              <span>
                <strong>{log.digest.total}</strong> records
              </span>
              <span className="muted">
                grouped into <strong>{log.digest.distinct}</strong> distinct messages
              </span>
              {LEVEL_ORDER.filter((l) => log.digest.byLevel[l] > 0).map((l) => (
                <span key={l} className="tag" title={LEVEL_META[l].title} style={{ borderColor: LEVEL_META[l].color, color: LEVEL_META[l].color }}>
                  {log.digest.byLevel[l]} {LEVEL_META[l].label.toLowerCase()}
                </span>
              ))}
              {log.digest.malformed > 0 && (
                <span
                  className="tag"
                  style={{ borderColor: '#B0831F', color: '#B0831F' }}
                  title="Unreadable trailing record(s) — the process was almost certainly killed mid-write. The rest of the log is intact."
                >
                  {log.digest.malformed} truncated
                </span>
              )}
            </div>
          </div>

          <div className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
            <div className="row" style={{ gap: 4 }}>
              <button
                className={`btn-sm ${view === 'digest' ? '' : 'secondary'}`}
                onClick={() => setView('digest')}
              >
                Grouped
              </button>
              <button
                className={`btn-sm ${view === 'raw' ? '' : 'secondary'}`}
                onClick={() => setView('raw')}
                title="Every record, in order, exactly as written."
              >
                Raw
              </button>
            </div>
            {view === 'digest' && (
              <>
                {LEVEL_ORDER.filter((l) => log.digest.byLevel[l] > 0).map((l) => (
                  <button
                    key={l}
                    className={`tag ${levels.has(l) ? 'sel' : ''}`}
                    title={LEVEL_META[l].title}
                    onClick={() => toggleLevel(l)}
                  >
                    {LEVEL_META[l].label}
                  </button>
                ))}
                <select value={actor} onChange={(e) => setActor(e.target.value)}>
                  <option value="">every actor</option>
                  {log.digest.actors.map((a) => (
                    <option key={a} value={a}>
                      {a}
                    </option>
                  ))}
                </select>
                <input
                  type="search"
                  placeholder="search messages, steps, command lines…"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  style={{ minWidth: 260 }}
                />
              </>
            )}
          </div>

          {view === 'raw' ? (
            rawError ? (
              <div className="error">{rawError}</div>
            ) : raw === null ? (
              <div className="muted">Loading the raw log…</div>
            ) : (
              <pre className="logview raw">{raw}</pre>
            )
          ) : visible.length === 0 ? (
            <div className="card muted">{emptyReason(entries, filter) ?? 'Nothing to show.'}</div>
          ) : (
            <div className="logview">
              {visible.map((e) => (
                <LogRow
                  key={e.key}
                  entry={e}
                  open={expanded.has(e.key)}
                  copiedKind={copied?.startsWith(`${e.key}:`) ? copied.slice(e.key.length + 1) : null}
                  onCopy={(text, kind) => copy(text, `${e.key}:${kind}`)}
                  onToggle={() =>
                    setExpanded((prev) => {
                      const next = new Set(prev);
                      if (next.has(e.key)) next.delete(e.key);
                      else next.add(e.key);
                      return next;
                    })
                  }
                />
              ))}
            </div>
          )}
        </>
      )}
    </div>
  );
}

function LogRow({
  entry,
  open,
  copiedKind,
  onToggle,
  onCopy,
}: {
  entry: ScanLogDigestEntry;
  open: boolean;
  copiedKind: string | null;
  onToggle: () => void;
  onCopy: (text: string, kind: string) => void;
}) {
  const meta = LEVEL_META[entry.level];
  const cmd = commandLineOf(entry);
  const expandable = hasDetail(entry);
  return (
    <div className="logrow">
      <div className="row" style={{ gap: 8, alignItems: 'baseline' }}>
        <span className="logrow-level" style={{ color: meta.color }} title={meta.title}>
          {entry.level}
        </span>
        <span className="muted logrow-actor" title={entry.how ? `ran ${entry.how}` : undefined}>
          {entry.actor}
          {entry.how ? ` · ${entry.how}` : ''}
        </span>
        <span className="logrow-msg">{entry.sample}</span>
        {entry.count > 1 && (
          <span className="tag" title={`This message occurred ${entry.count} times. Only the first is shown, with its real location.`}>
            ×{entry.count}
          </span>
        )}
        {entry.durationMs !== undefined && (
          <span className="tag" title="How long this step took.">
            {formatDuration(entry.durationMs)}
          </span>
        )}
        {expandable && (
          <button className="btn-sm secondary" onClick={onToggle}>
            {open ? 'hide' : 'details'}
          </button>
        )}
      </div>
      {open && cmd && (
        <div className="logrow-cmd">
          <div className="row" style={{ justifyContent: 'space-between', alignItems: 'center' }}>
            <strong className="muted">Command line</strong>
            <button className="btn-sm secondary" onClick={() => onCopy(cmd, 'cmd')}>
              {copiedKind === 'cmd' ? 'copied' : 'copy'}
            </button>
          </div>
          <pre>{cmd}</pre>
        </div>
      )}
      {open && entry.detail && (
        <pre className="logrow-detail">
          {JSON.stringify(
            // The command line is rendered above with its own copy button; repeating
            // it in the JSON dump just buries everything else.
            Object.fromEntries(Object.entries(entry.detail).filter(([k]) => k !== 'commandLine')),
            null,
            2,
          )}
        </pre>
      )}
    </div>
  );
}
