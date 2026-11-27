import { Fragment, useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { AdvisoryLink } from '../components/AdvisoryLink';
import {
  deleteAllGlobalSpecs,
  deleteGlobalSpec,
  listGlobalSpecs,
  setGlobalSpecEnabled,
  updateGlobalSpec,
  uploadGlobalSpecs,
} from '../api';
import type { ProjectSpecRow } from '../types';
import { SpecFieldsHelp } from '../components/SpecFieldsHelp';

const SOURCE_COLOR: Record<string, string> = {
  generated: '#6E7686',
  uploaded: '#2c6fbb',
  edited: '#13b5a6',
};

/** Rows per page — the library grows to hundreds of specs, so it paginates. */
const PAGE_SIZE = 25;

type SortKey = 'enabled' | 'package' | 'advisory' | 'source' | 'createdAt' | 'updatedAt';
type Sort = { key: SortKey; dir: 'asc' | 'desc' };

const advisoryLabel = (s: ProjectSpecRow): string => s.spec.aliases?.[0] ?? s.advisoryId;
/** Rows from a server predating the column carry no flag — they are enabled. */
const isEnabled = (s: ProjectSpecRow): boolean => s.enabled !== false;
/** Compact local date; full timestamp goes in the cell title. */
const fmtDate = (iso: string): string => new Date(iso).toLocaleDateString();

/**
 * The GLOBAL spec library — the tool-wide "internal repository" of
 * vulnerable-function specs, available to every project's deep analysis.
 * (A project's own spec of the same package+advisory overrides the global one.)
 */
export function SpecsLibrary() {
  const [specs, setSpecs] = useState<ProjectSpecRow[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const [draft, setDraft] = useState('');
  const [sort, setSort] = useState<Sort>({ key: 'updatedAt', dir: 'desc' });
  const [query, setQuery] = useState('');
  const [page, setPage] = useState(0);
  const fileRef = useRef<HTMLInputElement>(null);

  const toggleSort = (key: SortKey) =>
    setSort((prev) => (prev.key === key ? { key, dir: prev.dir === 'asc' ? 'desc' : 'asc' } : { key, dir: 'asc' }));
  const arrow = (key: SortKey) => (sort.key === key ? (sort.dir === 'asc' ? ' ▲' : ' ▼') : '');
  const ariaSort = (key: SortKey): 'ascending' | 'descending' | 'none' =>
    sort.key === key ? (sort.dir === 'asc' ? 'ascending' : 'descending') : 'none';

  const sorted = useMemo(() => {
    const val = (s: ProjectSpecRow): string => {
      switch (sort.key) {
        case 'enabled': return isEnabled(s) ? '1' : '0';
        case 'package': return s.package.toLowerCase();
        case 'advisory': return advisoryLabel(s).toLowerCase();
        case 'source': return s.source;
        case 'createdAt': return s.createdAt; // ISO strings sort chronologically
        case 'updatedAt': return s.updatedAt;
      }
    };
    const dir = sort.dir === 'asc' ? 1 : -1;
    return [...specs].sort((a, b) => {
      const cmp = val(a).localeCompare(val(b));
      // Stable tiebreak so equal keys keep a fixed order.
      return cmp !== 0 ? cmp * dir : `${a.package} ${advisoryLabel(a)}`.localeCompare(`${b.package} ${advisoryLabel(b)}`);
    });
  }, [specs, sort]);

  // Filter by PACKAGE or ADVISORY (id + any alias) — the two things an analyst
  // knows a spec by. Case-insensitive substring over the sorted rows.
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return sorted;
    return sorted.filter((s) =>
      [s.package, s.advisoryId, ...(s.spec.aliases ?? [])].join(' ').toLowerCase().includes(q),
    );
  }, [sorted, query]);

  const pageCount = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const clampedPage = Math.min(page, pageCount - 1);
  const paged = filtered.slice(clampedPage * PAGE_SIZE, clampedPage * PAGE_SIZE + PAGE_SIZE);
  // Jump back to the first page whenever the result set changes (search / re-sort).
  useEffect(() => {
    setPage(0);
  }, [query, sort]);

  const reload = () => listGlobalSpecs().then(setSpecs).catch((e) => setError(e.message));
  const disabledCount = specs.filter((s) => !isEnabled(s)).length;
  useEffect(() => {
    void reload();
  }, []);

  function announce(msg: string) {
    setNotice(msg);
    setError(null);
    setTimeout(() => setNotice(null), 4000);
  }

  async function onFile(e: React.ChangeEvent<HTMLInputElement>) {
    const files = Array.from(e.target.files ?? []);
    if (files.length === 0) return;
    setBusy(true);
    setError(null);
    let imported = 0;
    const failed: string[] = [];
    for (const file of files) {
      try {
        const { imported: n } = await uploadGlobalSpecs(await file.text());
        imported += n;
      } catch (err) {
        failed.push(`${file.name}: ${(err as Error).message}`);
      }
    }
    setBusy(false);
    if (fileRef.current) fileRef.current.value = '';
    await reload();
    if (failed.length > 0) {
      setError(`Imported ${imported} spec(s); ${failed.length} file(s) failed — ${failed.join('; ')}`);
    } else {
      announce(`Imported ${imported} spec(s) from ${files.length} file(s) into the global library.`);
    }
  }

  function startEdit(s: ProjectSpecRow) {
    setEditing(s.id);
    setDraft(JSON.stringify(s.spec, null, 2));
    setError(null);
  }

  async function saveEdit(specId: string) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(draft);
    } catch {
      setError('The spec is not valid JSON.');
      return;
    }
    try {
      await updateGlobalSpec(specId, parsed as never);
      setEditing(null);
      announce('Spec saved.');
      await reload();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function toggleEnabled(s: ProjectSpecRow) {
    const enabled = !isEnabled(s);
    // Optimistic: flip the row now, roll back if the server refuses.
    setSpecs((prev) => prev.map((x) => (x.id === s.id ? { ...x, enabled } : x)));
    try {
      await setGlobalSpecEnabled(s.id, enabled);
      setError(null);
    } catch (e) {
      setSpecs((prev) => prev.map((x) => (x.id === s.id ? { ...x, enabled: !enabled } : x)));
      setError((e as Error).message);
    }
  }

  async function remove(specId: string) {
    if (!confirm('Delete this spec from the global library?')) return;
    try {
      await deleteGlobalSpec(specId);
      await reload();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function removeAll() {
    if (specs.length === 0) return;
    if (!confirm(`Delete all ${specs.length} spec(s) from the global library? This can't be undone.`)) return;
    try {
      const { deleted } = await deleteAllGlobalSpecs();
      announce(`Deleted ${deleted} spec(s).`);
      await reload();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  const patternText = (p: string | string[]) => (Array.isArray(p) ? p.join(' · ') : p);

  return (
    <div>
      <div className="crumbs">
        <Link to="/">Projects</Link> / <strong>Spec library</strong>
      </div>

      <div className="card">
        <div className="row spread">
          <div>
            <p className="eyebrow" style={{ margin: 0 }}>Shared analysis inputs</p>
            <h2 style={{ margin: '2px 0 0' }}>
              Global spec library{' '}
              <span className="muted" style={{ fontWeight: 400, fontSize: '0.7em' }}>
                · {specs.length} spec{specs.length === 1 ? '' : 's'}
                {disabledCount > 0 && ` · ${disabledCount} disabled`}
              </span>
            </h2>
          </div>
          <div className="row">
            <button className="accent" disabled={busy} onClick={() => fileRef.current?.click()}>
              Upload spec files
            </button>
            <input ref={fileRef} type="file" accept=".yaml,.yml,.json" multiple hidden onChange={onFile} />
            {specs.length > 0 && (
              <button className="ghost" disabled={busy} onClick={removeAll} title="Delete every spec in the global library">
                Delete all
              </button>
            )}
          </div>
        </div>
        <p className="muted small" style={{ marginBottom: 0 }}>
          These specs are available to <strong>every</strong> project's deep analysis. A project's own
          spec of the same package + advisory overrides the global one. A spec names the vulnerable API
          of a package (Jelly access-path pattern, e.g.{' '}
          <span className="mono">call &lt;lodash&gt;.template</span>). A <strong>disabled</strong> spec stays
          in the library but is not used by deep analysis and is not offered in its spec picker.
        </p>
        {notice && <p className="notice">{notice}</p>}
        {error && <p className="error">{error}</p>}
      </div>

      <SpecFieldsHelp />

      {specs.length === 0 ? (
        <div className="empty">No global specs yet. Upload one or more YAML/JSON spec files to share them across all projects.</div>
      ) : (
        <div className="card">
          <div className="row spread spec-filter">
            <input
              className="spec-search"
              type="search"
              placeholder="Search by package or advisory — e.g. lodash, CVE-2026-14257, GHSA-…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              aria-label="Search specs by package or advisory"
            />
            <span className="muted small" aria-live="polite">
              {query.trim()
                ? `${filtered.length} of ${specs.length} match`
                : `${specs.length} spec${specs.length === 1 ? '' : 's'}`}
            </span>
          </div>
          {filtered.length === 0 ? (
            <div className="empty">No specs match “{query.trim()}”.</div>
          ) : (
          <>
          <table>
            <thead>
              <tr>
                <th className="sortable" aria-sort={ariaSort('enabled')} onClick={() => toggleSort('enabled')}>Enabled{arrow('enabled')}</th>
                <th className="sortable" aria-sort={ariaSort('package')} onClick={() => toggleSort('package')}>Package{arrow('package')}</th>
                <th className="sortable" aria-sort={ariaSort('advisory')} onClick={() => toggleSort('advisory')}>Advisory{arrow('advisory')}</th>
                <th>Pattern</th>
                <th className="sortable" aria-sort={ariaSort('source')} onClick={() => toggleSort('source')}>Source{arrow('source')}</th>
                <th className="sortable" aria-sort={ariaSort('createdAt')} onClick={() => toggleSort('createdAt')}>Uploaded{arrow('createdAt')}</th>
                <th className="sortable" aria-sort={ariaSort('updatedAt')} onClick={() => toggleSort('updatedAt')}>Edited{arrow('updatedAt')}</th>
                <th style={{ textAlign: 'right' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {paged.map((s) => (
                <Fragment key={s.id}>
                  <tr className={isEnabled(s) ? undefined : 'spec-disabled'}>
                    <td>
                      <input
                        id={`spec-enabled-${s.id}`}
                        className="spec-switch"
                        type="checkbox"
                        role="switch"
                        checked={isEnabled(s)}
                        onChange={() => toggleEnabled(s)}
                        aria-label={`${isEnabled(s) ? 'Disable' : 'Enable'} ${s.package} ${advisoryLabel(s)}`}
                        title={isEnabled(s) ? 'Enabled — used by deep analysis' : 'Disabled — not used by deep analysis'}
                      />
                    </td>
                    <td>{s.package}</td>
                    <td><AdvisoryLink id={s.spec.aliases?.[0] ?? s.advisoryId} /></td>
                    <td className="mono small">{patternText(s.spec.apiPattern)}</td>
                    <td>
                      <span className="badge" style={{ background: SOURCE_COLOR[s.source] }}>{s.source}</span>
                    </td>
                    <td className="muted small" title={new Date(s.createdAt).toLocaleString()}>{fmtDate(s.createdAt)}</td>
                    <td className="muted small" title={new Date(s.updatedAt).toLocaleString()}>
                      {s.updatedAt !== s.createdAt ? fmtDate(s.updatedAt) : <span className="muted">—</span>}
                    </td>
                    <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                      <button className="btn-sm secondary" onClick={() => (editing === s.id ? setEditing(null) : startEdit(s))}>
                        {editing === s.id ? 'Cancel' : 'Edit'}
                      </button>{' '}
                      <button className="btn-sm ghost" onClick={() => remove(s.id)}>Delete</button>
                    </td>
                  </tr>
                  {editing === s.id && (
                    <tr>
                      <td colSpan={8}>
                        <textarea className="spec-editor mono" value={draft} onChange={(e) => setDraft(e.target.value)} />
                        <div className="row" style={{ justifyContent: 'flex-end', marginTop: 6 }}>
                          <button className="btn-sm" onClick={() => saveEdit(s.id)}>Save spec</button>
                        </div>
                      </td>
                    </tr>
                  )}
                </Fragment>
              ))}
            </tbody>
          </table>
          {pageCount > 1 && (
            <div className="row spread spec-pager">
              <span className="muted small">
                Showing {clampedPage * PAGE_SIZE + 1}–{Math.min((clampedPage + 1) * PAGE_SIZE, filtered.length)} of{' '}
                {filtered.length}
              </span>
              <div className="row" style={{ gap: 6, alignItems: 'center' }}>
                <button
                  className="btn-sm ghost"
                  disabled={clampedPage === 0}
                  onClick={() => setPage((p) => Math.max(0, p - 1))}
                >
                  ← Prev
                </button>
                <span className="muted small mono">
                  Page {clampedPage + 1} / {pageCount}
                </span>
                <button
                  className="btn-sm ghost"
                  disabled={clampedPage >= pageCount - 1}
                  onClick={() => setPage((p) => Math.min(pageCount - 1, p + 1))}
                >
                  Next →
                </button>
              </div>
            </div>
          )}
          </>
          )}
        </div>
      )}
    </div>
  );
}
