import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createProject, deleteProject, deleteProjects, getWorkspaceTrend, listProjects } from '../api';
import { confirmDeleteMessage, deleteSummary, pruneSelected, selectionState, toggleSelected } from '../bulk-delete';
import type { ProjectWithCounts, WorkspaceTrendPoint } from '../types';
import { loadPathHistory, pushPathHistory, savePathHistory } from '../path-history';
import { ProjectCard } from '../components/ProjectCard';
import { loadExpanded, pruneExpanded, saveExpanded, toggleExpanded } from '../expanded-cards';
import { WorkspaceSummary } from '../components/WorkspaceSummary';
import { ProjectListHeader } from '../components/ProjectListHeader';
import { DEFAULT_SORT, SORT_COLUMNS, loadProjectSort, nextSort, saveProjectSort, selectRange, sortProjects, type ProjectSort } from '../project-sort';

/** Dashboard: add/remove projects and read each one's triage ledger. */
export function ProjectsDashboard() {
  const [projects, setProjects] = useState<ProjectWithCounts[]>([]);
  // The workspace history, loaded beside the projects; a failure is shown on
  // the summary, not swallowed (an old server build has no route for it).
  const [trend, setTrend] = useState<WorkspaceTrendPoint[]>([]);
  const [trendError, setTrendError] = useState<string | null>(null);
  const [path, setPath] = useState('');
  const [name, setName] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // Paths added before, most recent first — remembered per browser (see path-history.ts).
  const [history, setHistory] = useState<string[]>(() => loadPathHistory());
  const remember = (p: string) => {
    const next = pushPathHistory(history, p);
    setHistory(next);
    savePathHistory(next);
  };
  const forgetHistory = () => {
    setHistory([]);
    savePathHistory([]);
  };

  // Cards are collapsed by default; the expanded ones are remembered per browser.
  const [expanded, setExpanded] = useState<Set<string>>(() => loadExpanded());
  const keep = (next: Set<string>) => {
    setExpanded(next);
    saveExpanded(next);
  };
  const setAll = (open: boolean) => keep(open ? new Set(projects.map((p) => p.id)) : new Set());
  // Multi-select delete. The selection lives only in this page: a reload clears it.
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [deleting, setDeleting] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const selection = selectionState(selected, projects.length);
  // The order of the list: a column of the collapsed row, remembered per browser. The
  // default is the server's order (most recently added first). Selection and expansion
  // are sets of ids, so neither depends on the order.
  const [sort, setSort] = useState<ProjectSort>(() => loadProjectSort());
  const applySort = (next: ProjectSort) => {
    setSort(next);
    saveProjectSort(next);
  };
  const shown = useMemo(() => sortProjects(projects, sort), [projects, sort]);
  const sortedBy = SORT_COLUMNS.find((c) => c.key === sort.key);
  // The cards are memoised, so they get callbacks that never change: each reads the
  // current state through a functional update or a ref.
  const shownIds = useRef<string[]>([]);
  shownIds.current = shown.map((p) => p.id);
  // Shift-click selects from the last box clicked to this one, in the order on screen.
  const anchor = useRef<string | null>(null);
  const select = useCallback((id: string, range: boolean) => {
    const from = anchor.current;
    setSelected((cur) => (range ? selectRange(cur, shownIds.current, from, id) : toggleSelected(cur, id)));
    anchor.current = id;
  }, []);
  const toggle = useCallback((id: string) => {
    setExpanded((cur) => {
      const next = toggleExpanded(cur, id);
      saveExpanded(next);
      return next;
    });
  }, []);

  const reload = () =>
    Promise.all([
      listProjects()
        .then((list) => {
          setProjects(list);
          setSelected((cur) => pruneSelected(cur, list.map((p) => p.id)));
          // Forget cards of projects that are gone, so the stored list stays bounded.
          setExpanded((cur) => {
            const next = pruneExpanded(cur, list.map((p) => p.id));
            if (next.size !== cur.size) saveExpanded(next);
            return next.size !== cur.size ? next : cur;
          });
        })
        .catch((e) => setError(e.message)),
      getWorkspaceTrend()
        .then((t) => {
          setTrend(t);
          setTrendError(null);
        })
        .catch((e) => setTrendError((e as Error).message)),
    ]);
  useEffect(() => {
    void reload();
  }, []);

  async function add() {
    setBusy(true);
    setError(null);
    try {
      await createProject(path.trim(), name.trim() || undefined);
      remember(path);
      setPath('');
      setName('');
      await reload();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function remove(id: string, projName: string) {
    if (!confirm(`Remove "${projName}" and all its analyses and triage decisions? This can't be undone.`)) return;
    try {
      await deleteProject(id);
      await reload();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  const removeLatest = useRef(remove);
  removeLatest.current = remove;
  const removeOne = useCallback((id: string, projName: string) => void removeLatest.current(id, projName), []);

  async function removeSelected() {
    const chosen = projects.filter((p) => selected.has(p.id));
    if (chosen.length === 0) return;
    if (!confirm(confirmDeleteMessage(chosen.map((p) => ({ name: p.name, running: p.lastAnalysis?.status === 'running' }))))) return;
    setDeleting(true);
    setError(null);
    setNotice(null);
    try {
      const r = await deleteProjects(chosen.map((p) => p.id));
      setNotice(deleteSummary(r));
      setSelected(new Set());
    } catch (e) {
      // All-or-nothing on the server: a failure deleted nothing, the selection stays.
      setError(`Nothing was deleted: ${(e as Error).message}`);
    } finally {
      setDeleting(false);
      await reload();
    }
  }

  return (
    <div>
      <p className="eyebrow">Workspace</p>
      <h1>Projects</h1>

      <div className="card add-panel">
        <h3>Add a project</h3>
        <div className="add-grid">
          <div>
            <label className="field-label" htmlFor="p-path">Project path</label>
            <input
              id="p-path"
              type="text"
              value={path}
              placeholder="/absolute/path/to/react-native-app"
              list={history.length > 0 ? 'p-path-history' : undefined}
              autoComplete="off"
              onChange={(e) => setPath(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && path.trim() && add()}
            />
            {/* The browser's own suggestion list, fed by paths added before. */}
            {history.length > 0 && (
              <datalist id="p-path-history">
                {history.map((h) => (
                  <option key={h} value={h} />
                ))}
              </datalist>
            )}
          </div>
          <div>
            <label className="field-label" htmlFor="p-name">Name (optional)</label>
            <input
              id="p-name"
              type="text"
              value={name}
              placeholder="auto from folder"
              onChange={(e) => setName(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && path.trim() && add()}
            />
          </div>
          <div style={{ display: 'flex', alignItems: 'flex-end' }}>
            <button className="accent" disabled={!path.trim() || busy} onClick={add}>
              {busy ? 'Adding…' : 'Add project'}
            </button>
          </div>
        </div>
        {history.length > 0 && (
          <div className="row small" style={{ gap: 6, flexWrap: 'wrap', alignItems: 'center', marginTop: 8 }}>
            <span className="muted">Recent:</span>
            {history.slice(0, 6).map((h) => (
              <button
                key={h}
                type="button"
                className="tag"
                title={h}
                onClick={() => setPath(h)}
                style={{ maxWidth: 320, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
              >
                {h}
              </button>
            ))}
            <button type="button" className="ghost" onClick={forgetHistory} title="Forget the recent paths remembered by this browser">
              clear
            </button>
          </div>
        )}
        <p className="muted small" style={{ marginBottom: 0, marginTop: 8 }}>
          The folder must contain a lockfile. Marabou reads it in place — nothing is installed or modified.
        </p>
        {error && <p className="error" style={{ marginTop: 10 }}>{error}</p>}
      </div>

      {projects.length === 0 ? (
        <div className="empty empty-brand">
          <p style={{ margin: 0, fontWeight: 500, color: 'var(--text-2)' }}>No projects yet</p>
          <p className="small" style={{ margin: '4px 0 0' }}>
            Add one above to start tracing reachable vulnerabilities.
          </p>
        </div>
      ) : (
        <>
        <WorkspaceSummary projects={projects} trend={trend} trendError={trendError} />
        <div className="project-list-bar">
          <span className="row" style={{ gap: 10, alignItems: 'center' }}>
            <label className="row small" style={{ gap: 6, alignItems: 'center', cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={selection === 'all'}
                ref={(el) => {
                  if (el) el.indeterminate = selection === 'some';
                }}
                onChange={() => setSelected(selection === 'all' ? new Set() : new Set(projects.map((p) => p.id)))}
              />
              Select all
            </label>
            <span className="muted small" aria-live="polite">
              {projects.length} project{projects.length === 1 ? '' : 's'} · {expanded.size} expanded
              {selected.size > 0 ? ` · ${selected.size} selected` : ''}
              {' · '}
              {sortedBy ? `sorted by ${sortedBy.label.toLowerCase()}, ${sort.dir === 'asc' ? 'ascending' : 'descending'}` : 'most recently added first'}
            </span>
          </span>
          <span className="row" style={{ gap: 6 }}>
            {selected.size > 0 && (
              <>
                <button type="button" className="ghost" disabled={deleting} onClick={() => setSelected(new Set())}>
                  Clear selection
                </button>
                <button type="button" className="danger" disabled={deleting} onClick={removeSelected}>
                  {deleting ? 'Deleting…' : `Delete selected (${selected.size})`}
                </button>
              </>
            )}
            {sort.key !== null && (
              <button type="button" className="ghost" onClick={() => applySort(DEFAULT_SORT)} title="Back to the default order: most recently added first">
                Default order
              </button>
            )}
            <button type="button" className="ghost" disabled={expanded.size === projects.length} onClick={() => setAll(true)}>
              Expand all
            </button>
            <button type="button" className="ghost" disabled={expanded.size === 0} onClick={() => setAll(false)}>
              Collapse all
            </button>
          </span>
        </div>
        {notice && <p className="muted small" role="status" style={{ margin: '0 0 8px' }}>{notice}</p>}
        <ProjectListHeader sort={sort} onSort={(key) => applySort(nextSort(sort, key))} />
        <div className="project-list">
          {shown.map((p) => (
            <ProjectCard
              key={p.id}
              project={p}
              expanded={expanded.has(p.id)}
              onToggle={toggle}
              onRemove={removeOne}
              selected={selected.has(p.id)}
              onSelect={select}
            />
          ))}
        </div>
        </>
      )}
    </div>
  );
}
