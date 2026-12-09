import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { createProject, deleteProject, getWorkspaceTrend, listProjects } from '../api';
import type { ProjectWithCounts, WorkspaceTrendPoint } from '../types';
import { loadPathHistory, pushPathHistory, savePathHistory } from '../path-history';
import { Ledger, VerdictTiers } from '../components/Ledger';
import { WorkspaceSummary } from '../components/WorkspaceSummary';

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

  const reload = () =>
    Promise.all([
      listProjects().then(setProjects).catch((e) => setError(e.message)),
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
        <div className="grid">
          {projects.map((p) => (
            <div key={p.id} className="card project-card">
              <button
                className="ghost project-remove"
                title="Remove project"
                onClick={() => remove(p.id, p.name)}
              >
                ✕
              </button>
              <Link to={`/projects/${p.id}`} style={{ color: 'inherit' }}>
                <div className="project-name">{p.name}</div>
                {/* Guard the shape: a server not yet restarted after this change
                    omits verdictCounts — fall back rather than crash the card. */}
                <VerdictTiers
                  counts={
                    p.verdictCounts ?? { exploitable: p.confirmedCount, reachable: 0, unknown: 0, notReachable: 0 }
                  }
                />
                <div className="project-path">{p.rootPath}</div>
                <div className="muted small" style={{ marginTop: 4 }}>
                  {p.lastScannedAt
                    ? `Last scanned ${new Date(p.lastScannedAt).toLocaleDateString()}`
                    : 'Never scanned'}
                </div>
                <Ledger counts={p.statusCounts} />
              </Link>
            </div>
          ))}
        </div>
        </>
      )}
    </div>
  );
}
