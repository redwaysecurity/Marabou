import { Fragment, useEffect, useRef, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { deleteAllSpecs, deleteSpec, generateSpecs, listSpecs, updateSpec, uploadSpecs } from '../api';
import { AdvisoryLink } from '../components/AdvisoryLink';
import type { ProjectSpecRow } from '../types';
import { SpecFieldsHelp } from '../components/SpecFieldsHelp';

const SOURCE_COLOR: Record<string, string> = {
  generated: '#6E7686',
  uploaded: '#2c6fbb',
  edited: '#13b5a6',
};

/** Manage a project's vulnerable-function specs: generate, upload, edit, delete. */
export function SpecsManager() {
  const { id } = useParams<{ id: string }>();
  const [specs, setSpecs] = useState<ProjectSpecRow[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const [draft, setDraft] = useState('');
  const fileRef = useRef<HTMLInputElement>(null);

  const reload = () => id && listSpecs(id).then(setSpecs).catch((e) => setError(e.message));
  useEffect(() => {
    void reload();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id]);

  function announce(msg: string) {
    setNotice(msg);
    setError(null);
    setTimeout(() => setNotice(null), 4000);
  }

  async function generate() {
    if (!id) return;
    setBusy(true);
    setError(null);
    try {
      const { generated } = await generateSpecs(id);
      announce(`Generated ${generated} package-level spec(s) from the lockfile. Refine them to the vulnerable function.`);
      await reload();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function onFile(e: React.ChangeEvent<HTMLInputElement>) {
    const files = Array.from(e.target.files ?? []);
    if (files.length === 0 || !id) return;
    setBusy(true);
    setError(null);
    let imported = 0;
    const failed: string[] = [];
    for (const file of files) {
      try {
        const { imported: n } = await uploadSpecs(id, await file.text());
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
      announce(`Imported ${imported} spec(s) from ${files.length} file(s).`);
    }
  }

  function startEdit(s: ProjectSpecRow) {
    setEditing(s.id);
    setDraft(JSON.stringify(s.spec, null, 2));
    setError(null);
  }

  async function saveEdit(specId: string) {
    if (!id) return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(draft);
    } catch {
      setError('The spec is not valid JSON.');
      return;
    }
    try {
      await updateSpec(id, specId, parsed as never);
      setEditing(null);
      announce('Spec saved.');
      await reload();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function remove(specId: string) {
    if (!id || !confirm('Delete this spec?')) return;
    try {
      await deleteSpec(id, specId);
      await reload();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function removeAll() {
    if (!id || specs.length === 0) return;
    if (!confirm(`Delete all ${specs.length} spec(s) for this project? This can't be undone.`)) return;
    try {
      const { deleted } = await deleteAllSpecs(id);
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
        <Link to="/">Projects</Link> / <Link to={`/projects/${id}`}>Project</Link> / <strong>Specs</strong>
      </div>

      <div className="card">
        <div className="row spread">
          <div>
            <p className="eyebrow" style={{ margin: 0 }}>Analysis inputs</p>
            <h2>Vulnerable-function specs</h2>
          </div>
          <div className="row">
            <button className="secondary" disabled={busy} onClick={generate}>
              {busy ? 'Working…' : 'Generate from lockfile'}
            </button>
            <button className="accent" disabled={busy} onClick={() => fileRef.current?.click()}>
              Upload spec files
            </button>
            <input ref={fileRef} type="file" accept=".yaml,.yml,.json" multiple hidden onChange={onFile} />
            {specs.length > 0 && (
              <button className="ghost" disabled={busy} onClick={removeAll} title="Delete every spec in this project">
                Delete all
              </button>
            )}
          </div>
        </div>
        <p className="muted small" style={{ marginBottom: 0 }}>
          A spec names the vulnerable API of a package (Jelly access-path pattern, e.g.{' '}
          <span className="mono">call &lt;lodash&gt;.template</span>). Generation seeds coarse{' '}
          <span className="mono">import &lt;pkg&gt;</span> patterns you can refine to the exact function.
        </p>
        {notice && <p className="notice">{notice}</p>}
        {error && <p className="error">{error}</p>}
      </div>

      <SpecFieldsHelp />

      {specs.length === 0 ? (
        <div className="empty">No specs yet. Generate from the lockfile or upload a file.</div>
      ) : (
        <div className="card">
          <table>
            <thead>
              <tr>
                <th>Package</th>
                <th>Advisory</th>
                <th>Pattern</th>
                <th>Source</th>
                <th style={{ textAlign: 'right' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {specs.map((s) => (
                <Fragment key={s.id}>
                  <tr>
                    <td>{s.package}</td>
                    <td><AdvisoryLink id={s.spec.aliases?.[0] ?? s.advisoryId} /></td>
                    <td className="mono small">{patternText(s.spec.apiPattern)}</td>
                    <td>
                      <span className="badge" style={{ background: SOURCE_COLOR[s.source] }}>{s.source}</span>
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
                      <td colSpan={5}>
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
        </div>
      )}
    </div>
  );
}
