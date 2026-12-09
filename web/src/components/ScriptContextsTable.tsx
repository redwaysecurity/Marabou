import { Link } from 'react-router-dom';
import type { AnalysisContextRow } from '../types';
import { CONTEXT_KIND_LABEL, contextClosureLabel, contextEntryLabel, sortContexts } from '../scripts';

/**
 * The npm-script contexts an analysis saw: one row per `package.json` script,
 * with what it is rooted at, how large its load closure is, and how this
 * analysis's advisories read in it. Separate from the app runtime — the header
 * says so, and nothing here is counted anywhere else.
 */
export function ScriptContextsTable({ contexts, projectId }: { contexts: AnalysisContextRow[]; projectId: string }) {
  if (contexts.length === 0) return null;
  const rows = sortContexts(contexts);
  const anyReachable = rows.some((c) => c.counts.reachable > 0);
  return (
    <div className="card script-contexts-card">
      <p className="eyebrow" style={{ margin: 0 }}>Separate from the app runtime</p>
      <h3 style={{ margin: '2px 0 4px' }}>npm scripts</h3>
      <p className="muted small" style={{ margin: '0 0 10px' }}>
        Each <code>package.json</code> script, analysed from its own entry. The counts are this analysis's advisories
        per script; they never enter the verdicts or the confirmed count.{' '}
        <Link to={`/projects/${projectId}/vulnerabilities?scriptOnly=1`}>Script-only exposures →</Link>
      </p>
      <table className="script-contexts-table wide">
        <thead>
          <tr>
            <th>Script</th>
            <th>Command</th>
            <th>Kind</th>
            <th>Entry</th>
            <th>Closure</th>
            {anyReachable && <th title="Phase B: a traced path from the script's entry">Reachable</th>}
            <th title="The script loads the package; no proof that the vulnerable API cannot be called">Unknown</th>
            <th title="Proved: the script cannot load the package, or cannot call the API">Not reachable</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((c) => (
            <tr key={`${c.name} ${c.command}`}>
              <td className="mono">
                {c.name}
                {c.serverLike && (
                  <span className="pill warn" title={`Looks like a server: ${c.serverLike}. If it runs in production, add it to Runtime scripts.`}>
                    server?
                  </span>
                )}
              </td>
              <td className="small"><code>{c.command}</code></td>
              <td className="small">{CONTEXT_KIND_LABEL[c.kind]}</td>
              <td className="small mono">
                {contextEntryLabel(c)}
                {c.configNamed && c.configNamed.length > 0 && (
                  <div className="muted" title="Packages the tool's config names by string">config: {c.configNamed.join(', ')}</div>
                )}
              </td>
              <td className="small">{contextClosureLabel(c)}</td>
              {anyReachable && (
                <td className="num">
                  {c.counts.reachable > 0 ? (
                    <Link to={`/projects/${projectId}/vulnerabilities?scriptOnly=1`} title="Open the findings and their evidence">
                      {c.counts.reachable}
                    </Link>
                  ) : (
                    0
                  )}
                </td>
              )}
              <td className="num">{c.counts.unknown}</td>
              <td className="num">{c.counts.notReachable}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
