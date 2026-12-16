import { memo, type MouseEvent } from 'react';
import { Link } from 'react-router-dom';
import type { ProjectWithCounts } from '../types';
import { isInteractiveTarget } from '../expanded-cards';
import { Ledger, VERDICT_TIERS, VerdictTiers } from './Ledger';

const STATUS_LABEL = { done: 'done', running: 'running', failed: 'failed' } as const;

/**
 * One project on the home page. Collapsed (the default) it is a single row to
 * scan the list by: name, path, last analysis, the count badges. Expanded it
 * shows what the card always showed. The chevron and the header toggle it; a
 * link or button inside the header keeps its own action.
 *
 * Memoised, with callbacks that take the project (the page passes the same
 * three functions to every card): re-sorting a long list then moves the rows
 * without rendering any of them again.
 */
export const ProjectCard = memo(function ProjectCard({
  project: p,
  expanded,
  onToggle: toggle,
  onRemove: remove,
  selected,
  onSelect: select,
}: {
  project: ProjectWithCounts;
  expanded: boolean;
  onToggle: (id: string) => void;
  onRemove: (id: string, name: string) => void;
  /** Ticked for the multi-select delete. */
  selected: boolean;
  /** `range`: the box was shift-clicked. */
  onSelect: (id: string, range: boolean) => void;
}) {
  const onToggle = () => toggle(p.id);
  const onRemove = () => remove(p.id, p.name);
  const onSelect = (range: boolean) => select(p.id, range);
  // A server not yet restarted after `verdictCounts` was added omits it.
  const counts = p.verdictCounts ?? { exploitable: p.confirmedCount, reachable: 0, unknown: 0, notReachable: 0 };
  const bodyId = `project-body-${p.id}`;
  const last = p.lastAnalysis ?? null;
  const headerClick = (e: MouseEvent<HTMLDivElement>) => {
    if (isInteractiveTarget(e.target, e.currentTarget)) return;
    // Selecting the path to copy it is not a click on the header.
    if (window.getSelection()?.toString()) return;
    onToggle();
  };
  return (
    <div className={`card project-card${expanded ? ' expanded' : ''}${selected ? ' selected' : ''}`}>
      <div className="project-row" onClick={headerClick}>
        <input
          type="checkbox"
          className="project-select"
          checked={selected}
          onChange={(e) => onSelect((e.nativeEvent as { shiftKey?: boolean }).shiftKey === true)}
          aria-label={`Select ${p.name}`}
          title="Select for deletion (shift-click selects a range)"
        />
        <button
          type="button"
          className="ghost project-toggle"
          aria-expanded={expanded}
          aria-controls={bodyId}
          aria-label={`${expanded ? 'Collapse' : 'Expand'} ${p.name}`}
          title={expanded ? 'Collapse' : 'Expand'}
          onClick={onToggle}
        >
          <span className="project-chevron" aria-hidden="true">▸</span>
        </button>
        <Link to={`/projects/${p.id}`} className="project-name" title={`Open ${p.name}`}>
          {p.name}
        </Link>
        <span className="project-row-path" title={p.rootPath}>{p.rootPath}</span>
        <span className="project-row-last">
          {last ? (
            <>
              <span className="muted small project-row-date" title={new Date(last.at).toLocaleString()}>
                {new Date(last.at).toLocaleDateString()}
              </span>
              <span className="project-row-status">
                <span className={`tag analysis-status ${last.status}`}>{STATUS_LABEL[last.status]}</span>
              </span>
            </>
          ) : (
            <span className="muted small project-row-never">{p.lastScannedAt ? 'not analysed' : 'never scanned'}</span>
          )}
        </span>
        <span className="project-row-counts">
          {VERDICT_TIERS.filter((t) => t.key !== 'notReachable').map((t) => (
            <span
              key={t.key}
              className={`count-badge${counts[t.key] > 0 ? ' hot' : ''}`}
              style={{ ['--pv' as string]: t.color }}
              title={`${counts[t.key]} ${t.label} — ${t.title}`}
            >
              <b>{counts[t.key]}</b> {t.key === 'exploitable' ? 'confirmed' : t.label}
            </span>
          ))}
        </span>
        <button type="button" className="ghost project-remove" title="Remove project" aria-label={`Remove ${p.name}`} onClick={onRemove}>
          ✕
        </button>
      </div>
      {/* Kept in the DOM so `aria-controls` always points at something. */}
      <div id={bodyId} className="project-body" hidden={!expanded}>
        {expanded && (
          <Link to={`/projects/${p.id}`} style={{ color: 'inherit' }}>
            <VerdictTiers counts={counts} />
            <div className="project-path">{p.rootPath}</div>
            <div className="muted small" style={{ marginTop: 4 }}>
              {p.lastScannedAt ? `Last scanned ${new Date(p.lastScannedAt).toLocaleDateString()}` : 'Never scanned'}
            </div>
            <Ledger counts={p.statusCounts} />
          </Link>
        )}
      </div>
    </div>
  );
});
