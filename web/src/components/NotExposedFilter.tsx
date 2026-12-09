import { NOT_EXPOSED_VIEWS, type NotExposedView } from '../exposure';

/**
 * The three-way switch for not-exposed findings on the vulnerability list.
 * Rendered only when the list has any; the count is the number in scope and
 * does not change with the view.
 */
export function NotExposedFilter({ view, count, onChange }: { view: NotExposedView; count: number; onChange: (v: NotExposedView) => void }) {
  if (count === 0) return null;
  return (
    <span className="not-exposed-filter" title="Findings whose required framework feature is off in this project. A view: counts and badges are unchanged.">
      <span className="muted small" style={{ marginRight: 4 }}>
        Not exposed · {count}:
      </span>
      {NOT_EXPOSED_VIEWS.map((o) => (
        <button
          key={o.view}
          className={`filter ${view === o.view ? 'active' : ''}`}
          aria-pressed={view === o.view}
          onClick={() => onChange(o.view)}
          style={view === o.view ? { background: 'var(--ink)' } : {}}
          title={o.title}
        >
          {o.label}
        </button>
      ))}
    </span>
  );
}
