import { SORT_COLUMNS, ariaSort, type ProjectSort, type SortKey } from '../project-sort';

/**
 * The header row above the project list: one button per column of a collapsed
 * row, on the same grid as the rows. A click sorts by the column, a second one
 * flips the direction; the arrow and `aria-sort` mark the active one.
 */
export function ProjectListHeader({ sort, onSort }: { sort: ProjectSort; onSort: (key: SortKey) => void }) {
  return (
    <div className="project-list-head-wrap" role="table" aria-label="Sort the project list by a column">
      <div className="project-list-head" role="row">
        {SORT_COLUMNS.map((c) => {
          const state = ariaSort(sort, c.key);
          return (
            <div key={c.key} role="columnheader" aria-sort={state} className={`project-col-head col-${c.key}${state !== 'none' ? ' active' : ''}`}>
              <button
                type="button"
                className="project-sort"
                onClick={() => onSort(c.key)}
                title={`${c.title} — sort ${state === 'ascending' || (state === 'none' && c.first === 'desc') ? 'descending' : 'ascending'}`}
              >
                {c.label}
                <span className="project-sort-arrow" aria-hidden="true">
                  {state === 'ascending' ? '▲' : state === 'descending' ? '▼' : ''}
                </span>
              </button>
            </div>
          );
        })}
      </div>
    </div>
  );
}
