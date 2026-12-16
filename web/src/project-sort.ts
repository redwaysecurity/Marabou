import type { ProjectWithCounts } from './types';

/**
 * Sorting the home page's project list by the columns of its collapsed rows.
 *
 * The pure parts — the comparator, the header's next state, the shift-click
 * range — and the per-browser memory of the chosen column, kept like the
 * expanded cards: `localStorage` when it works, the in-memory copy otherwise.
 */
export const PROJECT_SORT_KEY = 'marabou.projects.sort';

export type SortKey = 'name' | 'path' | 'lastAnalysis' | 'status' | 'confirmed' | 'reachable' | 'unknown';
export type SortDir = 'asc' | 'desc';
/** `key: null` is the DEFAULT order — the server's: most recently added project first. */
export interface ProjectSort {
  key: SortKey | null;
  dir: SortDir;
}
export const DEFAULT_SORT: ProjectSort = { key: null, dir: 'asc' };

/** The columns of a collapsed row, left to right. `first` is the direction the first click gives. */
export const SORT_COLUMNS: ReadonlyArray<{ key: SortKey; label: string; first: SortDir; title: string }> = [
  { key: 'name', label: 'Project', first: 'asc', title: 'Project name' },
  { key: 'path', label: 'Path', first: 'asc', title: 'Project folder' },
  { key: 'lastAnalysis', label: 'Last analysis', first: 'desc', title: 'When the newest analysis started' },
  { key: 'status', label: 'Status', first: 'asc', title: 'Status of the newest analysis: running, failed, done' },
  { key: 'confirmed', label: 'Confirmed', first: 'desc', title: 'Confirmed-exploitable vulnerabilities' },
  { key: 'reachable', label: 'Reachable', first: 'desc', title: 'Reachable, not confirmed' },
  { key: 'unknown', label: 'Unknown', first: 'desc', title: 'Undecided' },
];
const KEYS = new Set<string>(SORT_COLUMNS.map((c) => c.key));

/** Case-insensitive, accent-aware, digits in natural order ("proj2" before "proj10"). */
const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });
export const compareText = (a: string, b: string): number => collator.compare(a, b);

/** What needs attention first: running, then failed, then done. Never analysed is MISSING, not a rank. */
const STATUS_RANK: Record<string, number> = { running: 0, failed: 1, done: 2 };

/** A count is missing only when the server says no analysis ever ran (`lastAnalysis: null`);
 *  a server that omits the field leaves the counts as they are. */
const count = (p: ProjectWithCounts, k: 'exploitable' | 'reachable' | 'unknown'): number | null =>
  p.lastAnalysis === null ? null : (p.verdictCounts?.[k] ?? (k === 'exploitable' ? p.confirmedCount : 0));

/** The value a column sorts by; `null` = missing (always last). */
export function sortValue(p: ProjectWithCounts, key: SortKey): string | number | null {
  switch (key) {
    case 'name':
      return p.name;
    case 'path':
      return p.rootPath;
    case 'lastAnalysis': {
      const t = p.lastAnalysis ? Date.parse(p.lastAnalysis.at) : NaN;
      return Number.isNaN(t) ? null : t;
    }
    case 'status':
      return p.lastAnalysis ? (STATUS_RANK[p.lastAnalysis.status] ?? null) : null;
    case 'confirmed':
      return count(p, 'exploitable');
    case 'reachable':
      return count(p, 'reachable');
    case 'unknown':
      return count(p, 'unknown');
  }
}

/**
 * PURE: the list in the chosen order (a new array; the default order returns the
 * input's own). Missing values go last in BOTH directions; ties fall back to the
 * project name, then the id, so the order is total and never depends on the
 * engine's sort.
 */
export function sortProjects<T extends ProjectWithCounts>(projects: readonly T[], sort: ProjectSort): T[] {
  if (sort.key === null) return [...projects];
  const key = sort.key;
  const sign = sort.dir === 'asc' ? 1 : -1;
  const rows = projects.map((p) => ({ p, v: sortValue(p, key) }));
  rows.sort((a, b) => {
    if (a.v === null || b.v === null) {
      if (a.v !== b.v) return a.v === null ? 1 : -1;
    } else {
      const c = typeof a.v === 'string' ? compareText(a.v, b.v as string) : a.v - (b.v as number);
      if (c !== 0) return sign * c;
    }
    return compareText(a.p.name, b.p.name) || (a.p.id < b.p.id ? -1 : a.p.id > b.p.id ? 1 : 0);
  });
  return rows.map((r) => r.p);
}

/** PURE: the sort after clicking a column header — its first direction, then the other one. */
export function nextSort(sort: ProjectSort, key: SortKey): ProjectSort {
  if (sort.key === key) return { key, dir: sort.dir === 'asc' ? 'desc' : 'asc' };
  return { key, dir: SORT_COLUMNS.find((c) => c.key === key)?.first ?? 'asc' };
}

/** `aria-sort` of one header. */
export const ariaSort = (sort: ProjectSort, key: SortKey): 'ascending' | 'descending' | 'none' =>
  sort.key !== key ? 'none' : sort.dir === 'asc' ? 'ascending' : 'descending';

/**
 * PURE: shift-click on a row's checkbox. Every row between the last one clicked
 * (`anchor`) and this one, in the order ON SCREEN (`order`), takes the state the
 * clicked box is going to. No anchor on screen → just this row.
 */
export function selectRange(selected: ReadonlySet<string>, order: readonly string[], anchor: string | null, target: string): Set<string> {
  const next = new Set(selected);
  const on = !selected.has(target);
  const a = anchor === null ? -1 : order.indexOf(anchor);
  const b = order.indexOf(target);
  const ids = a < 0 || b < 0 ? [target] : order.slice(Math.min(a, b), Math.max(a, b) + 1);
  for (const id of ids) {
    if (on) next.add(id);
    else next.delete(id);
  }
  return next;
}

let memory: ProjectSort = DEFAULT_SORT;

const valid = (x: unknown): ProjectSort | undefined => {
  if (typeof x !== 'object' || x === null) return undefined;
  const { key, dir } = x as { key?: unknown; dir?: unknown };
  if (typeof key !== 'string' || !KEYS.has(key) || (dir !== 'asc' && dir !== 'desc')) return undefined;
  return { key: key as SortKey, dir };
};

export function loadProjectSort(): ProjectSort {
  try {
    const raw = localStorage.getItem(PROJECT_SORT_KEY);
    return (raw ? valid(JSON.parse(raw)) : undefined) ?? DEFAULT_SORT;
  } catch {
    return memory;
  }
}

export function saveProjectSort(sort: ProjectSort): void {
  memory = sort;
  try {
    if (sort.key === null) localStorage.removeItem(PROJECT_SORT_KEY);
    else localStorage.setItem(PROJECT_SORT_KEY, JSON.stringify(sort));
  } catch {
    /* storage unavailable: `memory` carries the choice until the page is closed */
  }
}
