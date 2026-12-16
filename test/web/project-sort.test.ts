import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { toggleSelected } from '../../web/src/bulk-delete';
import { ProjectListHeader } from '../../web/src/components/ProjectListHeader';
import { WorkspaceSummary } from '../../web/src/components/WorkspaceSummary';
import { toggleExpanded } from '../../web/src/expanded-cards';
import {
  DEFAULT_SORT,
  PROJECT_SORT_KEY,
  SORT_COLUMNS,
  ariaSort,
  loadProjectSort,
  nextSort,
  saveProjectSort,
  selectRange,
  sortProjects,
  type ProjectSort,
  type SortKey,
} from '../../web/src/project-sort';
import type { ProjectWithCounts, WorkspaceTrendPoint } from '../../web/src/types';

/**
 * The home page: the project list sorted by the columns of its collapsed rows, and
 * the compact "All projects" summary. The suite has no DOM, so what needs one — the
 * breakpoint, a key press, a shift-click — is pinned here through the pure function
 * or the markup it depends on.
 */
type Last = ProjectWithCounts['lastAnalysis'];
const vex = { under_investigation: 0, affected: 0, not_affected: 0, fixed: 0 };
function project(id: string, name: string, last: Last, counts: [number, number, number] = [0, 0, 0], rootPath = `/srv/${id}`): ProjectWithCounts {
  return {
    id,
    name,
    rootPath,
    createdAt: '2026-12-01T00:00:00.000Z',
    statusCounts: vex,
    confirmedCount: counts[0],
    verdictCounts: { exploitable: counts[0], reachable: counts[1], unknown: counts[2], notReachable: 0 },
    lastScannedAt: last ? last.at : null,
    lastAnalysis: last,
  } as ProjectWithCounts;
}
const at = (day: number, status: 'done' | 'running' | 'failed'): Last => ({ at: `2026-12-${String(day).padStart(2, '0')}T10:00:00.000Z`, status });

// In the server's order (most recently added first).
const LIST = [
  project('a', 'proj10', at(3, 'done'), [0, 5, 9], '/srv/z'),
  project('b', 'proj2', at(9, 'running'), [2, 5, 1], '/srv/B'),
  project('c', 'Álbum', at(1, 'failed'), [2, 0, 30], '/srv/a'),
  project('d', 'never', null),
  project('e', 'alpha', at(5, 'done'), [7, 1, 9], '/srv/c10'),
  project('f', 'Zeta', null),
  project('g', 'beta', at(7, 'failed'), [0, 12, 0], '/srv/c9'),
];
const names = (sort: ProjectSort, list = LIST) => sortProjects(list, sort).map((p) => p.name);
const by = (key: SortKey, dir: 'asc' | 'desc') => names({ key, dir });

function stubStorage(broken = false): Map<string, string> {
  const data = new Map<string, string>();
  const fail = () => {
    throw new Error('storage unavailable');
  };
  vi.stubGlobal('localStorage', {
    getItem: broken ? fail : (k: string) => data.get(k) ?? null,
    setItem: broken ? fail : (k: string, v: string) => void data.set(k, v),
    removeItem: broken ? fail : (k: string) => void data.delete(k),
  });
  return data;
}
afterEach(() => vi.unstubAllGlobals());

describe('sorting the project list', () => {
  it('the default is the order the server returned, and the input is never mutated', () => {
    const before = LIST.map((p) => p.id);
    expect(names(DEFAULT_SORT)).toEqual(LIST.map((p) => p.name));
    sortProjects(LIST, { key: 'name', dir: 'desc' });
    expect(LIST.map((p) => p.id)).toEqual(before);
  });

  it('name: case-insensitive, accent-aware, digits in natural order', () => {
    expect(by('name', 'asc')).toEqual(['Álbum', 'alpha', 'beta', 'never', 'proj2', 'proj10', 'Zeta']);
    expect(by('name', 'desc')).toEqual(['Zeta', 'proj10', 'proj2', 'never', 'beta', 'alpha', 'Álbum']);
  });

  it('path: the same text rules', () => {
    expect(sortProjects(LIST, { key: 'path', dir: 'asc' }).map((p) => p.rootPath)).toEqual(['/srv/a', '/srv/B', '/srv/c9', '/srv/c10', '/srv/d', '/srv/f', '/srv/z']);
    expect(sortProjects(LIST, { key: 'path', dir: 'desc' }).map((p) => p.rootPath)[0]).toBe('/srv/z');
  });

  it('last analysis: newest first when descending; never analysed last in both directions', () => {
    expect(by('lastAnalysis', 'desc')).toEqual(['proj2', 'beta', 'alpha', 'proj10', 'Álbum', 'never', 'Zeta']);
    expect(by('lastAnalysis', 'asc')).toEqual(['Álbum', 'proj10', 'alpha', 'beta', 'proj2', 'never', 'Zeta']);
  });

  it('status: running, failed, done — a fixed order, ties by name, never analysed last in both directions', () => {
    expect(by('status', 'asc')).toEqual(['proj2', 'Álbum', 'beta', 'alpha', 'proj10', 'never', 'Zeta']);
    expect(by('status', 'desc')).toEqual(['alpha', 'proj10', 'Álbum', 'beta', 'proj2', 'never', 'Zeta']);
  });

  it('each count badge: numeric (9 before 30), ties by name, never analysed last in both directions', () => {
    expect(by('confirmed', 'desc')).toEqual(['alpha', 'Álbum', 'proj2', 'beta', 'proj10', 'never', 'Zeta']);
    expect(by('confirmed', 'asc')).toEqual(['beta', 'proj10', 'Álbum', 'proj2', 'alpha', 'never', 'Zeta']);
    expect(by('reachable', 'desc')).toEqual(['beta', 'proj2', 'proj10', 'alpha', 'Álbum', 'never', 'Zeta']);
    expect(by('reachable', 'asc')).toEqual(['Álbum', 'alpha', 'proj2', 'proj10', 'beta', 'never', 'Zeta']);
    expect(by('unknown', 'desc')).toEqual(['Álbum', 'alpha', 'proj10', 'proj2', 'beta', 'never', 'Zeta']);
    expect(by('unknown', 'asc')).toEqual(['beta', 'proj2', 'alpha', 'proj10', 'Álbum', 'never', 'Zeta']);
  });

  it('the tie-break is the name in BOTH directions, then the id, whatever order the input came in', () => {
    const same = [project('2', 'Twin', at(1, 'done')), project('1', 'twin', at(1, 'done')), project('3', 'Able', at(1, 'done'))];
    for (const dir of ['asc', 'desc'] as const) {
      expect(sortProjects(same, { key: 'confirmed', dir }).map((p) => p.id)).toEqual(['3', '1', '2']);
      expect(sortProjects([...same].reverse(), { key: 'confirmed', dir }).map((p) => p.id)).toEqual(['3', '1', '2']);
    }
  });

  it('a server that omits lastAnalysis leaves the counts sortable (only an explicit null is "never analysed")', () => {
    const old = { ...project('x', 'old', null, [4, 0, 0]), lastAnalysis: undefined } as ProjectWithCounts;
    expect(names({ key: 'confirmed', dir: 'desc' }, [project('y', 'new', at(1, 'done'), [1, 0, 0]), old])).toEqual(['old', 'new']);
  });

  it('sorting a filtered list sorts what the filter kept', () => {
    const kept = LIST.filter((p) => p.name.startsWith('proj') || p.name === 'never');
    expect(names({ key: 'name', dir: 'asc' }, kept)).toEqual(['never', 'proj2', 'proj10']);
  });

  it('500 projects sort well inside a frame budget', () => {
    const many = Array.from({ length: 500 }, (_, i) => project(`p${i}`, `service-${(i * 7919) % 500}`, i % 5 ? at(1 + (i % 27), 'done') : null, [i % 4, i % 13, i % 23]));
    const t0 = performance.now();
    for (const c of SORT_COLUMNS) sortProjects(many, { key: c.key, dir: 'desc' });
    expect((performance.now() - t0) / SORT_COLUMNS.length).toBeLessThan(50);
    expect(sortProjects(many, { key: 'name', dir: 'asc' }).slice(0, 3).map((p) => p.name)).toEqual(['service-0', 'service-1', 'service-2']);
  });
});

describe('the column headers', () => {
  it('a click gives the column its first direction, a second click the other one', () => {
    expect(nextSort(DEFAULT_SORT, 'name')).toEqual({ key: 'name', dir: 'asc' });
    expect(nextSort({ key: 'name', dir: 'asc' }, 'name')).toEqual({ key: 'name', dir: 'desc' });
    expect(nextSort({ key: 'name', dir: 'desc' }, 'name')).toEqual({ key: 'name', dir: 'asc' });
    // Dates and counts open newest / largest first.
    expect(nextSort({ key: 'name', dir: 'asc' }, 'lastAnalysis')).toEqual({ key: 'lastAnalysis', dir: 'desc' });
    expect(nextSort(DEFAULT_SORT, 'confirmed').dir).toBe('desc');
  });

  it('every column of the collapsed row has a header', () => {
    expect(SORT_COLUMNS.map((c) => c.key)).toEqual(['name', 'path', 'lastAnalysis', 'status', 'confirmed', 'reachable', 'unknown']);
  });

  it('aria-sort marks the active header only; each header is a real button (keyboard-operable)', () => {
    expect(ariaSort({ key: 'status', dir: 'asc' }, 'status')).toBe('ascending');
    expect(ariaSort({ key: 'status', dir: 'desc' }, 'status')).toBe('descending');
    expect(ariaSort({ key: 'status', dir: 'desc' }, 'name')).toBe('none');
    const html = renderToStaticMarkup(createElement(ProjectListHeader, { sort: { key: 'unknown', dir: 'desc' }, onSort: () => {} }));
    expect(html.match(/role="columnheader"/g)).toHaveLength(7);
    expect(html.match(/<button type="button"/g)).toHaveLength(7);
    expect(html.match(/aria-sort="descending"/g)).toHaveLength(1);
    expect(html.match(/aria-sort="none"/g)).toHaveLength(6);
    expect(html).toMatch(/aria-sort="descending"[^>]*class="[^"]*col-unknown[^"]*active/);
    expect(html).toContain('▼');
    expect(html).not.toContain('▲');
    const none = renderToStaticMarkup(createElement(ProjectListHeader, { sort: DEFAULT_SORT, onSort: () => {} }));
    expect(none.match(/aria-sort="none"/g)).toHaveLength(7);
  });
});

describe('the chosen sort is remembered per browser', () => {
  it('survives a remount, and the default order stores nothing', () => {
    const data = stubStorage();
    expect(loadProjectSort()).toEqual(DEFAULT_SORT);
    saveProjectSort({ key: 'reachable', dir: 'asc' });
    expect(JSON.parse(data.get(PROJECT_SORT_KEY)!)).toEqual({ key: 'reachable', dir: 'asc' });
    expect(loadProjectSort()).toEqual({ key: 'reachable', dir: 'asc' });
    saveProjectSort(DEFAULT_SORT);
    expect(data.has(PROJECT_SORT_KEY)).toBe(false);
  });

  it('a stored value that is not a known column and direction is ignored', () => {
    const data = stubStorage();
    for (const bad of ['{', '"name"', '{"key":"createdAt","dir":"asc"}', '{"key":"name","dir":"up"}', 'null']) {
      data.set(PROJECT_SORT_KEY, bad);
      expect(loadProjectSort(), bad).toEqual(DEFAULT_SORT);
    }
  });

  it('with storage unavailable the choice lasts for the life of the page', () => {
    stubStorage(true);
    saveProjectSort({ key: 'status', dir: 'desc' });
    expect(loadProjectSort()).toEqual({ key: 'status', dir: 'desc' });
    saveProjectSort(DEFAULT_SORT);
    expect(loadProjectSort()).toEqual(DEFAULT_SORT);
  });
});

describe('selection and expansion are by project id, so a re-sort keeps them', () => {
  it('the same projects are selected and expanded whatever the order on screen', () => {
    const selected = toggleSelected(toggleSelected(new Set<string>(), 'b'), 'f');
    const expanded = toggleExpanded(new Set<string>(), 'c');
    for (const c of SORT_COLUMNS) {
      const shown = sortProjects(LIST, { key: c.key, dir: 'desc' });
      expect(shown.filter((p) => selected.has(p.id)).map((p) => p.id).sort()).toEqual(['b', 'f']);
      expect(shown.filter((p) => expanded.has(p.id)).map((p) => p.id)).toEqual(['c']);
      expect(shown).toHaveLength(LIST.length);
    }
  });

  it('shift-click selects the range between the last box clicked and this one in the order ON SCREEN', () => {
    const order = sortProjects(LIST, { key: 'name', dir: 'asc' }).map((p) => p.id); // c e g d b a f
    expect(order).toEqual(['c', 'e', 'g', 'd', 'b', 'a', 'f']);
    expect([...selectRange(new Set(['e']), order, 'e', 'b')].sort()).toEqual(['b', 'd', 'e', 'g']);
    // Upwards too, and in the server's order the same two ends give a different range.
    expect([...selectRange(new Set(['b']), order, 'b', 'e')].sort()).toEqual(['b', 'd', 'e', 'g']);
    expect([...selectRange(new Set(['e']), LIST.map((p) => p.id), 'e', 'b')].sort()).toEqual(['b', 'c', 'd', 'e']);
  });

  it('shift-click on a ticked box unticks the range; with no anchor on screen it is one box', () => {
    const order = ['a', 'b', 'c', 'd'];
    expect([...selectRange(new Set(order), order, 'a', 'c')]).toEqual(['d']);
    expect([...selectRange(new Set<string>(), order, null, 'c')]).toEqual(['c']);
    expect([...selectRange(new Set<string>(), order, 'gone', 'c')]).toEqual(['c']);
  });
});

describe('the "All projects" summary', () => {
  const trend: WorkspaceTrendPoint[] = [1, 2, 3].map((i) => ({
    at: `2026-12-0${i}T10:00:00.000Z`, scanId: `s${i}`, projectId: 'a', projectName: 'proj10', projectsScanned: 5, projectsAnalyzed: 4,
    dependencyCount: 1200 + i, vulnerableCount: 40 + i, analyzed: true, findingCount: 60 + i, confirmedCount: i, reachableCount: 9, unknownCount: 30, notReachableCount: 20,
  }));
  const html = renderToStaticMarkup(createElement(WorkspaceSummary, { projects: LIST, trend, trendError: null }));

  it('the numbers are stat tiles in one pane and the chart is in the other, numbers first', () => {
    const body = html.indexOf('class="ws-body"');
    const figures = html.indexOf('class="ws-figures"');
    const chart = html.indexOf('ws-trend');
    expect(body).toBeGreaterThan(-1);
    expect(figures).toBeGreaterThan(body);
    expect(chart).toBeGreaterThan(figures);
    expect(html.match(/class="ws-tile"/g)).toHaveLength(4);
    expect(html.match(/class="pv-cell/g)).toHaveLength(4);
  });

  it('keeps every number the summary showed', () => {
    for (const text of ['projects · 5 scanned', '<b>7</b>', '1,203', 'with advisories', '>43<', 'vulnerabilities analysed', '>83<', 'Triage · 0 vulnerabilities', 'Vulnerability history · 3 scans across all projects']) {
      expect(html, text).toContain(text);
    }
  });

  it('has no table and no table toggle', () => {
    expect(html).not.toMatch(/<table|Hide table|>Table</);
    expect(html).not.toContain('aria-pressed');
  });

  it('the stylesheet puts the panes side by side and stacks them under 768px', () => {
    const css = readFileSync(new URL('../../web/src/styles.css', import.meta.url), 'utf8');
    expect(css).toMatch(/\.ws-body \{ display: grid; grid-template-columns: minmax\(0, 1fr\) minmax\(0, 1fr\);/);
    expect(css).toMatch(/@media \(max-width: 767px\) \{\s*\.ws-body \{ grid-template-columns: minmax\(0, 1fr\);/);
  });
});
