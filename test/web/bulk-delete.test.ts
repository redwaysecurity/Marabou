import { describe, expect, it } from 'vitest';
import { CONFIRM_NAMES_MAX, confirmDeleteMessage, deleteSummary, pruneSelected, selectionState, toggleSelected } from '../../web/src/bulk-delete';

describe('multi-select delete: the selection', () => {
  it('toggles one id without touching the input', () => {
    const a = new Set(['p1']);
    expect([...toggleSelected(a, 'p2')].sort()).toEqual(['p1', 'p2']);
    expect([...toggleSelected(a, 'p1')]).toEqual([]);
    expect([...a]).toEqual(['p1']);
  });
  it('forgets projects that are gone', () => {
    expect([...pruneSelected(new Set(['p1', 'gone']), ['p1', 'p2'])]).toEqual(['p1']);
  });
  it('none / some / all', () => {
    expect(selectionState(new Set(), 3)).toBe('none');
    expect(selectionState(new Set(['a']), 3)).toBe('some');
    expect(selectionState(new Set(['a', 'b', 'c']), 3)).toBe('all');
    expect(selectionState(new Set(), 0)).toBe('none');
  });
});

describe('multi-select delete: what the viewer confirms', () => {
  it('names the count, the projects, what goes and that it is final', () => {
    const m = confirmDeleteMessage([{ name: 'alpha' }, { name: 'beta' }]);
    expect(m).toContain('Delete 2 projects?');
    expect(m).toContain('• alpha');
    expect(m).toContain('• beta');
    expect(m).toContain('scans, analyses, findings, triage decisions');
    expect(m).toContain("can't be undone");
    expect(m).not.toContain('running');
  });
  it('one project is singular', () => {
    expect(confirmDeleteMessage([{ name: 'alpha' }])).toContain('Delete 1 project?');
  });
  it('a long selection lists the first few and counts the rest', () => {
    const many = Array.from({ length: CONFIRM_NAMES_MAX + 480 }, (_, i) => ({ name: `p${i}` }));
    const m = confirmDeleteMessage(many);
    expect(m).toContain(`Delete ${many.length} projects?`);
    expect(m).toContain('… and 480 more');
    expect(m).not.toContain(`• p${CONFIRM_NAMES_MAX}\n`);
  });
  it('says so when a selected project has an analysis running', () => {
    expect(confirmDeleteMessage([{ name: 'a', running: true }, { name: 'b' }])).toContain('1 of them has an analysis running — it will be cancelled.');
    expect(confirmDeleteMessage([{ name: 'a', running: true }, { name: 'b', running: true }])).toContain('2 of them have analyses running');
  });
});

describe('multi-select delete: the summary', () => {
  it('sums what went, and mentions cancelled jobs and ids already gone only when there are any', () => {
    expect(deleteSummary({ deleted: [{ analyses: 2, findings: 5 }, { analyses: 1, findings: 0 }], notFound: [], cancelledJobs: 0 }))
      .toBe('Deleted 2 projects (3 analyses, 5 findings).');
    expect(deleteSummary({ deleted: [{ analyses: 1, findings: 1 }], notFound: ['x'], cancelledJobs: 1 }))
      .toBe('Deleted 1 project (1 analyses, 1 findings) · 1 running analysis job cancelled · 1 already gone.');
  });
});
