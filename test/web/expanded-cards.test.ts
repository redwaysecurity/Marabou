import { afterEach, describe, expect, it, vi } from 'vitest';
import { EXPANDED_CARDS_KEY, loadExpanded, pruneExpanded, saveExpanded, toggleExpanded } from '../../web/src/expanded-cards';

/** A minimal `localStorage`; `broken` makes every accessor throw (private window, blocked site data). */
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

describe('expanded project cards', () => {
  it('a project never seen before is collapsed: nothing stored means nothing expanded', () => {
    stubStorage();
    expect(loadExpanded().size).toBe(0);
  });

  it('toggle adds and removes one id without touching the input', () => {
    const a = new Set(['p1']);
    expect([...toggleExpanded(a, 'p2')].sort()).toEqual(['p1', 'p2']);
    expect([...toggleExpanded(a, 'p1')]).toEqual([]);
    expect([...a]).toEqual(['p1']);
  });

  it('what was expanded survives a reload', () => {
    const data = stubStorage();
    saveExpanded(new Set(['p1', 'p2']));
    expect(JSON.parse(data.get(EXPANDED_CARDS_KEY)!)).toEqual(['p1', 'p2']);
    expect([...loadExpanded()].sort()).toEqual(['p1', 'p2']);
  });

  it('collapsing everything removes the key', () => {
    const data = stubStorage();
    saveExpanded(new Set(['p1']));
    saveExpanded(new Set());
    expect(data.has(EXPANDED_CARDS_KEY)).toBe(false);
  });

  it('storage that throws falls back to the in-memory copy', () => {
    stubStorage(true);
    expect(() => saveExpanded(new Set(['p9']))).not.toThrow();
    expect([...loadExpanded()]).toEqual(['p9']);
  });

  it('a corrupted or foreign value reads as nothing expanded', () => {
    const data = stubStorage();
    data.set(EXPANDED_CARDS_KEY, '{"not":"a list"}');
    expect(loadExpanded().size).toBe(0);
    data.set(EXPANDED_CARDS_KEY, JSON.stringify(['p1', 7, '', null]));
    expect([...loadExpanded()]).toEqual(['p1']);
  });

  it('ids of deleted projects are forgotten', () => {
    expect([...pruneExpanded(new Set(['p1', 'gone']), ['p1', 'p2'])]).toEqual(['p1']);
  });
});
