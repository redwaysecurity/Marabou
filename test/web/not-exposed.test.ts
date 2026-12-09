import { createElement } from '../../web/node_modules/react';
import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from '../../web/node_modules/react-dom/server';
import { NotExposedFilter } from '../../web/src/components/NotExposedFilter';
import { applyNotExposedView, isNotExposedRow, notExposedLast, parseNotExposedView } from '../../web/src/exposure';

const rows = [
  { id: 'a', exposure: 'not-exposed' as const },
  { id: 'b', exposure: 'exposed' as const },
  { id: 'c', exposure: null },
  { id: 'd', exposure: 'not-exposed' as const },
  { id: 'e', exposure: 'unknown' as const },
  { id: 'f' },
];
const ids = (rs: { id: string }[]) => rs.map((r) => r.id).join('');

describe('not-exposed findings on the vulnerability list (web)', () => {
  it('the default order puts them below the others, keeping each group in its order', () => {
    expect(ids(notExposedLast(rows))).toBe('bcefad');
    expect(ids(notExposedLast([]))).toBe('');
    // exposed, unknown and no-exposure rows are all "the others".
    expect(rows.filter(isNotExposedRow).length).toBe(2);
  });

  it('only / hide / all are a filter over the same rows', () => {
    expect(ids(applyNotExposedView(rows, 'only'))).toBe('ad');
    expect(ids(applyNotExposedView(rows, 'hide'))).toBe('bcef');
    expect(applyNotExposedView(rows, 'all')).toBe(rows);
    expect([parseNotExposedView('only'), parseNotExposedView('hide'), parseNotExposedView(null), parseNotExposedView('x')]).toEqual(['only', 'hide', 'all', 'all']);
  });

  it('the filter renders the count and marks the active view; with nothing not-exposed it renders nothing', () => {
    const html = renderToStaticMarkup(createElement(NotExposedFilter, { view: 'hide', count: 7, onChange: () => undefined }));
    expect(html).toContain('Not exposed · 7');
    expect(html.match(/<button/g)?.length).toBe(3);
    expect(html).toMatch(/aria-pressed="true"[^>]*>hidden</);
    expect(html).toMatch(/aria-pressed="false"[^>]*>only</);
    expect(renderToStaticMarkup(createElement(NotExposedFilter, { view: 'all', count: 0, onChange: () => undefined }))).toBe('');
  });
});
