import { describe, expect, it } from 'vitest';
import { PATH_HISTORY_MAX, pushPathHistory } from '../../web/src/path-history.js';

describe('pushPathHistory', () => {
  it('puts the newest path first and drops an earlier copy of it', () => {
    expect(pushPathHistory(['/a', '/b', '/c'], '/b')).toEqual(['/b', '/a', '/c']);
  });
  it('trims, and ignores an empty value', () => {
    expect(pushPathHistory(['/a'], '  /b  ')).toEqual(['/b', '/a']);
    expect(pushPathHistory(['/a'], '   ')).toEqual(['/a']);
  });
  it('is capped at the maximum, oldest out', () => {
    const many = Array.from({ length: PATH_HISTORY_MAX }, (_, i) => `/p${i}`);
    const next = pushPathHistory(many, '/new');
    expect(next).toHaveLength(PATH_HISTORY_MAX);
    expect(next[0]).toBe('/new');
    expect(next).not.toContain(`/p${PATH_HISTORY_MAX - 1}`);
  });
  it('does not mutate its input', () => {
    const h = ['/a'];
    pushPathHistory(h, '/b');
    expect(h).toEqual(['/a']);
  });
});
