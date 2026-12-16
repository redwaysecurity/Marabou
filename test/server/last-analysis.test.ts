import { describe, expect, it } from 'vitest';
import { foldLastAnalysis } from '../../src/server/repo.js';

describe('foldLastAnalysis', () => {
  it('no analysis → null', () => {
    expect(foldLastAnalysis([])).toBeNull();
  });
  it('the newest row decides between done and failed', () => {
    expect(foldLastAnalysis([{ status: 'done', newest: '2026-12-01T10:00:00.000Z' }, { status: 'error', newest: '2026-12-02T10:00:00.000Z' }]))
      .toEqual({ at: '2026-12-02T10:00:00.000Z', status: 'failed' });
    expect(foldLastAnalysis([{ status: 'error', newest: '2026-12-01T10:00:00.000Z' }, { status: 'done', newest: '2026-12-02T10:00:00.000Z' }])!.status).toBe('done');
  });
  it('a queued or running analysis makes the project running, even when it is not the newest row', () => {
    const r = foldLastAnalysis([{ status: 'queued', newest: '2026-12-01T10:00:00.000Z' }, { status: 'done', newest: '2026-12-02T10:00:00.000Z' }])!;
    expect(r).toEqual({ at: '2026-12-02T10:00:00.000Z', status: 'running' });
  });
});
