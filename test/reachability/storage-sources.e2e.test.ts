import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';
import { STORED_REVIEW_LABEL, confirmedView, isConfirmed, isStoredReview } from '../../src/reachability/confirmed.js';
import { formatReachabilitySummary } from '../../src/reachability/report.js';
import { detectSources } from '../../src/reachability/taint/sources.js';

/**
 * localStorage / sessionStorage as an OPT-IN, lower-trust source.
 *
 * - Off (the default): a storage read is not a source at all.
 * - On: it is a second tier — consulted only for a sink no ordinary source
 *   reaches. What it finds is `reaches` with `trust: 'stored'`, and is never
 *   confirmed. A finding an ordinary source already reaches is untouched.
 */
const fixture = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures/web-storage-source');
const run = (entry: string, storageSources: boolean) =>
  runReachability({
    projectPath: fixture,
    specsPath: path.join(fixture, 'spec.yaml'),
    platform: 'web',
    entryPoints: [path.join(fixture, 'src', entry)],
    taint: true,
    ...(storageSources ? { storageSources: true } : {}),
  });

describe('storage sources (opt-in, lower trust)', () => {
  it('detection: getItem on localStorage / sessionStorage, apart from the ordinary hits, only when asked', async () => {
    const files = [path.join(fixture, 'src/stored.js'), path.join(fixture, 'src/direct.js')];
    const off = await detectSources(files, { platform: 'web' });
    expect(off.storageHits).toBeUndefined();
    const on = await detectSources(files, { platform: 'web', storageSources: true });
    expect(on.storageHits?.map((h) => h.label).sort()).toEqual([
      'localStorage.getItem() (stored, lower trust)',
      'sessionStorage.getItem() (stored, lower trust)',
    ]);
    expect(on.hits.some((h) => h.taxonomy === 'web-client:storage')).toBe(false);
    expect(on.hits.length).toBe(off.hits.length);
  });

  it('off: a sink fed only by storage has no data flow and nothing is confirmed', async () => {
    const report = await run('stored.js', false);
    const f = report.findings[0]!;
    expect(f.taint?.status).not.toBe('reaches');
    expect(report.confirmedCount).toBe(0);
  }, 120_000);

  it('on: the same sink reaches with trust "stored" — and is still not confirmed', async () => {
    const report = await run('stored.js', true);
    const f = report.findings[0]!;
    expect(f.taint?.status).toBe('reaches');
    expect(f.taint?.trust).toBe('stored');
    expect(f.taint?.sources).toEqual(['localStorage.getItem() (stored, lower trust)']);
    expect(isConfirmed(f)).toBe(false);
    expect(report.confirmedCount).toBe(0);
  }, 120_000);

  it('on: a finding a direct source already reaches is unchanged — no trust mark, confirmed as before', async () => {
    const off = await run('direct.js', false);
    const on = await run('direct.js', true);
    expect(on.findings[0]!.taint?.status).toBe('reaches');
    expect(on.findings[0]!.taint?.trust).toBeUndefined();
    expect(on.findings[0]!.taint?.sources).toEqual(off.findings[0]!.taint?.sources);
    expect(on.confirmedCount).toBe(off.confirmedCount);
    expect(on.confirmedCount).toBe(1);
  }, 180_000);

  it('the built-in DOM-XSS check uses the stored tier under the same rule: reported, marked, not confirmed', async () => {
    const off = await run('dom.js', false);
    expect(off.findings.some((f) => f.advisoryId === 'MARABOU-DOM-XSS')).toBe(false);
    const on = await run('dom.js', true);
    const dom = on.findings.find((f) => f.advisoryId === 'MARABOU-DOM-XSS');
    expect(dom?.taint?.status).toBe('reaches');
    expect(dom?.taint?.trust).toBe('stored');
    expect(dom?.confirmed).toBe(false);
    expect(isStoredReview(dom!)).toBe(true);
    expect(on.confirmedCount).toBe(0);
  }, 180_000);

  it('the presentation view lists review-level findings whatever the confirmed cut hides', async () => {
    const report = await run('stored.js', true);
    const cut = confirmedView(report, false);
    expect(cut.findings).toEqual([]);
    expect(cut.review).toEqual([{ advisoryId: 'GHSA-35jh-r3h4-6jhm', package: 'lodash' }]);
    expect(formatReachabilitySummary(cut)).toContain(STORED_REVIEW_LABEL);
    expect(confirmedView(await run('direct.js', true), false).review).toEqual([]);
  }, 180_000);

  it('ADDITIVE: a finding ordinary input already reaches keeps every field, and gains the sinks only stored data reaches', async () => {
    const off = (await run('mixed.js', false)).findings[0]!;
    const report = await run('mixed.js', true);
    const on = report.findings[0]!;
    const { reviewSinks, reviewSources, ...rest } = on.taint!;
    expect(rest).toEqual(off.taint); // identical without the additive fields
    expect(on.confirmed).toBe(off.confirmed);
    expect(reviewSinks?.map((x) => x.line)).toEqual([10]);
    expect(reviewSources).toEqual(['localStorage.getItem() (stored, lower trust)']);
    expect(on.taint!.sinks!.map((x) => x.line)).toEqual([5]);
    expect(report.confirmedCount).toBe(1);
    const view = confirmedView(report, false);
    expect(view.review).toEqual([{ advisoryId: 'GHSA-35jh-r3h4-6jhm', package: 'lodash', storedOnlySinks: 1 }]);
    expect(formatReachabilitySummary(confirmedView(report, true))).toMatch(/1 further sink — stored, lower trust — review/);
  }, 240_000);

  it('ADDITIVE for the built-in DOM-XSS check too: the stored-only DOM sink is listed beside the confirmed one', async () => {
    const off = (await run('mixed-dom.js', false)).findings.find((f) => f.advisoryId === 'MARABOU-DOM-XSS')!;
    const report = await run('mixed-dom.js', true);
    const on = report.findings.find((f) => f.advisoryId === 'MARABOU-DOM-XSS')!;
    const { reviewSinks, reviewSources: _src, ...rest } = on.taint!;
    expect(rest).toEqual(off.taint);
    expect(on.confirmed).toBe(true);
    expect(reviewSinks?.map((x) => x.line)).toEqual([7]);
    expect(report.confirmedCount).toBe(1);
  }, 240_000);

  it('no stored-only sink → no additive field at all', async () => {
    const on = (await run('direct.js', true)).findings[0]!;
    expect('reviewSinks' in on.taint!).toBe(false);
    expect('reviewSources' in on.taint!).toBe(false);
  }, 120_000);
});

