import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';
import { isStoredReview } from '../../src/reachability/confirmed.js';

/**
 * The storage bridge: `setItem('k', v)` → `getItem('k')`, same LITERAL key, same
 * store, anywhere in the app. What crosses it is ordinary taint (it can be
 * confirmed) and the hop says so. A computed key, a different store, or a value
 * nobody controls leaves the read a stored-tier source only (review level).
 */
const fixture = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures/web-storage-bridge');
const run = async (entry: string) => {
  const report = await runReachability({
    projectPath: fixture,
    specsPath: path.join(fixture, 'spec.yaml'),
    platform: 'web',
    entryPoints: [path.join(fixture, 'src', entry)],
    taint: true,
    storageSources: true,
  });
  return { report, dom: report.findings.find((f) => f.advisoryId === 'MARABOU-DOM-XSS') };
};

describe('storage bridge (setItem → getItem, literal key)', () => {
  for (const [entry, store] of [['bridge.js', 'localStorage'], ['session.js', 'sessionStorage']] as const) {
    it(`${store}: URL parameter → setItem('ref') → getItem('ref') → innerHTML is CONFIRMED, and the hop names the key`, async () => {
      const { report, dom } = await run(entry);
      expect(dom?.taint?.status).toBe('reaches');
      expect(dom?.taint?.trust).toBeUndefined();
      expect(dom?.confirmed).toBe(true);
      expect(report.confirmedCount).toBe(1);
      const hop = dom!.taint!.sinks![0]!.path.find((n) => n.technique === 'storage-key');
      expect(hop?.note).toMatch(new RegExp(`^stored under 'ref' \\(${store}\\) at src/${entry}:\\d+, read at src/${entry}:\\d+$`));
    }, 180_000);
  }

  it('an app-only value under a literal key: review level only (the bridge carries no user input)', async () => {
    const { report, dom } = await run('theme.js');
    expect(dom?.taint?.trust).toBe('stored');
    expect(isStoredReview(dom!)).toBe(true);
    expect(report.confirmedCount).toBe(0);
  }, 180_000);

  it('a computed key cannot be matched: review level only', async () => {
    const { report, dom } = await run('dynamic.js');
    expect(dom?.taint?.trust).toBe('stored');
    expect(report.confirmedCount).toBe(0);
  }, 180_000);

  it('a write to sessionStorage does not feed a read from localStorage: review level only', async () => {
    const { report, dom } = await run('cross-store.js');
    expect(dom?.taint?.trust).toBe('stored');
    expect(report.confirmedCount).toBe(0);
  }, 180_000);
});
