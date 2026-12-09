import { fileURLToPath } from 'node:url';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { runPerPackageReachability } from '../../src/reachability/per-package/orchestrator.js';

/**
 * The built-in sink checks (DOM-XSS) concern the app's own code, not a package.
 * They rode on a package's taint pass, so the CLI skipped them whenever no
 * package got one: every vulnerable package proven never loaded, or no
 * applicable advisory at all. They now run once over the app files in that case.
 *
 * Fixture: `web-storage-bridge` installs lodash and never imports it, and its
 * `bridge.js` carries a URL parameter through localStorage into innerHTML.
 */
const fixture = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures/web-storage-bridge');
const noFork = async () => {
  throw new Error('no fork expected: the only package is never loaded');
};
const tmp: string[] = [];
afterAll(async () => {
  for (const d of tmp) await fs.rm(d, { recursive: true, force: true });
});

describe('built-in sink checks when no package gets an analysis pass', () => {
  const base = { projectPath: fixture, specsPath: path.join(fixture, 'spec.yaml'), platform: 'web' as const, entryPoints: [path.join(fixture, 'src/bridge.js')], forkRunner: noFork };

  it('every package decided statically: the DOM-XSS finding is still reported, and confirmed', async () => {
    const report = await runPerPackageReachability({ ...base, taint: true, storageSources: true });
    const lodash = report.findings.find((f) => f.package === 'lodash');
    expect(lodash?.verdict).toBe('not-reachable');
    const dom = report.findings.find((f) => f.advisoryId === 'MARABOU-DOM-XSS');
    expect(dom?.taint?.status).toBe('reaches');
    expect(dom?.confirmed).toBe(true);
    expect(dom?.taint?.sinks?.[0]).toMatchObject({ file: 'src/bridge.js', line: 9 });
    expect(report.confirmedCount).toBe(1);
    expect(report.taint?.enabled).toBe(true);
  }, 120_000);

  it('no applicable advisory at all (the spec names a package that is not installed): the check still runs', async () => {
    const dir = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-builtin-')));
    tmp.push(dir);
    const spec = path.join(dir, 'spec.yaml');
    await fs.writeFile(spec, '- advisoryId: GHSA-0000-0000-0000\n  package: not-installed-anywhere\n  versionRange: "<1.0.0"\n  vulnerableSymbol: x\n  apiPattern:\n    - "call <not-installed-anywhere>.x"\n');
    const report = await runPerPackageReachability({ ...base, specsPath: spec, taint: true });
    expect(report.findings.map((f) => f.advisoryId)).toEqual(['MARABOU-DOM-XSS']);
    expect(report.confirmedCount).toBe(1);
  }, 120_000);

  it('with taint off nothing is added', async () => {
    const report = await runPerPackageReachability({ ...base, taint: false });
    expect(report.findings.some((f) => f.advisoryId.startsWith('MARABOU-'))).toBe(false);
    expect(report.confirmedCount).toBe(0);
  }, 120_000);
});
