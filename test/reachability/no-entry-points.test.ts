import { fileURLToPath } from 'node:url';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { EntryPointError, runReachability } from '../../src/reachability/index.js';
import { runPerPackageReachability } from '../../src/reachability/per-package/orchestrator.js';

/**
 * An app whose entry point cannot be determined is an ANSWER (`unknown`,
 * `no-entry-points`), not a failed analysis: the vulnerable packages are still
 * declared and installed, and a job that errors out persists nothing — the
 * finding simply disappears. Built on the hermetic fixture with its only
 * registration (index.js) removed, so RN detection, the fallbacks and the
 * declared `main` all come up empty.
 */
const fixture = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures/rn-vulnerable-app');

describe('no entry point → every applicable advisory is unknown (no-entry-points), nothing throws', () => {
  let tmp: string;
  beforeEach(async () => {
    tmp = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-noentry-')));
    await fs.cp(fixture, tmp, { recursive: true });
    await fs.rm(path.join(tmp, 'index.js'));
  });
  afterEach(async () => {
    await fs.rm(tmp, { recursive: true, force: true });
  });

  it('the engine returns a report instead of throwing', async () => {
    const report = await runReachability({ projectPath: tmp, specsPath: path.join(tmp, 'specs.yaml') });
    expect(report.entryPoints).toEqual([]);
    expect(report.findings.length).toBeGreaterThan(0);
    expect(report.applicableSpecCount).toBe(report.findings.length);
    for (const f of report.findings) {
      expect(f.verdict).toBe('unknown');
      expect(f.unknownReason?.cause).toBe('no-entry-points');
      expect(f.reason).toContain('No entry point could be determined');
      expect(f.confirmed).toBe(false);
    }
    expect(report.summary.unknown).toBe(report.findings.length);
    expect(report.analysisReduced).toBe(true); // never a proof of anything
    expect(report.confirmedCount).toBe(0);
  });

  it('the per-package orchestrator answers the same way and forks nothing', async () => {
    let forks = 0;
    const report = await runPerPackageReachability({
      projectPath: tmp,
      specsPath: path.join(tmp, 'specs.yaml'),
      forkRunner: async () => {
        forks++;
        throw new Error('no fork expected');
      },
    });
    expect(forks).toBe(0);
    expect(report.findings.length).toBeGreaterThan(0);
    expect(report.findings.every((f) => f.verdict === 'unknown' && f.unknownReason?.cause === 'no-entry-points')).toBe(true);
  });

  it('an explicit --entry that does not exist still fails loudly', async () => {
    await expect(
      runReachability({ projectPath: tmp, specsPath: path.join(tmp, 'specs.yaml'), entryPoints: ['nope.js'] }),
    ).rejects.toBeInstanceOf(EntryPointError);
  });
});
