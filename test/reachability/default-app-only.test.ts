import { fileURLToPath } from 'node:url';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { runReachability, type ReachabilityFindingFull } from '../../src/reachability/index.js';

/**
 * The DEFAULT mode is app-source-only (Jelly --ignore-dependencies): no
 * node_modules needed, memory bounded to the app. Runs the REAL Jelly on a copy
 * of the hermetic fixture with node_modules removed.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/rn-vulnerable-app',
);

function byId(findings: ReachabilityFindingFull[], id: string): ReachabilityFindingFull {
  const f = findings.find((x) => x.advisoryId === id);
  if (!f) throw new Error(`finding ${id} not found`);
  return f;
}

describe('Stage 2 default mode (app source only, no node_modules)', () => {
  let tmp: string;
  beforeEach(async () => {
    tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-default-'));
    await fs.cp(fixture, tmp, {
      recursive: true,
      filter: (src) => !src.split(path.sep).includes('node_modules'),
    });
  });
  afterEach(async () => {
    await fs.rm(tmp, { recursive: true, force: true });
  });

  it(
    'analyzes app-only by default, needs no node_modules, and still finds app usage',
    async () => {
      const report = await runReachability({
        projectPath: tmp,
        specsPath: path.join(tmp, 'specs.yaml'),
      });

      expect(report.scopeMode).toBe('ignore-deps'); // default, without any flag
      expect(report.analysisReduced).toBe(true);

      expect(byId(report.findings, 'GHSA-35jh-r3h4-6jhm').verdict).toBe('reachable');
      expect(byId(report.findings, 'GHSA-p6mc-m468-83gw').verdict).toBe('used-in-app');
      expect(byId(report.findings, 'MARABOU-DEMO-CLONEDEEP').verdict).toBe('unknown');
    },
    120_000,
  );

  it(
    'does NOT print the full-mode disclaimer by default',
    async () => {
      const warned = captureStderr();
      try {
        await runReachability({ projectPath: tmp, specsPath: path.join(tmp, 'specs.yaml') });
      } finally {
        warned.restore();
      }
      expect(warned.text()).not.toMatch(/full mode:/i);
    },
    120_000,
  );

  it('prints the full-mode disclaimer when --full-mode is used', async () => {
    const warned = captureStderr();
    try {
      // No node_modules in the copy, so the guard throws AFTER the disclaimer —
      // which is exactly what we assert (disclaimer emitted before the guard).
      await runReachability({
        projectPath: tmp,
        specsPath: path.join(tmp, 'specs.yaml'),
        fullMode: true,
      }).catch(() => undefined);
    } finally {
      warned.restore();
    }
    expect(warned.text()).toMatch(/full mode:/i);
    expect(warned.text()).toMatch(/node_modules/);
  });
});

function captureStderr(): { text: () => string; restore: () => void } {
  const chunks: string[] = [];
  const spy = vi.spyOn(process.stderr, 'write').mockImplementation((chunk: unknown) => {
    chunks.push(String(chunk));
    return true;
  });
  return { text: () => chunks.join(''), restore: () => spy.mockRestore() };
}
