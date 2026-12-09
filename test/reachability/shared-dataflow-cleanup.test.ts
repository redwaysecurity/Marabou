import { existsSync } from 'node:fs';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it, vi } from 'vitest';
import type { ForkRunner } from '../../src/reachability/per-package/fork-runner.js';
import type { ReachabilityReport } from '../../src/reachability/index.js';

/**
 * The shared value-flow export writes tens of MB into a `marabou-shared-df-*`
 * directory. It used to be removed only after the taint pass RETURNED, so a throw
 * in that pass left the directory behind. No real Jelly here: the export and the
 * taint pass are both mocked, and the test asserts on the directory itself.
 */
const exported: string[] = [];

vi.mock('../../src/reachability/jelly/adapter.js', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../../src/reachability/jelly/adapter.js')>();
  return {
    ...orig,
    runJelly: vi.fn(async (o: { dataflowJsonPath?: string }) => {
      if (!o.dataflowJsonPath) throw new Error('unexpected Jelly run');
      await fs.writeFile(o.dataflowJsonPath, '{}');
      exported.push(path.dirname(o.dataflowJsonPath));
      return { dataflowArtifact: o.dataflowJsonPath };
    }),
  };
});

vi.mock('../../src/reachability/index.js', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../../src/reachability/index.js')>();
  return {
    ...orig,
    applyTaintPass: vi.fn(async () => {
      throw new Error('taint pass blew up');
    }),
  };
});

const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/rn-vulnerable-app',
);

function canned(pkg: string): ReachabilityReport {
  return {
    project: fixture,
    generatedAt: '2020-01-01T00:00:00Z',
    entryPoints: ['index.js'],
    scopeMode: 'include-packages',
    analysisReduced: true,
    includedPackages: [pkg],
    jelly: { analysisErrors: 0, analysisWarnings: 0, reachablePackages: 1, reachableUnresolvedCalls: 0, truncated: false, approx: false },
    specCount: 1,
    applicableSpecCount: 1,
    summary: { reachable: 1, 'used-in-app': 0, unknown: 0, 'not-reachable': 0 },
    confirmedCount: 0,
    findings: [
      { advisoryId: 'GHSA-35jh-r3h4-6jhm', package: pkg, verdict: 'reachable', reason: 'r', targets: [], aliases: [], versionRange: '<4.17.21', installedVersions: ['4.17.15'], confirmed: false, informational: false },
    ],
    deferredTaintTargets: [],
  };
}

describe('shared value-flow export — temp directory lifecycle', () => {
  it('removes the artifact directory even when the taint pass throws', async () => {
    const { runPerPackageReachability } = await import(
      '../../src/reachability/per-package/orchestrator.js'
    );
    const fakeFork: ForkRunner = (params) => Promise.resolve(canned(params.package));

    await expect(
      runPerPackageReachability({
        projectPath: fixture,
        specsPath: path.join(fixture, 'specs.yaml'),
        taint: true,
        // The shared placement is what exports the artifact; per-package (the default) never does.
        taintStrategy: 'shared',
        forkRunner: fakeFork,
      }),
    ).rejects.toThrow('taint pass blew up');

    expect(exported).toHaveLength(1);
    expect(existsSync(exported[0]!)).toBe(false);
  });
});
