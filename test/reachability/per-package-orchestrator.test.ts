import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { MarabouError } from '../../src/core/index.js';
import { logger } from '../../src/util/logger.js';
import { runPerPackageReachability } from '../../src/reachability/per-package/orchestrator.js';
import type { ForkRunner } from '../../src/reachability/per-package/fork-runner.js';
import type { PackageAnalysisParams } from '../../src/reachability/per-package/protocol.js';
import type { ReachabilityReport } from '../../src/reachability/index.js';

const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/rn-vulnerable-app',
);
const specs = path.join(fixture, 'specs.yaml');

/** Canned per-package report the fake fork returns (no real Jelly). */
function canned(pkg: string): ReachabilityReport {
  return {
    project: fixture,
    generatedAt: '2020-01-01T00:00:00Z',
    entryPoints: ['index.js'],
    scopeMode: 'include-packages',
    analysisReduced: true,
    includedPackages: [pkg],
    jelly: { analysisErrors: 0, analysisWarnings: 1, reachablePackages: 1, reachableUnresolvedCalls: 0, truncated: false, approx: true },
    specCount: 3,
    applicableSpecCount: 3,
    summary: { reachable: 1, 'used-in-app': 0, unknown: 1, 'not-reachable': 0 },
    confirmedCount: 0,
    findings: [
      { advisoryId: 'GHSA-35jh-r3h4-6jhm', package: pkg, verdict: 'reachable', reason: 'r', targets: [], aliases: [], versionRange: '<4.17.21', installedVersions: ['4.17.15'], confirmed: false, informational: false },
      { advisoryId: 'MARABOU-DEMO-CLONEDEEP', package: pkg, verdict: 'unknown', reason: 'r', targets: [], aliases: [], versionRange: '<4.17.21', installedVersions: ['4.17.15'], confirmed: false, informational: false },
    ],
  };
}

describe('runPerPackageReachability (fake fork — no Jelly)', () => {
  it('forks the loaded prod package with its prod-path scope and merges the result', async () => {
    const calls: PackageAnalysisParams[] = [];
    const fakeFork: ForkRunner = (params) => {
      calls.push(params);
      return Promise.resolve(canned(params.package));
    };

    const report = await runPerPackageReachability({
      projectPath: fixture,
      specsPath: specs,
      taint: false,
      forkRunner: fakeFork,
    });

    // lodash is the only spec'd + loaded package → exactly one fork.
    expect(calls).toHaveLength(1);
    expect(calls[0]!.package).toBe('lodash');
    expect(calls[0]!.includePackages).toContain('lodash');
    // All three lodash specs are handed to the one fork.
    expect(calls[0]!.specs).toHaveLength(3);

    // Merged report reflects the canned sub-report.
    expect(report.scopeMode).toBe('include-packages');
    expect(report.includedPackages).toEqual(['lodash']);
    expect(report.summary).toEqual({ reachable: 1, 'used-in-app': 0, unknown: 1, 'not-reachable': 0 });
    expect(report.findings).toHaveLength(2);
  });

  it('reports a package whose worker died as unknown, names it on stderr, and keeps the run going', async () => {
    // The shape fork-runner rejects with when the worker (or its Jelly) is killed
    // by the heap cap: no result, no reported error, SIGABRT.
    const fakeFork: ForkRunner = (params) =>
      Promise.reject(
        new MarabouError(
          `Analysis worker for "${params.package}" exited without a result (code=null, signal=SIGABRT).`,
          'Raise MARABOU_MAX_OLD_SPACE_MB.',
        ),
      );
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => {});
    try {
      const report = await runPerPackageReachability({
        projectPath: fixture,
        specsPath: specs,
        taint: false,
        forkRunner: fakeFork,
      });
      // Three lodash specs → three unknown findings, nothing dropped, nothing confirmed.
      expect(report.findings).toHaveLength(3);
      expect(report.findings.every((f) => f.package === 'lodash' && f.verdict === 'unknown')).toBe(true);
      expect(report.findings.every((f) => f.unknownReason?.cause === 'reduced-scope')).toBe(true);
      expect(report.findings[0]!.reason).toMatch(/exited without a result/);
      expect(report.findings[0]!.unknownReason?.nextStep).toMatch(/--package-specs lodash/);
      expect(report.summary).toEqual({ reachable: 0, 'used-in-app': 0, unknown: 3, 'not-reachable': 0 });
      expect(report.confirmedCount).toBe(0);
      expect(report.analysisReduced).toBe(true);
      // The package is named where the user looks: stderr.
      expect(warn.mock.calls.some((c) => String(c[0]).includes('lodash') && /worker failed/.test(String(c[0])))).toBe(true);
    } finally {
      warn.mockRestore();
    }
  });

  it('a dead worker\'s reason quotes Jelly\'s output with report paths, never absolute ones', async () => {
    // What `jellyFailure` raises: Jelly's log tail, whose warnings name files by absolute path.
    const outside = path.resolve(fixture, '../..', 'vendor/jelly/lib/main.js');
    const fakeFork: ForkRunner = () =>
      Promise.reject(
        new MarabouError(
          'Jelly did not produce a call graph — it was killed by the OS out-of-memory killer (exit code null, signal SIGKILL).\n\n' +
            '--- Jelly output (tail) ---\n' +
            `Warning: Call to 'Int16Array' at ${path.join(fixture, 'src/App.js')}:602:32\n` +
            `Warning: Unsupported dynamic import in ${path.join(fixture, 'node_modules/lodash/lodash.js')}:12:4\n` +
            `    at main (${outside}:88:9)\n` +
            `Analysing ${fixture} — see https://github.com/cs-au-dk/jelly/issues and src/App.js\n` +
            '---------------------------',
        ),
      );
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => {});
    try {
      const report = await runPerPackageReachability({ projectPath: fixture, specsPath: specs, taint: false, forkRunner: fakeFork });
      const reason = report.findings[0]!.reason;
      expect(reason).toContain("Call to 'Int16Array' at src/App.js:602:32");
      expect(reason).toContain('dynamic import in node_modules/lodash/lodash.js:12:4');
      expect(reason).toContain('at main (../../vendor/jelly/lib/main.js:88:9)');
      expect(reason).toContain('Analysing . — see https://github.com/cs-au-dk/jelly/issues and src/App.js');
      for (const f of report.findings) {
        expect(f.reason).not.toContain(fixture);
        expect(f.reason).not.toContain(path.resolve(fixture, '../..'));
        // No token starts at the filesystem root.
        expect(f.reason).not.toMatch(/(?<![\w:/.@~-])\/(?:home|usr|tmp|var|Users|opt|root)\//);
      }
    } finally {
      warn.mockRestore();
    }
  });

  it('still fails the run when a worker cannot be STARTED at all', async () => {
    const fakeFork: ForkRunner = () =>
      Promise.reject(new MarabouError('Failed to start analysis worker: spawn ENOENT'));
    await expect(
      runPerPackageReachability({ projectPath: fixture, specsPath: specs, taint: false, forkRunner: fakeFork }),
    ).rejects.toThrow(/Failed to start analysis worker/);
  });

  it('returns a valid zero report when no spec is applicable', async () => {
    const fakeFork: ForkRunner = () => {
      throw new Error('fork should not be called');
    };
    const report = await runPerPackageReachability({
      projectPath: fixture,
      // A spec for a package that is not installed → version-gated out, no fork.
      specs: [{ advisoryId: 'GHSA-z', aliases: [], package: 'not-installed-pkg', versionRange: '<1', apiPattern: 'call <not-installed-pkg>.x' }],
      forkRunner: fakeFork,
    });
    expect(report.findings).toEqual([]);
    expect(report.summary['not-reachable']).toBe(0);
    expect(report.confirmedCount).toBe(0);
  });
});

/**
 * Placement default. `per-package` is the web's arrangement (one job is one
 * package, the fork reads its own pass-1 artifact), so it is the CLI default —
 * the two surfaces then agree by construction. `shared` stays behind the flag.
 */
describe('runPerPackageReachability — taint placement default', () => {
  it('runs the taint pass inside each fork by default (per-package), not deferred to a shared pass', async () => {
    const calls: PackageAnalysisParams[] = [];
    const fakeFork: ForkRunner = (params) => {
      calls.push(params);
      return Promise.resolve(canned(params.package));
    };
    await runPerPackageReachability({ projectPath: fixture, specsPath: specs, taint: true, forkRunner: fakeFork });
    expect(calls).toHaveLength(1);
    expect(calls[0]!.taint).toBe(true);
    expect(calls[0]!.dataflowTaint).toBe(true);
    expect(calls[0]!.deferTaint).toBeUndefined();
  });

  it('still defers to the shared pass when asked for it explicitly', async () => {
    const calls: PackageAnalysisParams[] = [];
    const fakeFork: ForkRunner = (params) => {
      calls.push(params);
      return Promise.resolve(canned(params.package));
    };
    // app-only keeps the shared pass on the in-house engine (no Jelly export here).
    await runPerPackageReachability({ projectPath: fixture, specsPath: specs, taint: true, taintStrategy: 'shared', taintScope: 'app-only', forkRunner: fakeFork });
    expect(calls[0]!.deferTaint).toBe(true);
    expect(calls[0]!.dataflowTaint).toBeUndefined();
  });
});

/**
 * Spec selection is the server's rule (`resolveSpecsForPackage`): where one
 * advisory ships BOTH a package-level and a function-level spec, the fork gets
 * the function-level one only. The CLI used to hand over every in-range spec.
 */
describe('runPerPackageReachability — spec selection per package', () => {
  it('prefers the function-level spec of an advisory that also has a package-level one', async () => {
    const calls: PackageAnalysisParams[] = [];
    const fakeFork: ForkRunner = (params) => {
      calls.push(params);
      return Promise.resolve(canned(params.package));
    };
    await runPerPackageReachability({
      projectPath: fixture,
      specs: [
        { advisoryId: 'GHSA-two', aliases: [], package: 'lodash', versionRange: '<4.17.21', apiPattern: 'import <lodash>' },
        { advisoryId: 'GHSA-two', aliases: [], package: 'lodash', versionRange: '<4.17.21', apiPattern: 'call <lodash>.template' },
        { advisoryId: 'GHSA-one', aliases: [], package: 'lodash', versionRange: '<4.17.21', apiPattern: 'import <lodash>' },
      ],
      taint: false,
      forkRunner: fakeFork,
    });
    expect(calls).toHaveLength(1);
    const handed = calls[0]!.specs.map((s) => `${s.advisoryId}:${s.apiPattern}`).sort();
    expect(handed).toEqual(['GHSA-one:import <lodash>', 'GHSA-two:call <lodash>.template']);
  });
});

/**
 * The scope cap reaches the fork: a capped package gets the capped
 * `includePackages` and a `scopeCap` that makes its report reduced.
 * fixtures/taint-transitive: wrapper-lib depends on lodash, so lodash's scope is
 * [lodash, wrapper-lib] — a cap of 1 keeps the prod path and drops the caller.
 */
describe('runPerPackageReachability — scope cap', () => {
  const transitive = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures/taint-transitive');
  it('hands the fork the capped scope and the cap, marking the package reduced', async () => {
    const calls: PackageAnalysisParams[] = [];
    const fakeFork: ForkRunner = (params) => {
      calls.push(params);
      return Promise.resolve(canned(params.package));
    };
    await runPerPackageReachability({
      projectPath: transitive,
      specsPath: path.join(transitive, 'specs.yaml'),
      taint: false,
      maxScopePackages: 1,
      forkRunner: fakeFork,
    });
    const lodash = calls.find((c) => c.package === 'lodash')!;
    expect(lodash.includePackages).toEqual(['lodash']);
    expect(lodash.scopeCap).toEqual({ cap: 1, size: 1, dropped: 1 });
  });
  it('passes the full scope and no cap when it fits', async () => {
    const calls: PackageAnalysisParams[] = [];
    const fakeFork: ForkRunner = (params) => {
      calls.push(params);
      return Promise.resolve(canned(params.package));
    };
    await runPerPackageReachability({ projectPath: transitive, specsPath: path.join(transitive, 'specs.yaml'), taint: false, maxScopePackages: 20, forkRunner: fakeFork });
    const lodash = calls.find((c) => c.package === 'lodash')!;
    expect(new Set(lodash.includePackages)).toEqual(new Set(['lodash', 'wrapper-lib']));
    expect(lodash.scopeCap).toBeUndefined();
  });

  it('runtimeScripts: a production script entry joins the entries every fork receives; other scripts do not', async () => {
    const scriptFixture = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures/web-script-entry');
    const reactSpec = [{ advisoryId: 'GHSA-fixt-react-0001', aliases: [], package: 'react', versionRange: '<19', apiPattern: 'call <react>.createElement' }];
    const entriesSeen = async (runtimeScripts?: string[]) => {
      const calls: PackageAnalysisParams[] = [];
      const fakeFork: ForkRunner = (params) => {
        calls.push(params);
        return Promise.resolve({ ...canned('react'), findings: [] });
      };
      await runPerPackageReachability({
        projectPath: scriptFixture,
        specs: reactSpec,
        taint: false,
        forkRunner: fakeFork,
        ...(runtimeScripts ? { runtimeScripts } : {}),
      });
      return (calls[0]?.precomputed?.entryPoints ?? []).map((e) => path.basename(e)).sort();
    };
    expect(await entriesSeen()).toEqual(['main.js']);
    expect(await entriesSeen(['serve'])).toEqual(['main.js', 'serve.mjs']);
  });
});
