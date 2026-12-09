import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import type { ReachabilityReport } from '../../src/reachability/index.js';
import type { ForkRunner } from '../../src/reachability/per-package/fork-runner.js';
import type { PackageAnalysisParams } from '../../src/reachability/per-package/protocol.js';
import { analyzeScriptContexts, attachScriptContexts } from '../../src/reachability/scripts/contexts.js';
import { applyPhaseB, phaseBPairs, runScriptPhaseB } from '../../src/reachability/scripts/phase-b.js';
import { formatScriptContexts } from '../../src/reachability/report.js';
import { loadSpecsFromPath } from '../../src/reachability/spec/loader.js';

const FIXTURE = fs.realpathSync(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures/web-script-entry'));
const INSTALLED = new Set(['react', 'postcss', 'postcss-nested', 'fake-css-tool']);

/**
 * Script contexts, phase B (2026-12-07): a Jelly pass per (script, package) —
 * driven here with a fake fork runner (the real fork needs a TS loader vitest
 * lacks; it is exercised through the CLI on the corpus).
 */
describe('script contexts phase B', async () => {
  const specs = await loadSpecsFromPath(path.join(FIXTURE, 'spec.yaml'));
  const analysis = await analyzeScriptContexts(FIXTURE, specs, { installed: INSTALLED });
  const sub = (params: PackageAnalysisParams, over: Record<string, unknown>): ReachabilityReport =>
    ({ findings: params.specs.map((s) => ({ advisoryId: s.advisoryId, package: s.package, verdict: 'unknown', reason: 'r', targets: [], aliases: [], ...over })) }) as unknown as ReachabilityReport;
  const freshReport = () => {
    const report = {
      findings: [
        { package: 'postcss', advisoryId: 'GHSA-fixt-postcss-0001', verdict: 'not-reachable' },
        { package: 'postcss-nested', advisoryId: 'GHSA-fixt-nested-0001', verdict: 'not-reachable' },
      ],
    } as Parameters<typeof attachScriptContexts>[0];
    attachScriptContexts(report, analysis, specs);
    return report;
  };

  it('pairs: the node-script that loads the package and the bin whose config names one — not the script that does not load it', () => {
    const pairs = phaseBPairs(analysis, specs).map((p) => `${p.entry.ctx.name}×${p.pkg}`).sort();
    expect(pairs).toEqual(['build:css×postcss', 'styles×postcss-nested']);
  });

  it('node-script: a reachable pass with script input reaching becomes reachable, with path, source kind and trust note', async () => {
    const seen: PackageAnalysisParams[] = [];
    const fork: ForkRunner = async (params) => {
      seen.push(params);
      return sub(params, {
        verdict: 'reachable',
        callSite: { file: path.join(FIXTURE, 'scripts/build-css.mjs'), line: 5 },
        evidencePath: [{ file: path.join(FIXTURE, 'scripts/build-css.mjs'), line: 1, functionName: '<module>', package: '<app>', version: '' }],
        taint: { status: 'reaches', sources: ['process.argv'], path: [{ label: 'process.argv' }] },
      });
    };
    const passes = await runScriptPhaseB(analysis, specs, { forkRunner: fork, onlyPackages: new Set(['postcss']) });
    // The pass is rooted at the script, with script sources on and the short approx budget.
    expect(seen).toHaveLength(1);
    expect(seen[0]).toMatchObject({ package: 'postcss', scriptSources: true, taint: true, approxTimeoutSec: 30 });
    expect(seen[0]!.entryPoints!.map((e) => path.relative(FIXTURE, e))).toEqual(['scripts/build-css.mjs']);
    const report = freshReport();
    applyPhaseB(report, passes, FIXTURE);
    const ctx = report.findings[0]!.contexts!.find((c) => c.context === 'script:build:css')!;
    expect(ctx).toMatchObject({ verdict: 'reachable', phase: 'B', taint: { status: 'reaches', sourceKinds: ['cli:argv'] } });
    expect(ctx.taint!.trust![0]).toContain('whoever invokes the script');
    expect(ctx.evidencePath).toEqual([{ file: 'scripts/build-css.mjs', line: 1, name: '<module>' }]);
    // The app-runtime verdict and the contexts phase B did not analyse are untouched.
    expect(report.findings[0]!.verdict).toBe('not-reachable');
    expect(report.findings[0]!.contexts!.find((c) => c.context === 'script:codegen')).toMatchObject({ verdict: 'not-reachable', provedBy: 'static-load' });
    const text = formatScriptContexts({ ...report, contexts: report.contexts, scriptExposure: [{ package: 'postcss', advisoryId: 'A', appVerdict: 'not-reachable', contexts: report.findings[0]!.contexts! }] } as unknown as ReachabilityReport).join('\n');
    expect(text).toContain('reachable in build:css (input reaches: cli:argv)');
  });

  it('bin: a config-named package is analysed from the tool; used-in-app and unknown stay unknown', async () => {
    const fork: ForkRunner = async (params) => sub(params, { verdict: 'used-in-app' });
    const passes = await runScriptPhaseB(analysis, specs, { forkRunner: fork, onlyPackages: new Set(['postcss-nested']) });
    expect(passes.map((p) => `${p.context}×${p.package}`)).toEqual(['script:styles×postcss-nested']);
    const report = freshReport();
    applyPhaseB(report, passes, FIXTURE);
    const ctx = report.findings[1]!.contexts!.find((c) => c.context === 'script:styles')!;
    expect(ctx).toMatchObject({ verdict: 'unknown', phase: 'B' });
    expect(ctx.reason).toContain("the script's code calls the vulnerable API, but no path from its entry was traced");
  });

  it('failure path: a pass that dies is that context unknown (reduced-scope), and the other passes still run', async () => {
    const fork: ForkRunner = async (params) => {
      if (params.package === 'postcss') throw new Error('Analysis worker for "postcss" exited without a result (code=null, signal=SIGABRT).');
      return sub(params, { verdict: 'reachable' });
    };
    const failures: string[] = [];
    const passes = await runScriptPhaseB(analysis, specs, { forkRunner: fork, onPass: (p) => p.failed && failures.push(p.context) });
    expect(passes).toHaveLength(2);
    expect(failures).toEqual(['script:build:css']);
    const report = freshReport();
    applyPhaseB(report, passes, FIXTURE);
    const failed = report.findings[0]!.contexts!.find((c) => c.context === 'script:build:css')!;
    expect(failed).toMatchObject({ verdict: 'unknown', phase: 'B', unknownReason: { cause: 'reduced-scope' } });
    expect(failed.reason).toContain('did not finish');
    expect(report.findings[1]!.contexts!.find((c) => c.context === 'script:styles')).toMatchObject({ verdict: 'reachable' });
  });

  it("the package's own command is never analysed and says so", async () => {
    const own = [{ advisoryId: 'OWN', aliases: [], package: 'fake-css-tool', versionRange: '<9', apiPattern: 'call <fake-css-tool>' }];
    const a = await analyzeScriptContexts(FIXTURE, own, { installed: INSTALLED });
    expect(phaseBPairs(a, own)).toEqual([]);
    const report = { findings: [{ package: 'fake-css-tool', advisoryId: 'OWN', verdict: 'not-reachable' }] } as Parameters<typeof attachScriptContexts>[0];
    attachScriptContexts(report, a, own);
    const ctx = report.findings[0]!.contexts!.find((c) => c.context === 'script:styles')!;
    expect(ctx.notAnalysed).toBe("the package's own command");
    expect(ctx.reason).toMatch(/^Not analysed: the package's own command/);
    const text = formatScriptContexts({ ...report, scriptExposure: [{ package: 'fake-css-tool', advisoryId: 'OWN', appVerdict: 'not-reachable', contexts: report.findings[0]!.contexts! }] } as unknown as ReachabilityReport).join('\n');
    expect(text).toContain("not analysed (the package's own command) in styles");
  });
});
