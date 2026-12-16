import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { promises as fs } from 'node:fs';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { FastifyInstance } from 'fastify';
import type { OsvClient } from '../../src/inventory/index.js';
import type { ReachabilityReport } from '../../src/reachability/index.js';
import type { ForkRunner } from '../../src/reachability/per-package/fork-runner.js';
import type { PackageAnalysisParams } from '../../src/reachability/per-package/protocol.js';
import { runPerPackageReachability } from '../../src/reachability/per-package/orchestrator.js';
import { loadSpecsFromPath } from '../../src/reachability/spec/loader.js';
import { createServer } from '../../src/server/index.js';
import { FakeRepo } from './fake-repo.js';

const fixture = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures/web-served-dir');
const noOsv = { findVulnerabilities: async () => new Map() } as unknown as OsvClient;

/**
 * `fixtures/web-served-dir`: the app never imports lodash; `static/vendor/widget.js`,
 * served by a backend the scan cannot see, does. Both surfaces must agree:
 *  - without the setting, the closure omits lodash → `not-reachable` by static load, no fork;
 *  - with it, lodash is LOADED → the static fast path does not fire, the package goes to
 *    the fork with a closure that holds it, and nothing reports it `not-reachable`.
 */
describe('served directories: CLI / web parity', () => {
  let app: FastifyInstance;
  const repo = new FakeRepo();
  let captured: ReachabilityReport | undefined;
  const webCalls: PackageAnalysisParams[] = [];
  const unknownReport = (params: PackageAnalysisParams): ReachabilityReport =>
    ({
      project: params.projectPath,
      generatedAt: new Date(0).toISOString(),
      scopeMode: 'include-packages',
      analysisReduced: true,
      confirmedCount: 0,
      findings: [],
      jelly: { version: 'fake', approx: false },
    }) as unknown as ReachabilityReport;

  beforeAll(async () => {
    const orig = repo.completeAnalysis.bind(repo);
    repo.completeAnalysis = async (id, report) => {
      captured = report;
      return orig(id, report);
    };
    const fork: ForkRunner = (params) => {
      webCalls.push(params);
      return Promise.resolve(unknownReport(params));
    };
    app = createServer({ concurrency: 1, logger: false, serveWeb: false }, { osvClient: noOsv, forkRunner: fork, repo });
  });
  afterAll(async () => {
    await app.close();
  });

  const cli = async (servedDirs?: string[]) => {
    const calls: PackageAnalysisParams[] = [];
    const fork: ForkRunner = (params) => {
      calls.push(params);
      return Promise.resolve(unknownReport(params));
    };
    const specs = await loadSpecsFromPath(path.join(fixture, 'spec.yaml'));
    const report = await runPerPackageReachability({ projectPath: fixture, specs, taint: false, forkRunner: fork, ...(servedDirs ? { servedDirs } : {}) });
    return { report, calls };
  };

  it('without the setting, both surfaces prove lodash never loaded, without a fork', async () => {
    const c = await cli();
    expect(c.calls).toHaveLength(0);
    expect(c.report.findings.map((f) => [f.package, f.verdict, f.provedBy])).toEqual([['lodash', 'not-reachable', 'static-load']]);

    const projectId = (await app.inject({ method: 'POST', url: '/api/projects', payload: { path: fixture } })).json().id as string;
    const content = await fs.readFile(path.join(fixture, 'spec.yaml'), 'utf8');
    expect((await app.inject({ method: 'POST', url: '/api/specs/upload', payload: { content } })).statusCode).toBe(201);
    await app.inject({ method: 'POST', url: '/api/analyze', payload: { projectId, package: 'lodash' } });
    await new Promise((r) => setTimeout(r, 50));
    expect(webCalls).toHaveLength(0);
    expect(captured?.findings.map((f) => [f.package, f.verdict, f.provedBy])).toEqual([['lodash', 'not-reachable', 'static-load']]);
  });

  it('with the directory declared, both surfaces load lodash: the fork runs with a closure that holds it', async () => {
    const c = await cli(['static']);
    expect(c.calls).toHaveLength(1);
    expect(c.calls[0]!.precomputed?.loadClosure?.loadedPackages).toContain('lodash');
    expect(c.report.findings.some((f) => f.verdict === 'not-reachable')).toBe(false);

    const projectId = (await app.inject({ method: 'POST', url: '/api/projects', payload: { path: fixture } })).json().id as string;
    const bad = await app.inject({ method: 'PATCH', url: `/api/projects/${projectId}`, payload: { servedDirs: ['../elsewhere'] } });
    expect(bad.statusCode).toBe(400);
    expect((await app.inject({ method: 'PATCH', url: `/api/projects/${projectId}`, payload: { servedDirs: '/abs' } })).statusCode).toBe(400);
    const patched = await app.inject({ method: 'PATCH', url: `/api/projects/${projectId}`, payload: { servedDirs: ['./static/', 'static', ''] } });
    expect(patched.statusCode).toBe(200);
    expect(patched.json().servedDirs).toEqual(['static']);
    captured = undefined;
    await app.inject({ method: 'POST', url: '/api/analyze', payload: { projectId, package: 'lodash' } });
    for (let i = 0; i < 100 && webCalls.length === 0; i++) await new Promise((r) => setTimeout(r, 50));
    expect(webCalls).toHaveLength(1);
    expect(webCalls[0]!.servedDirs).toEqual(['static']);
    // The server's own closure held lodash — or its static fast path would have answered
    // and the fork (which recomputes the closure from the same `servedDirs`) never run.
    expect(captured?.findings.some((f) => f.verdict === 'not-reachable') ?? false).toBe(false);
  });
});
