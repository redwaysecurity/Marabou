import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { promises as fs } from 'node:fs';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { FastifyInstance } from 'fastify';
import type { OsvClient } from '../../src/inventory/index.js';
import type { ReachabilityReport } from '../../src/reachability/index.js';
import type { ForkRunner } from '../../src/reachability/per-package/fork-runner.js';
import { runPerPackageReachability } from '../../src/reachability/per-package/orchestrator.js';
import { createServer } from '../../src/server/index.js';
import { FakeRepo } from './fake-repo.js';

/**
 * WEB PARITY for the built-in sink checks (DOM-XSS).
 *
 * They are spec-less and arrive with a package job's taint pass. A package the
 * server decides statically (dev-only, or proven never loaded) forks nothing, so
 * a project whose packages are all decided that way never got them — while the
 * CLI, since round 5, runs them over the app files in that case.
 *
 * Fixture: a web app whose own code has a DOM-XSS (URL parameter → innerHTML);
 * lodash is installed and never imported. The fork runner REFUSES to run.
 */
const fixture = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures/web-builtin-only');
const noOsv = { findVulnerabilities: async () => new Map() } as unknown as OsvClient;
const refusingFork: ForkRunner = () => Promise.reject(new Error('the fork must not run: the package is never loaded'));

describe('POST /api/analyze — built-in checks when the package is decided without a fork', () => {
  let app: FastifyInstance;
  const repo = new FakeRepo();
  const captured: ReachabilityReport[] = [];
  let projectId: string;

  beforeAll(async () => {
    const orig = repo.completeAnalysis.bind(repo);
    repo.completeAnalysis = async (id, report) => {
      captured.push(structuredClone(report));
      return orig(id, report);
    };
    app = createServer({ concurrency: 1, logger: false, serveWeb: false }, { osvClient: noOsv, forkRunner: refusingFork, repo });
    const project = await app.inject({ method: 'POST', url: '/api/projects', payload: { path: fixture } });
    projectId = project.json().id as string;
    const content = await fs.readFile(path.join(fixture, 'spec.yaml'), 'utf8');
    await app.inject({ method: 'POST', url: '/api/specs/upload', payload: { content } });
  });
  afterAll(async () => {
    await app.close();
  });

  it('the static fast path reports the DOM-XSS finding beside the package verdict, confirmed', async () => {
    const res = await app.inject({ method: 'POST', url: '/api/analyze', payload: { projectId, package: 'lodash' } });
    expect(res.json()).toMatchObject({ done: true, package: 'lodash' });
    const report = captured.at(-1)!;
    expect(report.findings.find((f) => f.package === 'lodash')).toMatchObject({ verdict: 'not-reachable', informational: true });
    const dom = report.findings.find((f) => f.advisoryId === 'MARABOU-DOM-XSS');
    expect(dom?.taint?.status).toBe('reaches');
    expect(dom?.confirmed).toBe(true);
    expect(dom?.taint?.sinks?.[0]).toMatchObject({ file: 'src/App.jsx', line: 9 });
    expect(report.confirmedCount).toBe(1);
    // The static proof's own flags are untouched.
    expect(report.analysisReduced).toBe(false);
  });

  it('the list shows it once; re-running the same package carries it again (the newer analysis replaces the older)', async () => {
    const list = async () => (await app.inject({ method: 'GET', url: `/api/projects/${projectId}/vulnerabilities` })).json() as { advisoryId: string; confirmed: boolean }[];
    expect((await list()).filter((r) => r.advisoryId === 'MARABOU-DOM-XSS')).toHaveLength(1);
    expect((await list()).find((r) => r.advisoryId === 'MARABOU-DOM-XSS')?.confirmed).toBe(true);
    await app.inject({ method: 'POST', url: '/api/analyze', payload: { projectId, package: 'lodash' } });
    expect(captured.at(-1)!.findings.some((f) => f.advisoryId === 'MARABOU-DOM-XSS')).toBe(true);
    expect((await list()).filter((r) => r.advisoryId === 'MARABOU-DOM-XSS')).toHaveLength(1);
  });

  it('PARITY: the CLI orchestrator reports the same built-in finding for the same project', async () => {
    const cli = await runPerPackageReachability({
      projectPath: fixture,
      specsPath: path.join(fixture, 'spec.yaml'),
      taint: true,
      networkSources: true,
      storageSources: true,
      forkRunner: refusingFork,
    });
    const web = captured[0]!.findings.find((f) => f.advisoryId === 'MARABOU-DOM-XSS')!;
    const c = cli.findings.find((f) => f.advisoryId === 'MARABOU-DOM-XSS')!;
    const shape = (f: typeof web) => ({ verdict: f.verdict, confirmed: f.confirmed, status: f.taint?.status, sinks: f.taint?.sinks?.map((s) => `${s.file}:${s.line}`), sources: f.taint?.sources });
    expect(shape(web)).toEqual(shape(c));
    expect(cli.confirmedCount).toBe(captured[0]!.confirmedCount);
  }, 120_000);
});
