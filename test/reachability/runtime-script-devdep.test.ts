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
import { FakeRepo } from '../server/fake-repo.js';

/**
 * A devDependency loaded by a DECLARED RUNTIME SCRIPT is not "dev-only".
 *
 * The dev-only fast path decided from the lockfile scope alone: `launch-editor`
 * / `vite` under `devDependencies` → "never ships, not reachable", no analysis.
 * But a script the project declares as app runtime (`--runtime-scripts`,
 * `projects.runtime_scripts`) that imports the package DOES run it — and because
 * the script is declared runtime it is also left out of the script contexts, so
 * the package read safe everywhere (second corpus, 4 cases, a false not-reachable).
 *
 * Fixture: lodash is a devDependency; `scripts/devtools-server.mjs` (script
 * `dev:tools`) imports it and feeds `_.template` a request parameter; the shipped
 * app never touches it.
 */
const fixture = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures/web-runtime-script-devdep');
const spec = path.join(fixture, 'spec.yaml');
const canned = (pkg: string): ReachabilityReport =>
  ({
    project: fixture, generatedAt: new Date().toISOString(), entryPoints: [], scopeMode: 'include-packages', includedPackages: [pkg], analysisReduced: true,
    jelly: { analysisErrors: 0, analysisWarnings: 0, reachablePackages: 1, reachableUnresolvedCalls: 0, truncated: false, approx: true },
    specCount: 1, applicableSpecCount: 1, summary: { reachable: 1, 'used-in-app': 0, unknown: 0, 'not-reachable': 0 }, confirmedCount: 0,
    findings: [{ advisoryId: 'GHSA-35jh-r3h4-6jhm', package: pkg, verdict: 'reachable', reason: 'traced', targets: [], aliases: [], vulnerableSymbol: 'x', versionRange: '<4.17.21', installedVersions: ['4.17.20'], confirmed: false, informational: false }],
  }) as unknown as ReachabilityReport;

describe('CLI orchestrator: a devDependency loaded by a declared runtime script', () => {
  const run = async (runtimeScripts: string[] | undefined) => {
    const forked: { pkg: string; entries: string[] }[] = [];
    const fork: ForkRunner = async (params) => {
      forked.push({ pkg: params.package, entries: (params.precomputed?.entryPoints ?? params.entryPoints ?? []).map((e) => path.relative(fixture, e)) });
      return canned(params.package);
    };
    const report = await runPerPackageReachability({ projectPath: fixture, specsPath: spec, platform: 'web', taint: false, forkRunner: fork, ...(runtimeScripts ? { runtimeScripts } : {}) });
    return { forked, finding: report.findings.find((f) => f.package === 'lodash')! };
  };

  it('without the declaration: dev-only, not-reachable, no analysis', async () => {
    const { forked, finding } = await run(undefined);
    expect(forked).toEqual([]);
    expect(finding.verdict).toBe('not-reachable');
    expect(finding.reason).toMatch(/dev-only/);
  });

  it('with the script declared as runtime: the package is ANALYSED, rooted at the script too', async () => {
    const { forked, finding } = await run(['dev:tools']);
    expect(forked.map((f) => f.pkg)).toEqual(['lodash']);
    expect(forked[0]!.entries).toContain('scripts/devtools-server.mjs');
    expect(finding.verdict).toBe('reachable');
    expect(finding.reason).not.toMatch(/dev-only/);
  });
});

describe('server: the same rule on the dev-only fast path', () => {
  let app: FastifyInstance;
  const repo = new FakeRepo();
  const forked: string[] = [];
  const fork: ForkRunner = async (params) => {
    forked.push(params.package);
    return canned(params.package);
  };
  const noOsv = { findVulnerabilities: async () => new Map() } as unknown as OsvClient;
  let projectId: string;
  const analyze = () => app.inject({ method: 'POST', url: '/api/analyze', payload: { projectId, package: 'lodash' } });

  beforeAll(async () => {
    app = createServer({ concurrency: 1, logger: false, serveWeb: false }, { osvClient: noOsv, forkRunner: fork, repo });
    projectId = (await app.inject({ method: 'POST', url: '/api/projects', payload: { path: fixture } })).json().id;
    await app.inject({ method: 'POST', url: '/api/specs/upload', payload: { content: await fs.readFile(spec, 'utf8') } });
  });
  afterAll(async () => {
    await app.close();
  });

  it('without the declaration the package is decided dev-only, with no fork', async () => {
    const res = await analyze();
    expect(res.json()).toMatchObject({ done: true });
    expect(forked).toEqual([]);
  });

  it('once the script is a runtime script the fast path is not taken: a job is queued', async () => {
    expect((await app.inject({ method: 'PATCH', url: `/api/projects/${projectId}`, payload: { runtimeScripts: ['dev:tools'] } })).statusCode).toBe(200);
    const res = await analyze();
    expect(res.statusCode).toBe(202);
    expect(res.json().done).toBeUndefined();
    await app.close(); // drains the queue
    expect(forked).toEqual(['lodash']);
  });
});
