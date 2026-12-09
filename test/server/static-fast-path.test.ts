import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { promises as fs } from 'node:fs';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { FastifyInstance } from 'fastify';
import type { OsvClient } from '../../src/inventory/index.js';
import type { ReachabilityReport } from '../../src/reachability/index.js';
import type { ForkRunner } from '../../src/reachability/per-package/fork-runner.js';
import { createServer } from '../../src/server/index.js';
import { FakeRepo } from './fake-repo.js';

const fixture = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures/web-unloaded-package');

/** No OSV: the fixture is decided by the spec and the load closure alone. */
const noOsv = { findVulnerabilities: async () => new Map() } as unknown as OsvClient;

/**
 * The static load-closure fast path used to call `detectEntryPoints` without the
 * platform: on a WEB app that throws (the bare default is React Native), the
 * error was swallowed, and the package went to a full Jelly run — which reached
 * the same `not-reachable` with `informational: false` and `analysisReduced: true`,
 * the opposite flags from the fast path. Here the fork runner REFUSES, so the
 * only way to a result is the fast path.
 */
describe('POST /api/analyze — static load-closure fast path on a web app', () => {
  let app: FastifyInstance;
  const repo = new FakeRepo();
  let captured: ReachabilityReport | undefined;
  const refusingFork: ForkRunner = () => Promise.reject(new Error('the fork must not run: the closure proves the package unloaded'));

  beforeAll(async () => {
    const orig = repo.completeAnalysis.bind(repo);
    repo.completeAnalysis = async (id, report) => {
      captured = report;
      return orig(id, report);
    };
    app = createServer({ concurrency: 1, logger: false, serveWeb: false }, { osvClient: noOsv, forkRunner: refusingFork, repo });
  });
  afterAll(async () => {
    await app.close();
  });

  it('decides an installed-but-never-loaded package without a fork: informational, not reduced', async () => {
    const project = await app.inject({ method: 'POST', url: '/api/projects', payload: { path: fixture } });
    expect(project.statusCode).toBe(201);
    const projectId = project.json().id as string;
    const content = await fs.readFile(path.join(fixture, 'spec.yaml'), 'utf8');
    expect((await app.inject({ method: 'POST', url: '/api/specs/upload', payload: { content } })).statusCode).toBe(201);

    const res = await app.inject({ method: 'POST', url: '/api/analyze', payload: { projectId, package: 'lodash' } });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toMatchObject({ done: true, package: 'lodash' });

    expect(captured).toBeDefined();
    expect(captured!.analysisReduced).toBe(false);
    expect(captured!.findings).toHaveLength(1);
    expect(captured!.findings[0]).toMatchObject({ package: 'lodash', verdict: 'not-reachable', informational: true });
    // WEB PARITY: the proof name the CLI report carries is persisted and served.
    expect(captured!.findings[0]!.provedBy).toBe('static-load');
    const rows = (await app.inject({ method: 'GET', url: `/api/projects/${projectId}/vulnerabilities` })).json() as { findingId: string }[];
    const detail = (await app.inject({ method: 'GET', url: `/api/findings/${rows[0]!.findingId}` })).json();
    expect(detail.provedBy).toBe('static-load');
  });
});
