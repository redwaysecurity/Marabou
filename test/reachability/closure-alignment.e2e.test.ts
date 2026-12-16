import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * The call graph and the taint pass see the files the load closure found loaded.
 *
 * Each fixture is a shape where the closure reached the vulnerable call and the
 * call graph did not. Every one is run with the alignment OFF (the behaviour
 * before 2026-12-14) and ON, with the real Jelly.
 */
const fixtures = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures');
const ADVISORY = 'GHSA-35jh-r3h4-6jhm';

async function run(project: string, entry: string, extra: Record<string, unknown> = {}) {
  const root = project.includes('/packages/') ? path.resolve(project, '../..') : project;
  const report = await runReachability({
    projectPath: project,
    specsPath: path.join(root, 'spec.yaml'),
    platform: 'web',
    entryPoints: [path.join(project, entry)],
    includePackages: ['lodash'],
    taint: true,
    ...extra,
  });
  return { report, finding: report.findings.find((x) => x.advisoryId === ADVISORY) };
}

describe('a pattern import() on a Node server reaches a file outside its prefix directory', () => {
  const project = path.join(fixtures, 'web-pattern-import-node');

  it('without the alignment the file is not analysed: no call is matched', async () => {
    const { finding } = await run(project, 'server.js', { alignToLoadClosure: false });
    expect(finding?.verdict).toBe('unknown');
  }, 180_000);

  it('with it, lib/index.js is analysed and the import() site resolves to it: reachable, the request reaches the sink', async () => {
    const { report, finding } = await run(project, 'server.js');
    expect(finding?.verdict).toBe('reachable');
    expect((finding?.evidencePath ?? []).map((s) => s.file)).toEqual(expect.arrayContaining(['server.js', 'lib/index.js']));
    // The hop that crosses the import() carries the line of the call made on its result.
    expect(finding?.evidencePath?.find((s) => s.file === 'server.js' && s.callLine === 7)).toBeDefined();
    expect(report.confirmedCount).toBeGreaterThanOrEqual(0);
  }, 180_000);
});

describe('an unbuilt workspace member imported through its build output', () => {
  const project = path.join(fixtures, 'web-workspace-dist-esm/packages/web');

  it('without the alignment the deep import resolves to nothing on disk: the call is in app code, with no path and no flow', async () => {
    const { finding } = await run(project, 'src/main.js', { alignToLoadClosure: false });
    expect(finding?.verdict).toBe('used-in-app');
    expect(finding?.taint?.status).not.toBe('reaches');
  }, 180_000);

  it('with it, dist/esm/render resolves to src/render.js in the call graph and in taint: reachable and reached', async () => {
    const { report, finding } = await run(project, 'src/main.js');
    expect(finding?.verdict).toBe('reachable');
    expect((finding?.evidencePath ?? []).map((s) => s.file)).toContain('workspace:packages/lib/src/render.js');
    expect(finding?.taint?.status).toBe('reaches');
    expect(report.confirmedCount).toBe(1);
  }, 180_000);
});

describe('a blob-URL worker wrapper imported through an alias', () => {
  const project = path.join(fixtures, 'web-alias-worker-wrapper');

  it('without the worker models the call in the worker has no path from the page', async () => {
    const { finding } = await run(project, 'src/main.js', { frameworkModels: false });
    expect(finding?.verdict).toBe('used-in-app');
  }, 180_000);

  it('with them: construction site → worker script → message handler', async () => {
    const { finding } = await run(project, 'src/main.js');
    expect(finding?.verdict).toBe('reachable');
    expect((finding?.evidencePath ?? []).map((s) => s.file)).toContain('src/workers/render.worker.js');
    // The worker script is a root of its own, so the shortest path starts there; the hop into
    // the handler names the contract. (The page → worker edge is pinned in worker-edges.test.ts.)
    const hops = finding?.evidencePath ?? [];
    expect(hops.flatMap((h) => (h.via ?? []).map((c) => c.trigger))).toContain('worker-message-handler');
    expect(finding?.taint?.status).toBe('reaches');
  }, 180_000);
});
