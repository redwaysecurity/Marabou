import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { promises as fs } from 'node:fs';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { FastifyInstance } from 'fastify';
import { coordKey, type OsvClient } from '../../src/inventory/index.js';
import type { ReachabilityReport, VulnerableFunctionSpec } from '../../src/reachability/index.js';
import { createServer } from '../../src/server/index.js';
import { seedGlobalSpecs } from '../../src/server/seed-global-specs.js';
import type { ForkRunner } from '../../src/reachability/per-package/fork-runner.js';
import { FakeRepo } from './fake-repo.js';

/**
 * Disabling a GLOBAL library spec: it stays listed at /specs, but deep analysis
 * must not use it and the overview's spec picker must not offer it. Project
 * specs are a separate store and are unaffected.
 */
const fixture = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures/rn-vulnerable-app');

const fakeOsv = {
  findVulnerabilities: async () =>
    new Map([
      [
        coordKey({ name: 'lodash', version: '4.17.15' }),
        [{ osvId: 'GHSA-35jh-r3h4-6jhm', aliases: ['CVE-2021-23337'], summary: 'lodash', affectedRanges: [], references: [] }],
      ],
    ]),
} as unknown as OsvClient;

let lastSpecs: string[] | undefined;
const fakeForkRunner: ForkRunner = async (params) => {
  lastSpecs = params.specs.map((s) => s.advisoryId);
  return { findings: [], jelly: {}, scopeMode: 'include-packages', analysisReduced: true } as unknown as ReachabilityReport;
};

const spec = (advisoryId: string, pattern = 'call <lodash>.template'): VulnerableFunctionSpec => ({
  advisoryId,
  aliases: [],
  package: 'lodash',
  versionRange: '<9',
  apiPattern: pattern,
});

describe('global spec enable/disable (repo)', () => {
  it('getEffectiveSpecs drops a disabled global spec; listGlobalSpecs keeps it', async () => {
    const repo = new FakeRepo();
    const project = await repo.upsertProject('app', '/app');
    await repo.upsertGlobalSpecs([spec('GHSA-1'), spec('GHSA-2')], 'uploaded');
    const g1 = (await repo.listGlobalSpecs()).find((s) => s.advisoryId === 'GHSA-1')!;
    expect(g1.enabled).toBe(true);

    expect(await repo.setGlobalSpecEnabled(g1.id, false)).toBe(true);
    expect((await repo.listGlobalSpecs()).map((s) => [s.advisoryId, s.enabled])).toEqual(
      expect.arrayContaining([['GHSA-1', false], ['GHSA-2', true]]),
    );
    expect((await repo.getEffectiveSpecs(project.id)).map((s) => s.advisoryId)).toEqual(['GHSA-2']);

    // A project spec of the same key is a different store: it still applies.
    await repo.upsertSpecs(project.id, [spec('GHSA-1', 'PROJECT')], 'uploaded');
    const effective = await repo.getEffectiveSpecs(project.id);
    expect(effective.find((s) => s.advisoryId === 'GHSA-1')?.apiPattern).toBe('PROJECT');

    expect(await repo.setGlobalSpecEnabled('missing', true)).toBe(false);
  });

  it('re-uploading a disabled spec keeps it disabled', async () => {
    const repo = new FakeRepo();
    await repo.upsertGlobalSpecs([spec('GHSA-1')], 'uploaded');
    const [g] = await repo.listGlobalSpecs();
    await repo.setGlobalSpecEnabled(g!.id, false);
    await repo.upsertGlobalSpecs([spec('GHSA-1', 'call <lodash>.merge')], 'uploaded');
    expect((await repo.listGlobalSpecs())[0]!.enabled).toBe(false);
    expect(await repo.getGlobalSpecs()).toEqual([]);
  });

  it('seeding is a no-op when every spec is disabled (the library is not empty)', async () => {
    const repo = new FakeRepo();
    await repo.upsertGlobalSpecs([spec('GHSA-1')], 'uploaded');
    const [g] = await repo.listGlobalSpecs();
    await repo.setGlobalSpecEnabled(g!.id, false);
    expect(await seedGlobalSpecs(repo)).toBe(0);
    expect(await repo.listGlobalSpecs()).toHaveLength(1);
  });
});

describe('global spec enable/disable (routes)', () => {
  let app: FastifyInstance;
  let projectId: string;
  const lodashRow = async () =>
    (
      (await app.inject({ method: 'GET', url: '/api/specs' })).json() as Array<{
        id: string;
        advisoryId: string;
        enabled: boolean;
      }>
    ).find((s) => s.advisoryId === 'GHSA-35jh-r3h4-6jhm')!;
  const lodashCandidate = async () =>
    (await app.inject({ method: 'GET', url: `/api/projects/${projectId}/overview` }))
      .json()
      .candidates.find((c: { package: string }) => c.package === 'lodash') as {
      specs: Array<{ advisoryId: string }>;
      analyzable: boolean;
    };

  beforeAll(async () => {
    app = createServer(
      { concurrency: 1, logger: false, serveWeb: false },
      { osvClient: fakeOsv, forkRunner: fakeForkRunner, repo: new FakeRepo() },
    );
    projectId = (await app.inject({ method: 'POST', url: '/api/projects', payload: { path: fixture } })).json().id;
    await app.inject({ method: 'POST', url: '/api/inventory', payload: { projectId } });
    const content = await fs.readFile(path.join(fixture, 'specs.yaml'), 'utf8');
    await app.inject({ method: 'POST', url: '/api/specs/upload', payload: { content } });
  });
  afterAll(async () => {
    await app.close();
  });

  it('PATCH validates the body and the id', async () => {
    const row = await lodashRow();
    expect(row.enabled).toBe(true);
    const bad = await app.inject({ method: 'PATCH', url: `/api/specs/${row.id}`, payload: { enabled: 'no' } });
    expect(bad.statusCode).toBe(400);
    const missing = await app.inject({ method: 'PATCH', url: '/api/specs/nope', payload: { enabled: false } });
    expect(missing.statusCode).toBe(404);
  });

  it('a disabled spec leaves the picker and deep analysis; re-enabling restores it', async () => {
    const all = (await app.inject({ method: 'GET', url: '/api/specs' })).json() as Array<{ id: string; advisoryId: string }>;
    expect((await lodashCandidate()).specs.map((s) => s.advisoryId)).toContain('GHSA-35jh-r3h4-6jhm');

    const row = await lodashRow();
    const off = await app.inject({ method: 'PATCH', url: `/api/specs/${row.id}`, payload: { enabled: false } });
    expect(off.statusCode).toBe(204);
    expect((await lodashRow()).enabled).toBe(false);
    // Still listed in the library.
    expect((await app.inject({ method: 'GET', url: '/api/specs' })).json()).toHaveLength(all.length);

    expect((await lodashCandidate()).specs.map((s) => s.advisoryId)).not.toContain('GHSA-35jh-r3h4-6jhm');

    // Picking it explicitly is refused — nothing left to run under that id.
    const picked = await app.inject({
      method: 'POST',
      url: '/api/analyze',
      payload: { projectId, package: 'lodash', advisoryIds: ['GHSA-35jh-r3h4-6jhm'] },
    });
    expect(picked.statusCode).toBe(422);

    // Automatic detection runs the remaining specs, without the disabled one.
    lastSpecs = undefined;
    const auto = await app.inject({ method: 'POST', url: '/api/analyze', payload: { projectId, package: 'lodash' } });
    expect(auto.statusCode).toBe(202);
    await new Promise((r) => setImmediate(r));
    expect(lastSpecs).toBeDefined();
    expect(lastSpecs).not.toContain('GHSA-35jh-r3h4-6jhm');

    // Disabling every lodash spec makes the package non-analyzable.
    for (const s of all) await app.inject({ method: 'PATCH', url: `/api/specs/${s.id}`, payload: { enabled: false } });
    const none = await lodashCandidate();
    expect(none.specs).toEqual([]);
    expect(none.analyzable).toBe(false);
    const refused = await app.inject({ method: 'POST', url: '/api/analyze', payload: { projectId, package: 'lodash' } });
    expect(refused.statusCode).toBe(422);

    for (const s of all) await app.inject({ method: 'PATCH', url: `/api/specs/${s.id}`, payload: { enabled: true } });
    expect((await lodashCandidate()).specs.map((s) => s.advisoryId)).toContain('GHSA-35jh-r3h4-6jhm');
  });
});
