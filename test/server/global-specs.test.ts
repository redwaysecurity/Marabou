import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import type { VulnerableFunctionSpec } from '../../src/reachability/index.js';
import { loadSpecsFromPath } from '../../src/reachability/spec/loader.js';
import { createServer } from '../../src/server/index.js';
import { seedGlobalSpecs } from '../../src/server/seed-global-specs.js';
import { FakeRepo } from './fake-repo.js';

const spec = (pkg: string, advisoryId: string, pattern: string): VulnerableFunctionSpec => ({
  advisoryId,
  aliases: [],
  package: pkg,
  versionRange: '<9',
  apiPattern: pattern,
});

describe('global spec library (repo)', () => {
  it('CRUDs global specs and dedupes by (package, advisoryId)', async () => {
    const repo = new FakeRepo();
    await repo.upsertGlobalSpecs([spec('lodash', 'GHSA-1', 'call <lodash>.template')], 'uploaded');
    await repo.upsertGlobalSpecs([spec('axios', 'GHSA-2', 'call <axios>.get')], 'uploaded');
    // Re-upsert same key updates, not duplicates.
    await repo.upsertGlobalSpecs([spec('lodash', 'GHSA-1', 'call <lodash>.merge')], 'edited');

    const list = await repo.listGlobalSpecs();
    expect(list).toHaveLength(2);
    const lodash = list.find((s) => s.advisoryId === 'GHSA-1')!;
    expect(lodash.spec.apiPattern).toBe('call <lodash>.merge');

    await repo.deleteGlobalSpec(lodash.id);
    expect(await repo.listGlobalSpecs()).toHaveLength(1);
    expect(await repo.deleteAllGlobalSpecs()).toBe(1);
    expect(await repo.getGlobalSpecs()).toEqual([]);
  });

  it('getEffectiveSpecs overlays project specs on the global library (project wins)', async () => {
    const repo = new FakeRepo();
    const project = await repo.upsertProject('app', '/app');
    await repo.upsertGlobalSpecs(
      [spec('lodash', 'GHSA-1', 'GLOBAL'), spec('axios', 'GHSA-2', 'call <axios>.get')],
      'uploaded',
    );
    // A project spec of the SAME (package, advisory) overrides the global one.
    await repo.upsertSpecs(project.id, [spec('lodash', 'GHSA-1', 'PROJECT')], 'uploaded');

    const effective = await repo.getEffectiveSpecs(project.id);
    const byAdvisory = new Map(effective.map((s) => [s.advisoryId, s.apiPattern]));
    expect(byAdvisory.get('GHSA-1')).toBe('PROJECT'); // project overrides global
    expect(byAdvisory.get('GHSA-2')).toBe('call <axios>.get'); // global-only survives
    expect(effective).toHaveLength(2);
  });
});

describe('seedGlobalSpecs', () => {
  it('seeds the bundled curated specs when empty, and is a no-op when populated', async () => {
    const repo = new FakeRepo();
    const n = await seedGlobalSpecs(repo);
    expect(n).toBeGreaterThan(0);
    const list = await repo.listGlobalSpecs();
    // The curated CVE specs shipped under examples/ (form-data among them).
    expect(list.some((s) => s.package === 'form-data')).toBe(true);
    expect(list.some((s) => s.package === 'tar')).toBe(true);
    // Advisories with no CVE id ship as GHSA-*.yaml and must be seeded too.
    expect(list.some((s) => s.advisoryId === 'GHSA-5c6j-r48x-rmvq')).toBe(true);
    // The seeded library equals what the CLI loads from the same directory.
    const cli = await loadSpecsFromPath(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../examples'));
    expect(new Set(list.map((s) => `${s.package}::${s.advisoryId}`))).toEqual(
      new Set(cli.map((s) => `${s.package}::${s.advisoryId}`)),
    );

    // Second call is a no-op (library already populated).
    expect(await seedGlobalSpecs(repo)).toBe(0);
    expect(await repo.listGlobalSpecs()).toHaveLength(list.length);
  });
});

describe('global spec routes', () => {
  it('POST /api/specs/upload imports, GET /api/specs lists, DELETE clears', async () => {
    const app = createServer(
      { concurrency: 1, logger: false, serveWeb: false },
      { repo: new FakeRepo() },
    );
    try {
      const content = [
        '- advisoryId: GHSA-up',
        '  aliases: [CVE-up]',
        '  package: lodash',
        '  versionRange: "<4.17.21"',
        '  apiPattern: "call <lodash>.template"',
      ].join('\n');

      const up = await app.inject({ method: 'POST', url: '/api/specs/upload', payload: { content } });
      expect(up.statusCode).toBe(201);
      expect(up.json()).toEqual({ imported: 1 });

      const list = await app.inject({ method: 'GET', url: '/api/specs' });
      expect(list.statusCode).toBe(200);
      const rows = list.json() as Array<{ package: string; advisoryId: string }>;
      expect(rows).toHaveLength(1);
      expect(rows[0]).toMatchObject({ package: 'lodash', advisoryId: 'GHSA-up' });

      const del = await app.inject({ method: 'DELETE', url: '/api/specs' });
      expect(del.json()).toEqual({ deleted: 1 });
      expect((await app.inject({ method: 'GET', url: '/api/specs' })).json()).toEqual([]);
    } finally {
      await app.close();
    }
  });

  it('rejects an empty upload with 400', async () => {
    const app = createServer({ concurrency: 1, logger: false, serveWeb: false }, { repo: new FakeRepo() });
    try {
      const res = await app.inject({ method: 'POST', url: '/api/specs/upload', payload: { content: '' } });
      expect(res.statusCode).toBe(400);
    } finally {
      await app.close();
    }
  });
});
