import { describe, expect, it } from 'vitest';
import type { InventoryReport } from '../../src/core/index.js';
import { FakeRepo } from './fake-repo.js';

const inventory = { lockfileType: 'npm', dependencyCount: 1, vulnerableCount: 1 } as InventoryReport;

/**
 * Scan deletion at the repo boundary the ROUTES use. The real-SQL behaviour
 * (FK ON DELETE SET NULL, so a bare scan delete would orphan findings) is pinned
 * separately in `drizzle-repo.test.ts` — FakeRepo cannot model a foreign key.
 */
describe('deleteScan', () => {
  it('removes only the target scan and reports what went with it', async () => {
    const repo = new FakeRepo();
    const p = await repo.upsertProject('app', '/app');
    const a = await repo.saveScan(p.id, inventory);
    const b = await repo.saveScan(p.id, inventory);

    expect(await repo.deleteScan(p.id, a)).toEqual({ analyses: 0, findings: 0, logNames: [] });
    expect((await repo.listScans(p.id)).map((s) => s.id)).toEqual([b]);
  });

  it('previews without deleting', async () => {
    const repo = new FakeRepo();
    const p = await repo.upsertProject('app', '/app');
    const a = await repo.saveScan(p.id, inventory);

    expect(await repo.previewScanDeletion(p.id, a)).toEqual({ analyses: 0, findings: 0 });
    expect(await repo.listScans(p.id)).toHaveLength(1);
  });

  it('treats a scan of another project as not found', async () => {
    const repo = new FakeRepo();
    const a = await repo.upsertProject('a', '/a');
    const b = await repo.upsertProject('b', '/b');
    const scanOfB = await repo.saveScan(b.id, inventory);

    expect(await repo.deleteScan(a.id, scanOfB)).toBeUndefined();
    expect(await repo.listScans(b.id)).toHaveLength(1);
  });

  it('returns undefined for an unknown scan', async () => {
    const repo = new FakeRepo();
    const p = await repo.upsertProject('app', '/app');
    expect(await repo.deleteScan(p.id, 'nope')).toBeUndefined();
  });
});
