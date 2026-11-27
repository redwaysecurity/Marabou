import { inArray, sql } from 'drizzle-orm';
import type { Vulnerability } from '../core/index.js';
import type { CachedQuery, CachedVuln, OsvCache } from '../inventory/index.js';
import type { Database } from './db/index.js';
import { osvQueries, osvVulns } from './db/schema.js';

/**
 * Postgres-backed {@link OsvCache}: the local mirror of OSV lookups so repeated
 * scans don't re-query api.osv.dev. Reads are batched (one `WHERE … IN (…)` per
 * level); writes upsert with `fetchedAt = now` so the client's lazy TTL can tell
 * fresh rows from stale ones.
 */
export class DrizzleOsvCache implements OsvCache {
  constructor(private readonly db: Database) {}

  async getQueries(coords: string[]): Promise<Map<string, CachedQuery>> {
    const out = new Map<string, CachedQuery>();
    if (coords.length === 0) return out;
    const rows = await this.db.select().from(osvQueries).where(inArray(osvQueries.coord, coords));
    for (const r of rows) out.set(r.coord, { osvIds: r.osvIds as string[], fetchedAt: r.fetchedAt });
    return out;
  }

  async putQueries(entries: { coord: string; osvIds: string[] }[]): Promise<void> {
    if (entries.length === 0) return;
    const now = new Date();
    await this.db
      .insert(osvQueries)
      .values(entries.map((e) => ({ coord: e.coord, osvIds: e.osvIds, fetchedAt: now })))
      .onConflictDoUpdate({
        target: osvQueries.coord,
        set: { osvIds: sql`excluded.osv_ids`, fetchedAt: now },
      });
  }

  async getVulns(ids: string[]): Promise<Map<string, CachedVuln>> {
    const out = new Map<string, CachedVuln>();
    if (ids.length === 0) return out;
    const rows = await this.db.select().from(osvVulns).where(inArray(osvVulns.osvId, ids));
    for (const r of rows) out.set(r.osvId, { data: r.data as Vulnerability, fetchedAt: r.fetchedAt });
    return out;
  }

  async putVulns(entries: { osvId: string; data: Vulnerability }[]): Promise<void> {
    if (entries.length === 0) return;
    const now = new Date();
    await this.db
      .insert(osvVulns)
      .values(entries.map((e) => ({ osvId: e.osvId, data: e.data, fetchedAt: now })))
      .onConflictDoUpdate({
        target: osvVulns.osvId,
        set: { data: sql`excluded.data`, fetchedAt: now },
      });
  }
}
