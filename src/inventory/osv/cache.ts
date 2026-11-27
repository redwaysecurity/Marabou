import type { Vulnerability } from '../../core/index.js';

/**
 * A local cache for OSV lookups, so a scan doesn't re-query api.osv.dev for
 * coordinates/advisories it has seen recently. Two levels mirror the OSV API:
 *  - `queries`: `name@version` → the advisory ids that apply (`querybatch`).
 *  - `vulns`: advisory id → distilled details (`GET /v1/vulns/{id}`), shared
 *    across every coordinate that references it.
 *
 * Each entry carries `fetchedAt`; the {@link OsvClient} applies a lazy TTL — a
 * stale entry is revalidated against the network on next use. Batch get/put keep
 * it to one round-trip per level. An injectable seam so it can be backed by the
 * server's Postgres (the shipped impl) or a fake in tests; when absent the client
 * is network-only (the CLI default).
 */
export interface OsvCache {
  /** Cached query results for the given `name@version` coords (misses omitted). */
  getQueries(coords: string[]): Promise<Map<string, CachedQuery>>;
  /** Upsert query results (write-through), stamping `fetchedAt = now`. */
  putQueries(entries: { coord: string; osvIds: string[] }[]): Promise<void>;
  /** Cached advisory details for the given ids (misses omitted). */
  getVulns(ids: string[]): Promise<Map<string, CachedVuln>>;
  /** Upsert advisory details (write-through), stamping `fetchedAt = now`. */
  putVulns(entries: { osvId: string; data: Vulnerability }[]): Promise<void>;
}

export interface CachedQuery {
  osvIds: string[];
  fetchedAt: Date;
}

export interface CachedVuln {
  data: Vulnerability;
  fetchedAt: Date;
}
