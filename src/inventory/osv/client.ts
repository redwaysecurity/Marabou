import { request } from 'undici';
import {
  OsvError,
  type AffectedRange,
  type Vulnerability,
} from '../../core/index.js';
import { severityFromOsv } from './severity.js';
import type { OsvCache } from './cache.js';

const OSV_BASE = 'https://api.osv.dev';
/** OSV querybatch accepts many queries; chunk to stay well within limits. */
const BATCH_SIZE = 100;
/** Default lazy-TTL for cached OSV entries (a scan revalidates older ones). */
const DEFAULT_CACHE_TTL_MS = 24 * 60 * 60 * 1000;

/** A minimal {name, version} used to query OSV. */
export interface PackageCoordinate {
  name: string;
  version: string;
}

/** Canonical map key for a coordinate. */
export function coordKey(c: PackageCoordinate): string {
  return `${c.name}@${c.version}`;
}

/**
 * Injectable HTTP seam so the client is unit-testable without network access.
 * The default implementation uses undici (HTTP/2-capable, handles OSV's 32MiB
 * HTTP/1.1 response cap).
 */
export interface OsvHttpClient {
  post<T>(url: string, body: unknown): Promise<T>;
  get<T>(url: string): Promise<T>;
}

class UndiciOsvHttpClient implements OsvHttpClient {
  async post<T>(url: string, body: unknown): Promise<T> {
    const res = await request(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (res.statusCode < 200 || res.statusCode >= 300) {
      const text = await res.body.text();
      throw new OsvError(
        `OSV POST ${url} returned HTTP ${res.statusCode}: ${text.slice(0, 200)}`,
      );
    }
    return (await res.body.json()) as T;
  }

  async get<T>(url: string): Promise<T> {
    const res = await request(url, { method: 'GET' });
    if (res.statusCode < 200 || res.statusCode >= 300) {
      const text = await res.body.text();
      throw new OsvError(
        `OSV GET ${url} returned HTTP ${res.statusCode}: ${text.slice(0, 200)}`,
      );
    }
    return (await res.body.json()) as T;
  }
}

// ---- Raw OSV API shapes (only the fields we consume) ----------------------

interface OsvBatchResponse {
  results: Array<{ vulns?: Array<{ id: string; modified?: string }> }>;
}

interface OsvVulnRecord {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  severity?: Array<{ type?: string; score?: string }>;
  database_specific?: { severity?: string };
  references?: Array<{ type?: string; url?: string }>;
  affected?: Array<{
    package?: { ecosystem?: string; name?: string };
    ranges?: Array<{
      type?: string;
      events?: Array<{ introduced?: string; fixed?: string; last_affected?: string }>;
    }>;
  }>;
}

/**
 * Client for OSV.dev. Strategy:
 *  1. `POST /v1/querybatch` to cheaply discover which packages have vulns and
 *     which OSV ids apply (the batch endpoint returns ids + modified only).
 *  2. `GET /v1/vulns/{id}` once per UNIQUE id to fetch full details, deduped and
 *     cached (many packages share advisories, so this minimizes requests).
 */
export class OsvClient {
  private readonly http: OsvHttpClient;
  private readonly cache: OsvCache | undefined;
  private readonly ttlMs: number;

  constructor(
    http: OsvHttpClient = new UndiciOsvHttpClient(),
    cache?: OsvCache,
    ttlMs: number = DEFAULT_CACHE_TTL_MS,
  ) {
    this.http = http;
    this.cache = cache;
    this.ttlMs = ttlMs;
  }

  /** A cached entry is usable when it was fetched within the TTL window. */
  private fresh(fetchedAt: Date): boolean {
    return Date.now() - fetchedAt.getTime() < this.ttlMs;
  }

  /**
   * Look up vulnerabilities for many coordinates. Returns a map from coordKey
   * to the (possibly empty) list of vulnerabilities. Coordinates with no vulns
   * are present with an empty array.
   *
   * When a cache is configured, coordinates and advisories still fresh in the
   * cache are served WITHOUT hitting the network; only stale/unseen ones are
   * queried against OSV and written back (lazy TTL).
   */
  async findVulnerabilities(
    coords: PackageCoordinate[],
    onProgress?: (current: number, total: number) => void,
  ): Promise<Map<string, Vulnerability[]>> {
    // Level 1 — coord → advisory ids (querybatch), cache-first.
    const idsByCoord = new Map<string, string[]>();
    let toQuery = coords;
    if (this.cache) {
      const cached = await this.cache.getQueries(coords.map(coordKey));
      const stale: PackageCoordinate[] = [];
      for (const coord of coords) {
        const hit = cached.get(coordKey(coord));
        if (hit && this.fresh(hit.fetchedAt)) idsByCoord.set(coordKey(coord), hit.osvIds);
        else stale.push(coord);
      }
      toQuery = stale;
    }
    if (toQuery.length > 0) {
      const fetched = await this.queryBatch(toQuery, onProgress);
      for (const [key, ids] of fetched) idsByCoord.set(key, ids);
      if (this.cache)
        await this.cache.putQueries([...fetched].map(([coord, osvIds]) => ({ coord, osvIds })));
    } else {
      onProgress?.(coords.length, coords.length); // fully served from cache
    }

    // Level 2 — advisory id → details, cache-first (dedup across all coords).
    const uniqueIds = new Set<string>();
    for (const ids of idsByCoord.values()) for (const id of ids) uniqueIds.add(id);
    const vulnById = await this.resolveVulns([...uniqueIds]);

    const out = new Map<string, Vulnerability[]>();
    for (const coord of coords) {
      const key = coordKey(coord);
      const ids = idsByCoord.get(key) ?? [];
      out.set(
        key,
        ids.map((id) => vulnById.get(id)).filter((v): v is Vulnerability => v !== undefined),
      );
    }
    return out;
  }

  /** Resolve advisory details for `ids`, serving fresh cache entries and fetching
   *  (then writing back) only the stale/unseen ones. */
  private async resolveVulns(ids: string[]): Promise<Map<string, Vulnerability>> {
    const out = new Map<string, Vulnerability>();
    let toFetch = ids;
    if (this.cache) {
      const cached = await this.cache.getVulns(ids);
      const stale: string[] = [];
      for (const id of ids) {
        const hit = cached.get(id);
        if (hit && this.fresh(hit.fetchedAt)) out.set(id, hit.data);
        else stale.push(id);
      }
      toFetch = stale;
    }
    // Sequential keeps it gentle on the API; volume is the count of distinct
    // stale advisories, which is small (most are served from cache).
    const fetched: { osvId: string; data: Vulnerability }[] = [];
    for (const id of toFetch) {
      const vuln = await this.getVuln(id);
      out.set(id, vuln);
      fetched.push({ osvId: id, data: vuln });
    }
    if (this.cache && fetched.length > 0) await this.cache.putVulns(fetched);
    return out;
  }

  /** Run querybatch in chunks; returns coordKey -> OSV ids. */
  async queryBatch(
    coords: PackageCoordinate[],
    onProgress?: (current: number, total: number) => void,
  ): Promise<Map<string, string[]>> {
    const result = new Map<string, string[]>();
    for (let i = 0; i < coords.length; i += BATCH_SIZE) {
      const chunk = coords.slice(i, i + BATCH_SIZE);
      const body = {
        queries: chunk.map((c) => ({
          package: { name: c.name, ecosystem: 'npm' },
          version: c.version,
        })),
      };
      let res: OsvBatchResponse;
      try {
        res = await this.http.post<OsvBatchResponse>(
          `${OSV_BASE}/v1/querybatch`,
          body,
        );
      } catch (err) {
        if (err instanceof OsvError) throw err;
        throw new OsvError(
          `OSV querybatch request failed: ${(err as Error).message}`,
          'Check network connectivity to api.osv.dev.',
          { cause: err },
        );
      }
      // Results align positionally with the queries we sent.
      chunk.forEach((coord, idx) => {
        const vulns = res.results[idx]?.vulns ?? [];
        result.set(
          coordKey(coord),
          vulns.map((v) => v.id),
        );
      });
      onProgress?.(Math.min(i + BATCH_SIZE, coords.length), coords.length);
    }
    return result;
  }

  /** Fetch a single vulnerability's full details (uncached). */
  async getVuln(id: string): Promise<Vulnerability> {
    let raw: OsvVulnRecord;
    try {
      raw = await this.http.get<OsvVulnRecord>(
        `${OSV_BASE}/v1/vulns/${encodeURIComponent(id)}`,
      );
    } catch (err) {
      if (err instanceof OsvError) throw err;
      throw new OsvError(
        `OSV vuln lookup failed for ${id}: ${(err as Error).message}`,
        'Check network connectivity to api.osv.dev.',
        { cause: err },
      );
    }
    return toVulnerability(raw);
  }
}

/** Map a raw OSV record to our distilled Vulnerability shape. */
export function toVulnerability(raw: OsvVulnRecord): Vulnerability {
  return {
    osvId: raw.id,
    aliases: raw.aliases ?? [],
    summary: raw.summary ?? raw.details?.split('\n')[0] ?? '',
    ...(raw.details ? { details: raw.details } : {}),
    severity: severityFromOsv(raw),
    affectedRanges: extractNpmRanges(raw),
    references: (raw.references ?? [])
      .filter((r): r is { type?: string; url: string } => typeof r.url === 'string')
      .map((r) => ({ type: r.type ?? 'WEB', url: r.url })),
  };
}

/** Extract semver ranges from all npm-ecosystem affected entries. */
function extractNpmRanges(raw: OsvVulnRecord): AffectedRange[] {
  const out: AffectedRange[] = [];
  for (const affected of raw.affected ?? []) {
    if (affected.package?.ecosystem && affected.package.ecosystem !== 'npm') continue;
    const pkg = affected.package?.name;
    for (const range of affected.ranges ?? []) {
      // OSV events are an ordered list of introduced/fixed/last_affected points.
      // Pair each `introduced` with the next terminator to form a range.
      let current: AffectedRange | null = null;
      const fresh = (): AffectedRange => ({ type: range.type ?? 'SEMVER', package: pkg });
      for (const ev of range.events ?? []) {
        if (ev.introduced !== undefined) {
          if (current) out.push(current);
          current = { ...fresh(), introduced: ev.introduced };
        } else if (ev.fixed !== undefined) {
          if (!current) current = fresh();
          current.fixed = ev.fixed;
          out.push(current);
          current = null;
        } else if (ev.last_affected !== undefined) {
          if (!current) current = fresh();
          current.lastAffected = ev.last_affected;
          out.push(current);
          current = null;
        }
      }
      if (current) out.push(current);
    }
  }
  return out;
}
