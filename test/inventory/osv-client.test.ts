import { describe, expect, it, vi } from 'vitest';
import {
  OsvClient,
  coordKey,
  toVulnerability,
  type OsvHttpClient,
} from '../../src/inventory/osv/client.js';
import { OsvError } from '../../src/core/index.js';

/** A scripted mock of the HTTP seam. */
function mockHttp(handlers: {
  post?: (url: string, body: unknown) => unknown;
  get?: (url: string) => unknown;
}): OsvHttpClient {
  return {
    post: vi.fn(async (url: string, body: unknown) => {
      if (!handlers.post) throw new Error('unexpected POST');
      return handlers.post(url, body) as never;
    }),
    get: vi.fn(async (url: string) => {
      if (!handlers.get) throw new Error('unexpected GET');
      return handlers.get(url) as never;
    }),
  };
}

const LODASH_VULN = {
  id: 'GHSA-35jh-r3h4-6jhm',
  summary: 'Command Injection in lodash',
  aliases: ['CVE-2021-23337'],
  references: [
    { type: 'WEB', url: 'https://github.com/lodash/lodash/issues/1' },
    { type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-35jh-r3h4-6jhm' },
  ],
  affected: [
    {
      package: { ecosystem: 'npm', name: 'lodash' },
      ranges: [
        {
          type: 'SEMVER',
          events: [{ introduced: '0.0.0' }, { fixed: '4.17.21' }],
        },
      ],
    },
  ],
};

describe('OsvClient.queryBatch', () => {
  it('aligns batch results positionally and maps to OSV ids', async () => {
    const http = mockHttp({
      post: () => ({
        results: [
          { vulns: [{ id: 'GHSA-aaa', modified: '2021-01-01T00:00:00Z' }] },
          {}, // no vulns for the second coordinate
        ],
      }),
    });
    const client = new OsvClient(http);
    const ids = await client.queryBatch([
      { name: 'lodash', version: '4.17.20' },
      { name: 'left-pad', version: '1.3.0' },
    ]);
    expect(ids.get('lodash@4.17.20')).toEqual(['GHSA-aaa']);
    expect(ids.get('left-pad@1.3.0')).toEqual([]);
  });
});

describe('OsvClient.findVulnerabilities', () => {
  it('fetches each unique advisory once (dedup) and attaches details', async () => {
    const getSpy = vi.fn((url: string) => {
      expect(url).toContain('GHSA-35jh-r3h4-6jhm');
      return LODASH_VULN;
    });
    const http: OsvHttpClient = {
      post: vi.fn(async () => ({
        // Two different lodash versions, both pointing at the same advisory.
        results: [
          { vulns: [{ id: 'GHSA-35jh-r3h4-6jhm' }] },
          { vulns: [{ id: 'GHSA-35jh-r3h4-6jhm' }] },
        ],
      })) as never,
      get: vi.fn(async (url: string) => getSpy(url)) as never,
    };

    const client = new OsvClient(http);
    const result = await client.findVulnerabilities([
      { name: 'lodash', version: '4.17.19' },
      { name: 'lodash', version: '4.17.20' },
    ]);

    // The advisory is fetched only once despite two coordinates referencing it.
    expect(getSpy).toHaveBeenCalledTimes(1);

    const v = result.get(coordKey({ name: 'lodash', version: '4.17.20' }))!;
    expect(v).toHaveLength(1);
    expect(v[0]!.osvId).toBe('GHSA-35jh-r3h4-6jhm');
    expect(v[0]!.aliases).toContain('CVE-2021-23337');
  });

  it('returns empty arrays for coordinates with no vulnerabilities', async () => {
    const http = mockHttp({ post: () => ({ results: [{}] }) });
    const client = new OsvClient(http);
    const result = await client.findVulnerabilities([{ name: 'safe', version: '1.0.0' }]);
    expect(result.get('safe@1.0.0')).toEqual([]);
  });

  it('wraps transport failures in OsvError', async () => {
    const http = mockHttp({
      post: () => {
        throw new Error('ECONNREFUSED');
      },
    });
    const client = new OsvClient(http);
    await expect(
      client.findVulnerabilities([{ name: 'x', version: '1.0.0' }]),
    ).rejects.toBeInstanceOf(OsvError);
  });
});

describe('toVulnerability', () => {
  it('distills an OSV record into the Vulnerability shape', () => {
    const v = toVulnerability(LODASH_VULN);
    expect(v.osvId).toBe('GHSA-35jh-r3h4-6jhm');
    expect(v.aliases).toEqual(['CVE-2021-23337']);
    expect(v.summary).toMatch(/Command Injection/);
    expect(v.references).toHaveLength(2);
    expect(v.affectedRanges).toEqual([
      { type: 'SEMVER', package: 'lodash', introduced: '0.0.0', fixed: '4.17.21' },
    ]);
  });

  it('ignores non-npm affected entries and handles missing fields', () => {
    const v = toVulnerability({
      id: 'OSV-1',
      affected: [
        {
          package: { ecosystem: 'PyPI', name: 'foo' },
          ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1' }] }],
        },
      ],
    });
    expect(v.summary).toBe('');
    expect(v.aliases).toEqual([]);
    expect(v.affectedRanges).toEqual([]);
  });
});

// --- Local OSV cache (lazy TTL) ---------------------------------------------
import type { OsvCache, CachedQuery, CachedVuln } from '../../src/inventory/osv/cache.js';

class FakeCache implements OsvCache {
  queries = new Map<string, CachedQuery>();
  vulns = new Map<string, CachedVuln>();
  async getQueries(coords: string[]) {
    const m = new Map<string, CachedQuery>();
    for (const c of coords) { const h = this.queries.get(c); if (h) m.set(c, h); }
    return m;
  }
  async putQueries(entries: { coord: string; osvIds: string[] }[]) {
    for (const e of entries) this.queries.set(e.coord, { osvIds: e.osvIds, fetchedAt: new Date() });
  }
  async getVulns(ids: string[]) {
    const m = new Map<string, CachedVuln>();
    for (const id of ids) { const h = this.vulns.get(id); if (h) m.set(id, h); }
    return m;
  }
  async putVulns(entries: { osvId: string; data: any }[]) {
    for (const e of entries) this.vulns.set(e.osvId, { data: e.data, fetchedAt: new Date() });
  }
}

const batchOne = { results: [{ vulns: [{ id: LODASH_VULN.id }] }] };
const coord = { name: 'lodash', version: '4.17.20' };

describe('OsvClient local cache (lazy TTL)', () => {
  it('cold cache: queries OSV once and writes both levels through', async () => {
    const http = mockHttp({ post: () => batchOne, get: () => LODASH_VULN });
    const cache = new FakeCache();
    const client = new OsvClient(http, cache);
    const out = await client.findVulnerabilities([coord]);
    expect(out.get(coordKey(coord))?.[0]?.osvId).toBe(LODASH_VULN.id);
    expect(http.post).toHaveBeenCalledTimes(1);
    expect(http.get).toHaveBeenCalledTimes(1);
    expect(cache.queries.get(coordKey(coord))?.osvIds).toEqual([LODASH_VULN.id]);
    expect(cache.vulns.has(LODASH_VULN.id)).toBe(true);
  });

  it('warm cache (fresh): serves entirely from cache, ZERO network calls', async () => {
    const cache = new FakeCache();
    // Prime it via a cold run.
    await new OsvClient(mockHttp({ post: () => batchOne, get: () => LODASH_VULN }), cache)
      .findVulnerabilities([coord]);
    // A client whose HTTP throws on any call proves nothing hits the network.
    const strictHttp = mockHttp({});
    const out = await new OsvClient(strictHttp, cache).findVulnerabilities([coord]);
    expect(out.get(coordKey(coord))?.[0]?.osvId).toBe(LODASH_VULN.id);
    expect(strictHttp.post).not.toHaveBeenCalled();
    expect(strictHttp.get).not.toHaveBeenCalled();
  });

  it('stale cache (older than TTL): revalidates against OSV', async () => {
    const cache = new FakeCache();
    const old = new Date(Date.now() - 48 * 60 * 60 * 1000); // 48h ago
    cache.queries.set(coordKey(coord), { osvIds: [LODASH_VULN.id], fetchedAt: old });
    cache.vulns.set(LODASH_VULN.id, { data: toVulnerability(LODASH_VULN as any), fetchedAt: old });
    const http = mockHttp({ post: () => batchOne, get: () => LODASH_VULN });
    // 24h TTL → the 48h-old rows are stale.
    const out = await new OsvClient(http, cache, 24 * 60 * 60 * 1000).findVulnerabilities([coord]);
    expect(out.get(coordKey(coord))?.[0]?.osvId).toBe(LODASH_VULN.id);
    expect(http.post).toHaveBeenCalledTimes(1);
    expect(http.get).toHaveBeenCalledTimes(1);
  });

  it('no cache configured: always queries OSV (unchanged CLI behavior)', async () => {
    const http = mockHttp({ post: () => batchOne, get: () => LODASH_VULN });
    await new OsvClient(http).findVulnerabilities([coord]);
    expect(http.post).toHaveBeenCalledTimes(1);
    expect(http.get).toHaveBeenCalledTimes(1);
  });
});
