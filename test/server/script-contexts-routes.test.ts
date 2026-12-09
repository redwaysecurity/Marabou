import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { FastifyInstance } from 'fastify';
import { createServer } from '../../src/server/index.js';
import type { ReachabilityReport } from '../../src/reachability/index.js';
import { analysisContextRows, contextVerdictCounts, isScriptOnlyExposure } from '../../src/server/script-contexts.js';
import { FakeRepo } from './fake-repo.js';

/**
 * The script-contexts views (Part 4, 2026-12-07): a "script-only exposure"
 * filter on the vulnerability list and the per-analysis contexts table. Both are
 * views — the default list stays app-runtime.
 */
const ctx = (context: string, verdict: string) => ({ context, command: 'node x', kind: 'node-script' as const, verdict, reason: 'r' });

describe('script-context helpers', () => {
  it('a script-only exposure is not-reachable at runtime AND loaded by a script', () => {
    expect(isScriptOnlyExposure({ verdict: 'not-reachable', scriptExposure: ['script:build'] })).toBe(true);
    expect(isScriptOnlyExposure({ verdict: 'not-reachable', scriptExposure: [] })).toBe(false);
    expect(isScriptOnlyExposure({ verdict: 'reachable', scriptExposure: ['script:build'] })).toBe(false);
    expect(isScriptOnlyExposure({ verdict: 'unknown', scriptExposure: ['script:build'] })).toBe(false);
  });

  it('counts verdicts per context, including a phase-B reachable, and gives zeros to a context no finding mentions', () => {
    const lists = [[ctx('script:a', 'unknown'), ctx('script:b', 'not-reachable')], [ctx('script:a', 'reachable')], null];
    expect(contextVerdictCounts(lists as never)).toEqual({
      a: { reachable: 1, unknown: 1, notReachable: 0 },
      b: { reachable: 0, unknown: 0, notReachable: 1 },
    });
    const rows = analysisContextRows([{ name: 'a', command: 'x', kind: 'node-script' }, { name: 'c', command: 'y', kind: 'opaque' }], lists as never);
    expect(rows.map((r) => [r.name, r.counts.unknown, r.counts.reachable])).toEqual([['a', 1, 1], ['c', 0, 0]]);
    expect(analysisContextRows(null, [])).toEqual([]);
  });
});

describe('script-context routes', () => {
  let app: FastifyInstance;
  let projectId: string;
  let analysisId: string;
  const repo = new FakeRepo();

  beforeAll(async () => {
    app = createServer({ concurrency: 1, logger: false, serveWeb: false }, { repo });
    const p = await repo.upsertProject('demo', '/tmp/demo');
    projectId = p.id;
    analysisId = await repo.createAnalysis(projectId, 'postcss');
    await repo.completeAnalysis(analysisId, {
      scopeMode: 'include-packages',
      analysisReduced: false,
      jelly: {},
      contexts: [{ name: 'build:css', command: 'node scripts/build-css.mjs', kind: 'node-script', serverLike: undefined }],
      findings: [
        { package: 'postcss', advisoryId: 'SCRIPT-ONLY', verdict: 'not-reachable', reason: 'dev-only', aliases: [], contexts: [ctx('script:build:css', 'unknown')] },
        { package: 'postcss', advisoryId: 'PROVEN-EVERYWHERE', verdict: 'not-reachable', reason: 'dev-only', aliases: [] },
        { package: 'next', advisoryId: 'NEXT-OFF', verdict: 'unknown', reason: 'r', aliases: [], exposure: { outcome: 'not-exposed', features: [], reason: 'off' } },
        { package: 'next', advisoryId: 'NEXT-ON', verdict: 'unknown', reason: 'r', aliases: [], exposure: { outcome: 'exposed', features: [], reason: 'on' } },
        { package: 'lodash', advisoryId: 'RUNTIME', verdict: 'reachable', reason: 'r', aliases: [] },
        { package: 'lodash', advisoryId: 'STORED', verdict: 'reachable', reason: 'r', aliases: [], taint: { status: 'reaches', trust: 'stored', sources: [], reason: 'x' } },
        { package: 'lodash', advisoryId: 'MIXED', verdict: 'reachable', reason: 'r', aliases: [], taint: { status: 'reaches', sources: [], reason: 'x', reviewSinks: [{ file: 'a.js', line: 9, label: 's', path: [] }] } },
      ],
    } as unknown as ReachabilityReport);
  });
  afterAll(async () => {
    await app.close();
  });

  it('not-exposed findings: returned as before by default; ?notExposed=only|hide filters, ?sort=exposure lists them last', async () => {
    const get = async (q: string) => (await app.inject({ method: 'GET', url: `/api/projects/${projectId}/vulnerabilities${q}` }));
    const idsOf = (r: { json(): { advisoryId: string }[] }) => r.json().map((x) => x.advisoryId);
    const all = idsOf(await get(''));
    expect(all).toHaveLength(7);
    expect(idsOf(await get('?notExposed=all'))).toEqual(all);
    expect(idsOf(await get('?notExposed=only'))).toEqual(['NEXT-OFF']);
    expect(idsOf(await get('?notExposed=hide'))).toEqual(all.filter((x) => x !== 'NEXT-OFF'));
    const sorted = idsOf(await get('?sort=exposure'));
    expect(sorted).toEqual([...all.filter((x) => x !== 'NEXT-OFF'), 'NEXT-OFF']);
    expect((await get('?notExposed=maybe')).statusCode).toBe(400);
    expect((await get('?sort=package')).statusCode).toBe(400);
  });

  it('GET /vulnerabilities?review=1 returns only the stored-tier review level, which is never confirmed', async () => {
    const only = await app.inject({ method: 'GET', url: `/api/projects/${projectId}/vulnerabilities?review=1` });
    expect(only.json().map((r: { advisoryId: string; confirmed: boolean; review: boolean; reviewSinks: number }) => [r.advisoryId, r.confirmed, r.review, r.reviewSinks]).sort()).toEqual([['MIXED', true, false, 1], ['STORED', false, true, 0]]);
  });

  it('GET /vulnerabilities returns everything by default and only script-only exposures with ?scriptOnly=1', async () => {
    const all = await app.inject({ method: 'GET', url: `/api/projects/${projectId}/vulnerabilities` });
    expect(all.json().map((r: { advisoryId: string }) => r.advisoryId).sort()).toEqual(['MIXED', 'NEXT-OFF', 'NEXT-ON', 'PROVEN-EVERYWHERE', 'RUNTIME', 'SCRIPT-ONLY', 'STORED']);
    const only = await app.inject({ method: 'GET', url: `/api/projects/${projectId}/vulnerabilities?scriptOnly=1` });
    expect(only.statusCode).toBe(200);
    expect(only.json().map((r: { advisoryId: string; scriptExposure: string[] }) => [r.advisoryId, r.scriptExposure])).toEqual([
      ['SCRIPT-ONLY', ['script:build:css']],
    ]);
  });

  it('GET /api/analyses/:id/contexts returns the contexts with counts, and 404 for an unknown analysis', async () => {
    const res = await app.inject({ method: 'GET', url: `/api/analyses/${analysisId}/contexts` });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toMatchObject({
      analysisId,
      package: 'postcss',
      contexts: [{ name: 'build:css', kind: 'node-script', counts: { reachable: 0, unknown: 1, notReachable: 0 } }],
    });
    expect((await app.inject({ method: 'GET', url: '/api/analyses/nope/contexts' })).statusCode).toBe(404);
  });
});
