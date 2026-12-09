import { fileURLToPath } from 'node:url';
import path from 'node:path';
import os from 'node:os';
import { promises as fs } from 'node:fs';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { FastifyInstance } from 'fastify';
import { coordKey, type OsvClient } from '../../src/inventory/index.js';
import type { ReachabilityReport } from '../../src/reachability/index.js';
import { DEFAULT_MAX_INDIRECTIONS } from '../../src/reachability/index.js';
import { createServer } from '../../src/server/index.js';
import type { ForkRunner } from '../../src/reachability/per-package/fork-runner.js';
import { FakeRepo } from './fake-repo.js';

const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/rn-vulnerable-app',
);

// Fake OSV: flag lodash@4.17.15, matching the fixture's lockfile + specs.yaml.
const fakeOsv = {
  findVulnerabilities: async () => {
    const map = new Map();
    map.set(coordKey({ name: 'lodash', version: '4.17.15' }), [
      { osvId: 'GHSA-fixture', aliases: ['CVE-fixture'], summary: 'lodash issue', affectedRanges: [], references: [] },
    ]);
    return map;
  },
} as unknown as OsvClient;

const fakeReport: ReachabilityReport = {
  project: fixture,
  generatedAt: '2026-01-01T00:00:00Z',
  entryPoints: ['index.js'],
  scopeMode: 'include-packages',
  analysisReduced: true,
  includedPackages: ['lodash'],
  jelly: { analysisErrors: 0, analysisWarnings: 0, reachablePackages: 1, reachableUnresolvedCalls: 0, truncated: false, approx: false },
  specCount: 3,
  applicableSpecCount: 3,
  summary: { reachable: 1, 'used-in-app': 0, unknown: 0, 'not-reachable': 0 },
  findings: [
    {
      advisoryId: 'GHSA-35jh-r3h4-6jhm',
      package: 'lodash',
      verdict: 'reachable',
      reason: 'reachable from entry',
      targets: [],
      aliases: ['CVE-2021-23337'],
      versionRange: '<4.17.21',
      vulnerableSymbol: '_.template',
      installedVersions: ['4.17.15'],
    },
  ],
};

let lastRunnerParams:
  | {
      networkSources?: boolean;
      taintScope?: string;
      approxTimeoutSec?: number;
      approxModuleTimeoutSec?: number;
      maxIndirections?: number;
    }
  | undefined;
const fakeForkRunner: ForkRunner = async (params, onProgress) => {
  lastRunnerParams = params;
  onProgress.phase('Running Jelly');
  onProgress.progress(1, 1);
  return fakeReport;
};

let app: FastifyInstance;
let projectId: string;

beforeAll(async () => {
  app = createServer(
    { concurrency: 1, logger: false, serveWeb: false },
    { osvClient: fakeOsv, forkRunner: fakeForkRunner, repo: new FakeRepo() },
  );
});
afterAll(async () => {
  await app.close();
});

describe('platform routes', () => {
  it('POST /api/projects creates a project', async () => {
    const res = await app.inject({ method: 'POST', url: '/api/projects', payload: { path: fixture } });
    expect(res.statusCode).toBe(201);
    projectId = res.json().id;
    expect(typeof projectId).toBe('string');
  });

  it('POST /api/inventory returns the report for a project', async () => {
    const res = await app.inject({ method: 'POST', url: '/api/inventory', payload: { projectId } });
    expect(res.statusCode).toBe(200);
    const lodash = res.json().dependencies.find((d: { name: string }) => d.name === 'lodash');
    expect(lodash.vulnerabilities[0].osvId).toBe('GHSA-fixture');
  });

  it('POST /api/inventory 404s for an unknown project', async () => {
    const res = await app.inject({ method: 'POST', url: '/api/inventory', payload: { projectId: 'nope' } });
    expect(res.statusCode).toBe(404);
  });

  it('uploads project specs (YAML) and lists them', async () => {
    const content = await fs.readFile(path.join(fixture, 'specs.yaml'), 'utf8');
    const up = await app.inject({ method: 'POST', url: `/api/projects/${projectId}/specs/upload`, payload: { content } });
    expect(up.statusCode).toBe(201);
    expect(up.json().imported).toBeGreaterThan(0);

    const list = await app.inject({ method: 'GET', url: `/api/projects/${projectId}/specs` });
    expect(list.json().some((s: { package: string }) => s.package === 'lodash')).toBe(true);
  });

  it('rejects an invalid spec upload with a clear error', async () => {
    const res = await app.inject({
      method: 'POST',
      url: `/api/projects/${projectId}/specs/upload`,
      payload: { content: 'not: [a, valid, spec, file]' },
    });
    expect(res.statusCode).toBe(422);
  });

  it('GET overview reads the persisted scan + lists lodash as analyzable (read-only)', async () => {
    const res = await app.inject({ method: 'GET', url: `/api/projects/${projectId}/overview` });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.scan.vulnerableCount).toBeGreaterThan(0);
    const lodash = body.candidates.find((c: { package: string }) => c.package === 'lodash');
    expect(lodash.analyzable).toBe(true);
    expect(lodash.precision).toBe('function'); // uploaded specs.yaml pinpoints lodash
  });

  it('generates package-level specs from the scan', async () => {
    const gen = await app.inject({ method: 'POST', url: `/api/projects/${projectId}/specs/generate` });
    expect(gen.statusCode).toBe(200);
    expect(gen.json().generated).toBeGreaterThan(0);
  });

  it('deletes a spec', async () => {
    const list = (await app.inject({ method: 'GET', url: `/api/projects/${projectId}/specs` })).json();
    const id = list[0].id;
    const del = await app.inject({ method: 'DELETE', url: `/api/projects/${projectId}/specs/${id}` });
    expect(del.statusCode).toBe(204);
    const after = (await app.inject({ method: 'GET', url: `/api/projects/${projectId}/specs` })).json();
    expect(after.some((s: { id: string }) => s.id === id)).toBe(false);
  });

  it('deletes ALL specs at once', async () => {
    const before = (await app.inject({ method: 'GET', url: `/api/projects/${projectId}/specs` })).json();
    expect(before.length).toBeGreaterThan(0);
    const del = await app.inject({ method: 'DELETE', url: `/api/projects/${projectId}/specs` });
    expect(del.statusCode).toBe(200);
    expect(del.json().deleted).toBe(before.length);
    const after = (await app.inject({ method: 'GET', url: `/api/projects/${projectId}/specs` })).json();
    expect(after).toEqual([]);
  });

  it('GET overview returns scan:null before any scan', async () => {
    const p = await app.inject({ method: 'POST', url: '/api/projects', payload: { path: '/tmp/never-scanned' } });
    const res = await app.inject({ method: 'GET', url: `/api/projects/${p.json().id}/overview` });
    expect(res.json().scan).toBeNull();
    expect(res.json().candidates).toEqual([]);
  });

  it('POST /api/analyze enqueues, persists, and streams SSE', async () => {
    // Deep analyze requires an associated spec; a prior test deleted them all.
    const content = await fs.readFile(path.join(fixture, 'specs.yaml'), 'utf8');
    await app.inject({ method: 'POST', url: `/api/projects/${projectId}/specs/upload`, payload: { content } });

    const enqueue = await app.inject({
      method: 'POST',
      url: '/api/analyze',
      payload: { projectId, package: 'lodash' },
    });
    expect(enqueue.statusCode).toBe(202);
    const { jobId, analysisId } = enqueue.json();
    expect(typeof jobId).toBe('string');
    expect(typeof analysisId).toBe('string');

    await new Promise((r) => setImmediate(r)); // let the fake job run + persist

    const stream = await app.inject({ method: 'GET', url: `/api/analyze/${jobId}/events` });
    expect(stream.headers['content-type']).toContain('text/event-stream');
    expect(stream.body).toContain('event: result');
    expect(stream.body).toContain('event: done');
  });

  it('POST /api/analyze defaults networkSources ON and honours an explicit opt-out', async () => {
    const content = await fs.readFile(path.join(fixture, 'specs.yaml'), 'utf8');
    await app.inject({ method: 'POST', url: `/api/projects/${projectId}/specs/upload`, payload: { content } });

    lastRunnerParams = undefined;
    await app.inject({ method: 'POST', url: '/api/analyze', payload: { projectId, package: 'lodash', networkSources: true } });
    await new Promise((r) => setImmediate(r));
    expect(lastRunnerParams?.networkSources).toBe(true);

    // ON by default, matching the CLI: omitting the field must NOT silently
    // disable the source class the tool exists to find.
    lastRunnerParams = undefined;
    await app.inject({ method: 'POST', url: '/api/analyze', payload: { projectId, package: 'lodash' } });
    await new Promise((r) => setImmediate(r));
    expect(lastRunnerParams?.networkSources).toBe(true);

    // Opting OUT requires an explicit `false`. The UI sends the boolean either
    // way; if it ever went back to omitting the field when unchecked, the box
    // would be silently ignored — which is what this pins.
    lastRunnerParams = undefined;
    await app.inject({
      method: 'POST',
      url: '/api/analyze',
      payload: { projectId, package: 'lodash', networkSources: false },
    });
    await new Promise((r) => setImmediate(r));
    expect(lastRunnerParams?.networkSources).toBe(false);
  });

  /**
   * Deep data flow is the ONLY action that can decide a dependency-INTERNAL sink
   * (the app-only pass structurally cannot see it), so the opt-in must reach the
   * runner — and an unrecognized depth must be REJECTED, never silently answered
   * with a shallow pass that would be labelled as the deep one.
   */
  it('POST /api/analyze forwards taintScope and rejects an unknown depth', async () => {
    const content = await fs.readFile(path.join(fixture, 'specs.yaml'), 'utf8');
    await app.inject({ method: 'POST', url: `/api/projects/${projectId}/specs/upload`, payload: { content } });

    lastRunnerParams = undefined;
    await app.inject({
      method: 'POST',
      url: '/api/analyze',
      payload: { projectId, package: 'lodash', taintScope: 'include-packages' },
    });
    await new Promise((r) => setImmediate(r));
    expect(lastRunnerParams?.taintScope).toBe('include-packages');

    // Default: app-only (the field is simply absent — the engine's own default).
    lastRunnerParams = undefined;
    await app.inject({ method: 'POST', url: '/api/analyze', payload: { projectId, package: 'lodash' } });
    await new Promise((r) => setImmediate(r));
    expect(lastRunnerParams?.taintScope).toBeUndefined();

    // `full` is the whole-tree descent that OOMs — not offered on this surface.
    lastRunnerParams = undefined;
    const bad = await app.inject({
      method: 'POST',
      url: '/api/analyze',
      payload: { projectId, package: 'lodash', taintScope: 'full' },
    });
    expect(bad.statusCode).toBe(400);
    expect(bad.json().error).toMatch(/taintScope/);
    expect(lastRunnerParams).toBeUndefined();
  });

  /**
   * A micro-frontend's private packages ARE the app. The project's configured
   * `appPackages` must reach the runner, or the closure sees only the shell and the
   * taint pass finds no sources at all — the bug this setting exists to fix.
   */
  it('PATCH /api/projects/:id stores appPackages and forwards them to the runner', async () => {
    const content = await fs.readFile(path.join(fixture, 'specs.yaml'), 'utf8');
    await app.inject({ method: 'POST', url: `/api/projects/${projectId}/specs/upload`, payload: { content } });

    const patched = await app.inject({
      method: 'PATCH',
      url: `/api/projects/${projectId}`,
      payload: { appPackages: ['@acme/ui', ' @acme/ui ', '@acme/common', ''] },
    });
    expect(patched.statusCode).toBe(200);
    expect(patched.json().appPackages).toEqual(['@acme/ui', '@acme/common']); // trimmed + deduped

    lastRunnerParams = undefined;
    await app.inject({ method: 'POST', url: '/api/analyze', payload: { projectId, package: 'lodash' } });
    await new Promise((r) => setImmediate(r));
    expect(lastRunnerParams?.appPackages).toEqual(['@acme/ui', '@acme/common']);

    // It is NOT Jelly's include-packages scope — those stay independent.
    expect(lastRunnerParams?.includePackages).not.toContain('@acme/ui');
  });

  /**
   * The approx budget is a property of the APP, not of one run: a large closure
   * needs approx to run longer every time. Persisting it per project is what stops
   * the value being retyped — or silently reverting to the default on a reload.
   */
  it('PATCH /api/projects/:id stores approxTimeoutSec and the runner uses it', async () => {
    const patched = await app.inject({
      method: 'PATCH',
      url: `/api/projects/${projectId}`,
      payload: { approxTimeoutSec: 900 },
    });
    expect(patched.statusCode).toBe(200);
    expect(patched.json().approxTimeoutSec).toBe(900);

    lastRunnerParams = undefined;
    await app.inject({ method: 'POST', url: '/api/analyze', payload: { projectId, package: 'lodash' } });
    await new Promise((r) => setImmediate(r));
    expect(lastRunnerParams?.approxTimeoutSec).toBe(900);
  });

  it('a per-request approxTimeoutSec still wins over the project value', async () => {
    await app.inject({
      method: 'PATCH',
      url: `/api/projects/${projectId}`,
      payload: { approxTimeoutSec: 900 },
    });
    lastRunnerParams = undefined;
    await app.inject({
      method: 'POST',
      url: '/api/analyze',
      payload: { projectId, package: 'lodash', approxTimeoutSec: 120 },
    });
    await new Promise((r) => setImmediate(r));
    expect(lastRunnerParams?.approxTimeoutSec).toBe(120); // one-off run, project untouched
    const proj = await app.inject({ method: 'GET', url: `/api/projects/${projectId}` });
    expect(proj.json().approxTimeoutSec).toBe(900);
  });

  it('PATCH /api/projects/:id: null restores the default, and junk is a 400', async () => {
    const cleared = await app.inject({
      method: 'PATCH',
      url: `/api/projects/${projectId}`,
      payload: { approxTimeoutSec: null },
    });
    expect(cleared.statusCode).toBe(200);
    expect(cleared.json().approxTimeoutSec).toBeNull();

    for (const bad of ['nope', 0, -5, 2]) {
      const res = await app.inject({
        method: 'PATCH',
        url: `/api/projects/${projectId}`,
        payload: { approxTimeoutSec: bad },
      });
      expect(res.statusCode, `payload ${JSON.stringify(bad)}`).toBe(400);
    }
  });

  it('setting only approxTimeoutSec does not clear appPackages', async () => {
    await app.inject({
      method: 'PATCH',
      url: `/api/projects/${projectId}`,
      payload: { appPackages: ['@acme/ui'] },
    });
    const res = await app.inject({
      method: 'PATCH',
      url: `/api/projects/${projectId}`,
      payload: { approxTimeoutSec: 600 },
    });
    expect(res.statusCode).toBe(200);
    expect(res.json().appPackages).toEqual(['@acme/ui']); // untouched
    expect(res.json().approxTimeoutSec).toBe(600);
  });

  it('names an UNKNOWN setting instead of blaming appPackages', async () => {
    // The route is a chain of early-returns ending in `appPackages` as the
    // fall-through, so an unrecognized key used to be reported as
    //   400 "appPackages" must be an array of strings.
    // for a request that never mentioned appPackages. That is precisely what a
    // newer web bundle talking to an older server produces (the UI sends
    // `{maxIndirections: 3}` alone), and it made the real problem — a setting this
    // server does not support — unreadable.
    const res = await app.inject({
      method: 'PATCH',
      url: `/api/projects/${projectId}`,
      payload: { someFutureSetting: 3 },
    });
    expect(res.statusCode).toBe(400);
    expect(res.json().error).toContain('someFutureSetting');
    expect(res.json().error).not.toContain('must be an array of strings');
    // And it says what to do about it, since the usual cause is a stale server.
    expect(res.json().error).toContain('restart');
  });

  it('rejects an EMPTY body for what it is, not as a bad appPackages', async () => {
    const res = await app.inject({
      method: 'PATCH',
      url: `/api/projects/${projectId}`,
      payload: {},
    });
    expect(res.statusCode).toBe(400);
    expect(res.json().error).toContain('Nothing to update');
  });

  /**
   * The per-MODULE watchdog. Its 0 is the OPPOSITE of `maxIndirections`'s: there 0
   * means "unbounded" and is spelled by OMITTING the option, here it means "no
   * watchdog" and must reach Jelly as `--approx-module-timeout 0`. Both directions
   * are pinned, because a single `||` in the chain would collapse them.
   */
  it('PATCH /api/projects/:id stores approxModuleTimeoutSec and the runner uses it', async () => {
    const patched = await app.inject({
      method: 'PATCH',
      url: `/api/projects/${projectId}`,
      payload: { approxModuleTimeoutSec: 30 },
    });
    expect(patched.statusCode).toBe(200);
    expect(patched.json().approxModuleTimeoutSec).toBe(30);

    lastRunnerParams = undefined;
    await app.inject({ method: 'POST', url: '/api/analyze', payload: { projectId, package: 'lodash' } });
    await new Promise((r) => setImmediate(r));
    expect(lastRunnerParams?.approxModuleTimeoutSec).toBe(30);
  });

  it('approxModuleTimeoutSec 0 is stored and PASSED ON (watchdog off), not dropped', async () => {
    const patched = await app.inject({
      method: 'PATCH',
      url: `/api/projects/${projectId}`,
      payload: { approxModuleTimeoutSec: 0 },
    });
    expect(patched.statusCode).toBe(200);
    expect(patched.json().approxModuleTimeoutSec).toBe(0);

    lastRunnerParams = undefined;
    await app.inject({ method: 'POST', url: '/api/analyze', payload: { projectId, package: 'lodash' } });
    await new Promise((r) => setImmediate(r));
    // Not `toBeFalsy()`: 0 must arrive as 0, since undefined would mean "Jelly's
    // 120s default" — the exact opposite of what was asked for.
    expect(lastRunnerParams?.approxModuleTimeoutSec).toBe(0);
  });

  it('an unset approxModuleTimeoutSec passes NO option, leaving Jelly its own default', async () => {
    await app.inject({
      method: 'PATCH',
      url: `/api/projects/${projectId}`,
      payload: { approxModuleTimeoutSec: null },
    });
    lastRunnerParams = undefined;
    await app.inject({ method: 'POST', url: '/api/analyze', payload: { projectId, package: 'lodash' } });
    await new Promise((r) => setImmediate(r));
    expect(lastRunnerParams).toBeDefined();
    expect(lastRunnerParams?.approxModuleTimeoutSec).toBeUndefined();
  });

  it('a per-request approxModuleTimeoutSec wins over the project value', async () => {
    await app.inject({
      method: 'PATCH',
      url: `/api/projects/${projectId}`,
      payload: { approxModuleTimeoutSec: 30 },
    });
    lastRunnerParams = undefined;
    await app.inject({
      method: 'POST',
      url: '/api/analyze',
      payload: { projectId, package: 'lodash', approxModuleTimeoutSec: 10 },
    });
    await new Promise((r) => setImmediate(r));
    expect(lastRunnerParams?.approxModuleTimeoutSec).toBe(10);
    const proj = await app.inject({ method: 'GET', url: `/api/projects/${projectId}` });
    expect(proj.json().approxModuleTimeoutSec).toBe(30); // one-off run, project untouched
  });

  it('rejects a negative or non-integer approxModuleTimeoutSec', async () => {
    for (const bad of ['nope', -1, 2.5]) {
      const res = await app.inject({
        method: 'PATCH',
        url: `/api/projects/${projectId}`,
        payload: { approxModuleTimeoutSec: bad },
      });
      expect(res.statusCode, `payload ${JSON.stringify(bad)}`).toBe(400);
    }
  });

  it('setting only approxModuleTimeoutSec touches nothing else', async () => {
    await app.inject({
      method: 'PATCH',
      url: `/api/projects/${projectId}`,
      payload: { appPackages: ['@acme/ui'] },
    });
    await app.inject({
      method: 'PATCH',
      url: `/api/projects/${projectId}`,
      payload: { approxTimeoutSec: 600 },
    });
    const res = await app.inject({
      method: 'PATCH',
      url: `/api/projects/${projectId}`,
      payload: { approxModuleTimeoutSec: 45 },
    });
    expect(res.statusCode).toBe(200);
    expect(res.json().approxModuleTimeoutSec).toBe(45);
    expect(res.json().appPackages).toEqual(['@acme/ui']); // untouched
    expect(res.json().approxTimeoutSec).toBe(600); // untouched
  });

  it('still accepts every known setting sent alone', async () => {
    for (const payload of [
      { appPackages: ['@acme/ui'] },
      { approxTimeoutSec: 600 },
      { approxModuleTimeoutSec: 60 },
      { maxIndirections: 3 },
    ]) {
      const res = await app.inject({
        method: 'PATCH',
        url: `/api/projects/${projectId}`,
        payload,
      });
      expect(res.statusCode, JSON.stringify(payload)).toBe(200);
    }
  });

  it('PATCH /api/projects/:id rejects a non-array appPackages', async () => {
    const res = await app.inject({
      method: 'PATCH',
      url: `/api/projects/${projectId}`,
      payload: { appPackages: 'nope' },
    });
    expect(res.statusCode).toBe(400);
  });

  it('persists maxScopePackages, rejects a negative one, and 0 means no cap', async () => {
    const bad = await app.inject({ method: 'PATCH', url: `/api/projects/${projectId}`, payload: { maxScopePackages: -1 } });
    expect(bad.statusCode).toBe(400);
    const patched = await app.inject({ method: 'PATCH', url: `/api/projects/${projectId}`, payload: { maxScopePackages: 7 } });
    expect(patched.statusCode).toBe(200);
    expect(patched.json().maxScopePackages).toBe(7);
    // The fixture's lodash scope is one package, so a cap of 7 caps nothing.
    await app.inject({ method: 'POST', url: '/api/analyze', payload: { projectId, package: 'lodash' } });
    await new Promise((r) => setImmediate(r));
    expect((lastRunnerParams as { scopeCap?: unknown } | undefined)?.scopeCap).toBeUndefined();
    const zero = await app.inject({ method: 'PATCH', url: `/api/projects/${projectId}`, payload: { maxScopePackages: 0 } });
    expect(zero.json().maxScopePackages).toBe(0);
    await app.inject({ method: 'PATCH', url: `/api/projects/${projectId}`, payload: { maxScopePackages: null } });
  });

  it('persists runtimeScripts, rejects a non-array, and hands them to the runner on the next analysis', async () => {
    const bad = await app.inject({ method: 'PATCH', url: `/api/projects/${projectId}`, payload: { runtimeScripts: 'serve' } });
    expect(bad.statusCode).toBe(400);
    const patched = await app.inject({ method: 'PATCH', url: `/api/projects/${projectId}`, payload: { runtimeScripts: ['serve', ' serve ', ''] } });
    expect(patched.statusCode).toBe(200);
    expect(patched.json().runtimeScripts).toEqual(['serve']);
    await app.inject({ method: 'POST', url: '/api/analyze', payload: { projectId, package: 'lodash' } });
    await new Promise((r) => setImmediate(r));
    expect((lastRunnerParams as { runtimeScripts?: string[] } | undefined)?.runtimeScripts).toEqual(['serve']);
    await app.inject({ method: 'PATCH', url: `/api/projects/${projectId}`, payload: { runtimeScripts: [] } });
  });

  it('persists storageSources (default on), rejecting a non-boolean', async () => {
    expect((await app.inject({ method: 'GET', url: `/api/projects/${projectId}` })).json().storageSources).toBe(true);
    expect((await app.inject({ method: 'PATCH', url: `/api/projects/${projectId}`, payload: { storageSources: 'no' } })).statusCode).toBe(400);
    expect((await app.inject({ method: 'PATCH', url: `/api/projects/${projectId}`, payload: { storageSources: false } })).json().storageSources).toBe(false);
    expect((await app.inject({ method: 'PATCH', url: `/api/projects/${projectId}`, payload: { storageSources: true } })).json().storageSources).toBe(true);
  });

  it('persists scriptAnalysis (opt-in phase B), rejecting unknown values', async () => {
    expect((await app.inject({ method: 'PATCH', url: `/api/projects/${projectId}`, payload: { scriptAnalysis: 'always' } })).statusCode).toBe(400);
    expect((await app.inject({ method: 'PATCH', url: `/api/projects/${projectId}`, payload: { scriptAnalysis: 'analyze' } })).json().scriptAnalysis).toBe('analyze');
    expect((await app.inject({ method: 'PATCH', url: `/api/projects/${projectId}`, payload: { scriptAnalysis: null } })).json().scriptAnalysis).toBeNull();
  });

  it('persists deployment and hostOs, rejecting unknown values; null restores the default', async () => {
    expect((await app.inject({ method: 'PATCH', url: `/api/projects/${projectId}`, payload: { deployment: 'cloud' } })).statusCode).toBe(400);
    expect((await app.inject({ method: 'PATCH', url: `/api/projects/${projectId}`, payload: { hostOs: 'beos' } })).statusCode).toBe(400);
    const ok = await app.inject({ method: 'PATCH', url: `/api/projects/${projectId}`, payload: { deployment: 'managed', hostOs: 'linux' } });
    expect(ok.json()).toMatchObject({ deployment: 'managed', hostOs: 'linux' });
    const cleared = await app.inject({ method: 'PATCH', url: `/api/projects/${projectId}`, payload: { deployment: null, hostOs: null } });
    expect(cleared.json()).toMatchObject({ deployment: null, hostOs: null });
  });

  it('persists maxIndirections and hands it to the runner on the next analysis', async () => {
    const patched = await app.inject({
      method: 'PATCH',
      url: `/api/projects/${projectId}`,
      payload: { maxIndirections: 10 },
    });
    expect(patched.statusCode).toBe(200);
    expect(patched.json().maxIndirections).toBe(10);

    lastRunnerParams = undefined;
    await app.inject({ method: 'POST', url: '/api/analyze', payload: { projectId, package: 'lodash' } });
    await new Promise((r) => setImmediate(r));
    expect(lastRunnerParams?.maxIndirections).toBe(10);
  });

  it('applies the built-in default when the project has none set', async () => {
    // These tests share one project, so clear it explicitly rather than relying
    // on the order they happen to run in.
    await app.inject({
      method: 'PATCH',
      url: `/api/projects/${projectId}`,
      payload: { maxIndirections: null },
    });
    lastRunnerParams = undefined;
    await app.inject({ method: 'POST', url: '/api/analyze', payload: { projectId, package: 'lodash' } });
    await new Promise((r) => setImmediate(r));
    expect(lastRunnerParams?.maxIndirections).toBe(DEFAULT_MAX_INDIRECTIONS);
  });

  it('maxIndirections 0 means UNBOUNDED — the option is omitted, not passed as 0', async () => {
    // Passing 0 through would bound the fixpoint at zero rounds and yield an
    // empty graph; the engine spells "no bound" as the option being absent.
    await app.inject({
      method: 'PATCH',
      url: `/api/projects/${projectId}`,
      payload: { maxIndirections: 0 },
    });
    lastRunnerParams = undefined;
    await app.inject({ method: 'POST', url: '/api/analyze', payload: { projectId, package: 'lodash' } });
    await new Promise((r) => setImmediate(r));
    // Assert the runner RAN first: `undefined?.maxIndirections` is also undefined,
    // so without this the expectation below would pass vacuously.
    expect(lastRunnerParams).toBeDefined();
    expect(lastRunnerParams?.maxIndirections).toBeUndefined();
  });

  it('PATCH maxIndirections: null restores the default, junk is a 400', async () => {
    const cleared = await app.inject({
      method: 'PATCH',
      url: `/api/projects/${projectId}`,
      payload: { maxIndirections: null },
    });
    expect(cleared.statusCode).toBe(200);
    expect(cleared.json().maxIndirections).toBeNull();

    // 0 is deliberately NOT in this list — it is the valid "unbounded" setting.
    for (const bad of ['nope', -1, 2.5, true]) {
      const res = await app.inject({
        method: 'PATCH',
        url: `/api/projects/${projectId}`,
        payload: { maxIndirections: bad },
      });
      expect(res.statusCode, `payload ${JSON.stringify(bad)}`).toBe(400);
    }
  });

  it('setting only maxIndirections does not clear appPackages', async () => {
    await app.inject({
      method: 'PATCH',
      url: `/api/projects/${projectId}`,
      payload: { appPackages: ['@acme/ui'] },
    });
    const res = await app.inject({
      method: 'PATCH',
      url: `/api/projects/${projectId}`,
      payload: { maxIndirections: 4 },
    });
    expect(res.statusCode).toBe(200);
    expect(res.json().appPackages).toEqual(['@acme/ui']);
    expect(res.json().maxIndirections).toBe(4);
  });

  it('PATCH /api/projects/:id accepts a scope wildcard but rejects a bare *', async () => {
    const ok = await app.inject({
      method: 'PATCH',
      url: `/api/projects/${projectId}`,
      payload: { appPackages: ['@acme/*'] },
    });
    expect(ok.statusCode).toBe(200);
    expect(ok.json().appPackages).toEqual(['@acme/*']);

    // A bare `*` is full-mode in disguise — rejected loudly, never ignored silently.
    const bad = await app.inject({
      method: 'PATCH',
      url: `/api/projects/${projectId}`,
      payload: { appPackages: ['*'] },
    });
    expect(bad.statusCode).toBe(400);
  });

  it('defaults appPackages to empty for a normal app', async () => {
    // A fresh project — the PATCH test above mutates the shared one.
    const created = await app.inject({
      method: 'POST',
      url: '/api/projects',
      payload: { path: '/tmp/marabou-normal-app', name: 'normal-app' },
    });
    expect(created.json().appPackages).toEqual([]);
  });

  it('persists findings and defaults triage to under_investigation', async () => {
    const res = await app.inject({ method: 'GET', url: `/api/projects/${projectId}/vulnerabilities` });
    expect(res.statusCode).toBe(200);
    const vulns = res.json();
    expect(vulns).toHaveLength(1);
    expect(vulns[0].package).toBe('lodash');
    expect(vulns[0].verdict).toBe('reachable');
    expect(vulns[0].vexStatus).toBe('under_investigation');
  });

  it('PUT status persists the VEX triage + history', async () => {
    const list = (await app.inject({ method: 'GET', url: `/api/projects/${projectId}/vulnerabilities` })).json();
    const triageId = list[0].triageId;

    const put = await app.inject({
      method: 'PUT',
      url: `/api/vulnerabilities/${triageId}/status`,
      payload: { vexStatus: 'affected', note: 'confirmed reachable' },
    });
    expect(put.statusCode).toBe(204);

    const after = (await app.inject({ method: 'GET', url: `/api/projects/${projectId}/vulnerabilities` })).json();
    expect(after[0].vexStatus).toBe('affected');

    const history = (await app.inject({ method: 'GET', url: `/api/vulnerabilities/${triageId}/history` })).json();
    expect(history[0].vexStatus).toBe('affected');
    expect(history[0].note).toBe('confirmed reachable');
  });

  it('supports multiple comments merged into the activity feed', async () => {
    const list = (await app.inject({ method: 'GET', url: `/api/projects/${projectId}/vulnerabilities` })).json();
    const triageId = list[0].triageId;

    for (const body of ['first note', 'second note']) {
      const res = await app.inject({ method: 'POST', url: `/api/vulnerabilities/${triageId}/comments`, payload: { body } });
      expect(res.statusCode).toBe(201);
    }
    const bad = await app.inject({ method: 'POST', url: `/api/vulnerabilities/${triageId}/comments`, payload: { body: '  ' } });
    expect(bad.statusCode).toBe(400);

    const activity = (await app.inject({ method: 'GET', url: `/api/vulnerabilities/${triageId}/activity` })).json();
    const comments = activity.filter((a: { kind: string }) => a.kind === 'comment').map((a: { body: string }) => a.body);
    expect(comments).toContain('first note');
    expect(comments).toContain('second note');
    // The prior 'affected' status change is also part of the activity feed.
    expect(activity.some((a: { kind: string }) => a.kind === 'status')).toBe(true);
  });

  it('PUT status rejects an invalid VEX value', async () => {
    const list = (await app.inject({ method: 'GET', url: `/api/projects/${projectId}/vulnerabilities` })).json();
    const res = await app.inject({
      method: 'PUT',
      url: `/api/vulnerabilities/${list[0].triageId}/status`,
      payload: { vexStatus: 'bogus' },
    });
    expect(res.statusCode).toBe(400);
  });

  it('GET /api/findings/:id returns the detail', async () => {
    const list = (await app.inject({ method: 'GET', url: `/api/projects/${projectId}/vulnerabilities` })).json();
    const res = await app.inject({ method: 'GET', url: `/api/findings/${list[0].findingId}` });
    expect(res.statusCode).toBe(200);
    expect(res.json().advisoryId).toBe('GHSA-35jh-r3h4-6jhm');
  });

  it('GET /api/projects/:id/file?beautify=1 de-minifies a bundle, and leaves normal source alone', async () => {
    // Its OWN project in a temp dir: this writes files, and the shared fixture
    // is checked into the repo.
    const root = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-min-'));
    await fs.writeFile(path.join(root, 'package.json'), '{"name":"m","version":"1.0.0"}');
    // A minified bundle: one very long line. The viewer needs the WHOLE file
    // readable, not the ~15-line keyhole the finding's snippet carries.
    await fs.writeFile(
      path.join(root, 'bundle.min.js'),
      `!function(){${'var aLongName=1;'.repeat(200)}}();`,
    );
    await fs.writeFile(path.join(root, 'plain.js'), 'const a = 1;\nconst b = 2;\n');
    const pid = (
      await app.inject({ method: 'POST', url: '/api/projects', payload: { path: root } })
    ).json().id;

    const raw = (
      await app.inject({ method: 'GET', url: `/api/projects/${pid}/file?path=bundle.min.js` })
    ).json();
    const pretty = (
      await app.inject({
        method: 'GET',
        url: `/api/projects/${pid}/file?path=bundle.min.js&beautify=1`,
      })
    ).json();
    expect(raw.content.split('\n')).toHaveLength(1);
    expect(pretty.beautified).toBe(true);
    expect(pretty.content.split('\n').length).toBeGreaterThan(100);

    // A file that is NOT minified comes back untouched even when asked: there is
    // nothing to de-minify, and reformatting real source would misreport it.
    const plain = (
      await app.inject({ method: 'GET', url: `/api/projects/${pid}/file?path=plain.js&beautify=1` })
    ).json();
    expect(plain.beautified).toBeUndefined();
    expect(plain.content).toBe('const a = 1;\nconst b = 2;\n');

    await fs.rm(root, { recursive: true, force: true });
  });

  it('GET /api/findings/:id/flow answers 200 with a null graph when none was produced', async () => {
    const list = (await app.inject({ method: 'GET', url: `/api/projects/${projectId}/vulnerabilities` })).json();
    const res = await app.inject({ method: 'GET', url: `/api/findings/${list[0].findingId}/flow` });
    // An analysis that produced no graph is a legitimate state (a dev-only
    // package, the static load-closure proof, or a row predating the column) —
    // it answers 200 with `graph: null` so the page can say WHY, rather than a
    // 404 the user cannot act on. 404 is reserved for an unknown finding.
    expect(res.statusCode).toBe(200);
    expect(res.json().graph).toBeNull();
    expect(res.json().highlight).toEqual({ nodeIds: [] });
  });

  it('GET /api/findings/:id/flow 404s on an unknown finding', async () => {
    const res = await app.inject({
      method: 'GET',
      url: '/api/findings/00000000-0000-0000-0000-000000000000/flow',
    });
    expect(res.statusCode).toBe(404);
  });

  it('GET /api/findings/:id does NOT carry the flow graph', async () => {
    const list = (await app.inject({ method: 'GET', url: `/api/projects/${projectId}/vulnerabilities` })).json();
    const detail = (await app.inject({ method: 'GET', url: `/api/findings/${list[0].findingId}` })).json();
    // The graph has its own route precisely so this one stays light.
    expect(detail.flowGraph).toBeUndefined();
  });

  it('POST /api/analyze rejects a non-analyzable package with 422', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/analyze',
      payload: { projectId, package: 'react-native' },
    });
    expect(res.statusCode).toBe(422);
  });

  it('DELETE /api/projects/:id removes the project and its data', async () => {
    const del = await app.inject({ method: 'DELETE', url: `/api/projects/${projectId}` });
    expect(del.statusCode).toBe(204);
    // Project is gone…
    const get = await app.inject({ method: 'GET', url: `/api/projects/${projectId}` });
    expect(get.statusCode).toBe(404);
    // …and so are its vulnerabilities (cascade).
    const vulns = await app.inject({ method: 'GET', url: `/api/projects/${projectId}/vulnerabilities` });
    expect(vulns.json()).toHaveLength(0);
  });

  it('DELETE /api/projects/:id 404s for an unknown project', async () => {
    const res = await app.inject({ method: 'DELETE', url: '/api/projects/nope' });
    expect(res.statusCode).toBe(404);
  });
});
