import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { ReachabilityReport } from '../../src/reachability/index.js';
import { createTestRepo, type TestDb } from './pg-harness.js';

/**
 * Exercises the REAL DrizzleRepo SQL against an in-process Postgres (pglite) — the
 * one thing FakeRepo can't verify. Focus: the list-read projections
 * (`taint->>'status'`, column narrowing) must produce the SAME counts/rows the JS
 * aggregation did. Seeds through the repo's own write path (createAnalysis →
 * completeAnalysis), so it also proves the write/read round-trip end-to-end.
 */
function report(findings: Array<Record<string, unknown>>): ReachabilityReport {
  return {
    scopeMode: 'ignore-deps',
    analysisReduced: false,
    jelly: {},
    findings,
  } as unknown as ReachabilityReport;
}

const finding = (advisoryId: string, verdict: string, taintStatus: string | null) => ({
  package: 'lodash',
  advisoryId,
  verdict,
  reason: 'test',
  aliases: [],
  taint: taintStatus === null ? null : { status: taintStatus, sources: [], reason: 'x' },
});

describe('DrizzleRepo over pglite (real SQL)', () => {
  let t: TestDb;
  beforeEach(async () => {
    t = await createTestRepo();
  });
  afterEach(async () => {
    await t.close();
  });

  it('listProjects lastAnalysis: null when none, running while any runs, else the newest one\'s outcome', async () => {
    const p = await t.repo.upsertProject('demo', '/tmp/demo');
    const other = await t.repo.upsertProject('other', '/tmp/other');
    const of = async (id: string) => (await t.repo.listProjects()).find((x) => x.id === id)!.lastAnalysis;
    expect(await of(p.id)).toBeNull();

    const a1 = await t.repo.createAnalysis(p.id, 'lodash');
    expect((await of(p.id))!.status).toBe('running');
    await t.repo.completeAnalysis(a1, report([finding('CVE-A', 'unknown', null)]));
    expect((await of(p.id))!.status).toBe('done');

    // A second package analysis still running: the project reads running, though a1 is done.
    const a2 = await t.repo.createAnalysis(p.id, 'axios');
    expect((await of(p.id))!.status).toBe('running');
    await t.repo.failAnalysis(a2, 'boom');
    const last = (await of(p.id))!;
    expect(last.status).toBe('failed');
    expect(Number.isNaN(Date.parse(last.at))).toBe(false);
    // Another project's analyses never leak in.
    expect(await of(other.id)).toBeNull();
  });

  it('deleteProjects removes the named projects with everything under them, reports what went, and spares the rest', async () => {
    const a = await t.repo.upsertProject('a', '/tmp/a');
    const b = await t.repo.upsertProject('b', '/tmp/b');
    const keep = await t.repo.upsertProject('keep', '/tmp/keep');
    const mk = async (pid: string, log: string) => {
      const id = await t.repo.createAnalysis(pid, 'lodash', undefined, log);
      await t.repo.completeAnalysis(id, report([finding('CVE-X', 'unknown', null), finding('CVE-Y', 'reachable', 'no-path')]));
    };
    await mk(a.id, 'a1.ndjson');
    await mk(a.id, 'a2.ndjson');
    await mk(keep.id, 'k1.ndjson');

    const ghost = '00000000-0000-4000-8000-000000000000';
    const removed = await t.repo.deleteProjects([a.id, b.id, ghost, a.id]);
    const byName = new Map(removed.map((r) => [r.name, r]));
    expect([...byName.keys()].sort()).toEqual(['a', 'b']);
    expect(byName.get('a')).toMatchObject({ id: a.id, rootPath: '/tmp/a', analyses: 2, findings: 4 });
    expect(byName.get('a')!.logNames.sort()).toEqual(['a1.ndjson', 'a2.ndjson']);
    expect(byName.get('b')).toMatchObject({ analyses: 0, findings: 0, logNames: [] });

    const left = await t.repo.listProjects();
    expect(left.map((p) => p.name)).toEqual(['keep']);
    // The survivor keeps its findings; the deleted project's are gone with the cascade.
    expect(await t.repo.listVulnerabilities(keep.id)).toHaveLength(2);
    expect(await t.repo.listVulnerabilities(a.id)).toHaveLength(0);
    expect(await t.repo.deleteProjects([])).toEqual([]);
    expect(await t.repo.deleteProjects([ghost])).toEqual([]);
  });

  it('listProjects confirmedCount counts only reachable/used-in-app + reaches', async () => {
    const p = await t.repo.upsertProject('demo', '/tmp/demo');
    const analysisId = await t.repo.createAnalysis(p.id, 'lodash');
    await t.repo.completeAnalysis(
      analysisId,
      report([
        finding('CVE-CONFIRMED', 'used-in-app', 'reaches'), // confirmed
        finding('CVE-REACHABLE-NOPATH', 'reachable', 'no-path'), // not confirmed (no reaches)
        finding('CVE-NOTREACH', 'not-reachable', 'reaches'), // not confirmed (verdict)
        finding('CVE-NULLTAINT', 'used-in-app', null), // not confirmed (taint null → `->>` NULL)
      ]),
    );

    const projects = await t.repo.listProjects();
    expect(projects).toHaveLength(1);
    const proj = projects[0]!;
    expect(proj.confirmedCount).toBe(1); // only CVE-CONFIRMED
    // 4 distinct (package, advisory) → 4 triage rows, all default status.
    const total = Object.values(proj.statusCounts).reduce((s, v) => s + v, 0);
    expect(total).toBe(4);
    // verdictCounts partitions each finding into exactly one tier (sum === total):
    //  CONFIRMED → exploitable; REACHABLE-NOPATH + NULLTAINT (used-in-app, unconfirmed)
    //  → reachable; NOTREACH → notReachable.
    expect(proj.verdictCounts).toEqual({
      exploitable: 1,
      reachable: 2,
      unknown: 0,
      notReachable: 1,
    });
    expect(proj.verdictCounts.exploitable).toBe(proj.confirmedCount);
    const vSum = Object.values(proj.verdictCounts).reduce((s, v) => s + v, 0);
    expect(vSum).toBe(4);
  });

  it('listVulnerabilities projects taintStatus + confirmed correctly from real SQL', async () => {
    const p = await t.repo.upsertProject('demo', '/tmp/demo');
    const analysisId = await t.repo.createAnalysis(p.id, 'lodash');
    await t.repo.completeAnalysis(
      analysisId,
      report([
        finding('CVE-CONFIRMED', 'used-in-app', 'reaches'),
        finding('CVE-NOPATH', 'reachable', 'no-path'),
        finding('CVE-NULLTAINT', 'used-in-app', null),
      ]),
    );

    const rows = await t.repo.listVulnerabilities(p.id);
    const byId = new Map(rows.map((r) => [r.advisoryId, r]));
    expect(byId.get('CVE-CONFIRMED')).toMatchObject({ taintStatus: 'reaches', confirmed: true });
    expect(byId.get('CVE-NOPATH')).toMatchObject({ taintStatus: 'no-path', confirmed: false });
    // taint JSONB was NULL → `->>'status'` yields SQL NULL → taintStatus null, not confirmed.
    expect(byId.get('CVE-NULLTAINT')).toMatchObject({ taintStatus: null, confirmed: false });
  });

  it('getFinding still returns the FULL taint (detail path unaffected by list narrowing)', async () => {
    const p = await t.repo.upsertProject('demo', '/tmp/demo');
    const analysisId = await t.repo.createAnalysis(p.id, 'lodash');
    await t.repo.completeAnalysis(analysisId, report([finding('CVE-CONFIRMED', 'used-in-app', 'reaches')]));
    const rows = await t.repo.listVulnerabilities(p.id);
    const detail = await t.repo.getFinding(rows[0]!.findingId);
    expect(detail?.taint).toMatchObject({ status: 'reaches' });
  });

  it('round-trips unknownReason: list projects the cause, detail the full object', async () => {
    const p = await t.repo.upsertProject('demo', '/tmp/demo');
    const analysisId = await t.repo.createAnalysis(p.id, 'lodash');
    await t.repo.completeAnalysis(
      analysisId,
      report([
        {
          package: 'next',
          advisoryId: 'CVE-UNKNOWN',
          verdict: 'unknown',
          reason: 'test',
          aliases: [],
          taint: null,
          unknownReason: { cause: 'framework-internal', nextStep: 'assess by version' },
        },
        // A non-unknown finding must carry no cause (the `->>'cause'` is NULL).
        finding('CVE-CONFIRMED', 'used-in-app', 'reaches'),
      ]),
    );
    const rows = await t.repo.listVulnerabilities(p.id);
    const byId = new Map(rows.map((r) => [r.advisoryId, r]));
    expect(byId.get('CVE-UNKNOWN')?.unknownCause).toBe('framework-internal');
    expect(byId.get('CVE-CONFIRMED')?.unknownCause).toBeNull();

    const detail = await t.repo.getFinding(byId.get('CVE-UNKNOWN')!.findingId);
    expect(detail?.unknownReason).toMatchObject({
      cause: 'framework-internal',
      nextStep: 'assess by version',
    });
    const okDetail = await t.repo.getFinding(byId.get('CVE-CONFIRMED')!.findingId);
    expect(okDetail?.unknownReason).toBeNull();
  });

  it('round-trips npm-script contexts: the list names the scripts that do not prove absence, the detail keeps them all', async () => {
    const p = await t.repo.upsertProject('demo', '/tmp/demo');
    const analysisId = await t.repo.createAnalysis(p.id, 'postcss');
    const contexts = [
      { context: 'script:build:css', command: 'node scripts/build-css.mjs', kind: 'node-script', verdict: 'unknown', reason: 'loads it' },
      { context: 'script:codegen', command: 'node scripts/codegen.mjs', kind: 'node-script', verdict: 'not-reachable', reason: 'never loads it', provedBy: 'static-load' },
    ];
    await t.repo.completeAnalysis(analysisId, {
      ...report([
        { package: 'postcss', advisoryId: 'CVE-BUILD', verdict: 'not-reachable', reason: 'dev-only', aliases: [], contexts },
        finding('CVE-PLAIN', 'used-in-app', null),
      ]),
      contexts: [{ name: 'build:css', command: 'node scripts/build-css.mjs', kind: 'node-script' }],
    } as unknown as ReachabilityReport);
    const rows = await t.repo.listVulnerabilities(p.id);
    const byId = new Map(rows.map((r) => [r.advisoryId, r]));
    expect(byId.get('CVE-BUILD')?.scriptExposure).toEqual(['script:build:css']);
    expect(byId.get('CVE-PLAIN')?.scriptExposure).toEqual([]);
    const detail = await t.repo.getFinding(byId.get('CVE-BUILD')!.findingId);
    expect(detail?.contexts).toEqual(contexts);
    expect((await t.repo.getFinding(byId.get('CVE-PLAIN')!.findingId))?.contexts).toBeNull();
  });

  it('getAnalysisContexts joins the analysis contexts with per-context verdict counts over its findings', async () => {
    const p = await t.repo.upsertProject('demo', '/tmp/demo');
    const analysisId = await t.repo.createAnalysis(p.id, 'postcss');
    const ctx = (context: string, verdict: string) => ({ context, command: 'node x', kind: 'node-script', verdict, reason: 'r' });
    await t.repo.completeAnalysis(analysisId, {
      ...report([
        { package: 'postcss', advisoryId: 'A', verdict: 'not-reachable', reason: 'dev-only', aliases: [], contexts: [ctx('script:build:css', 'unknown'), ctx('script:codegen', 'not-reachable')] },
        { package: 'postcss', advisoryId: 'B', verdict: 'not-reachable', reason: 'dev-only', aliases: [], contexts: [ctx('script:build:css', 'unknown'), ctx('script:codegen', 'not-reachable')] },
        finding('C', 'used-in-app', null),
      ]),
      contexts: [
        { name: 'build:css', command: 'node scripts/build-css.mjs', kind: 'node-script', entry: 'scripts/build-css.mjs', closure: { bounded: true, files: 2, packages: 1 } },
        { name: 'codegen', command: 'node scripts/codegen.mjs', kind: 'node-script' },
        { name: 'lint', command: 'eslint .', kind: 'opaque' },
      ],
    } as unknown as ReachabilityReport);
    const out = await t.repo.getAnalysisContexts(analysisId);
    expect(out?.package).toBe('postcss');
    expect(out?.contexts.map((c) => [c.name, c.counts])).toEqual([
      ['build:css', { reachable: 0, unknown: 2, notReachable: 0 }],
      ['codegen', { reachable: 0, unknown: 0, notReachable: 2 }],
      ['lint', { reachable: 0, unknown: 0, notReachable: 0 }],
    ]);
    expect(out?.contexts[0]?.closure).toEqual({ bounded: true, files: 2, packages: 1 });
    expect(await t.repo.getAnalysisContexts('00000000-0000-0000-0000-000000000000')).toBeUndefined();
  });

  it('round-trips exposure: the list projects the outcome, the detail keeps evidence; deployment and hostOs default to null', async () => {
    const p = await t.repo.upsertProject('demo', '/tmp/demo');
    expect(await t.repo.getProject(p.id)).toMatchObject({ deployment: null, hostOs: null, scriptAnalysis: null });
    await t.repo.setScriptAnalysis(p.id, 'analyze');
    expect((await t.repo.getProject(p.id))?.scriptAnalysis).toBe('analyze');
    await t.repo.setDeployment(p.id, 'managed');
    await t.repo.setHostOs(p.id, 'windows');
    expect(await t.repo.getProject(p.id)).toMatchObject({ deployment: 'managed', hostOs: 'windows' });
    const analysisId = await t.repo.createAnalysis(p.id, 'next');
    const exposure = { outcome: 'not-exposed', features: [{ id: 'image-optimizer', outcome: 'not-exposed', evidence: [{ file: 'next.config.mjs', key: 'images.unoptimized', note: 'off' }] }], reason: 'Not exposed.' };
    await t.repo.completeAnalysis(analysisId, report([
      { package: 'next', advisoryId: 'IMG', verdict: 'unknown', reason: 'r', aliases: [], exposure },
      finding('PLAIN', 'used-in-app', null),
    ]));
    const rows = await t.repo.listVulnerabilities(p.id);
    const by = new Map(rows.map((r) => [r.advisoryId, r]));
    expect(by.get('IMG')?.exposure).toBe('not-exposed');
    expect(by.get('PLAIN')?.exposure).toBeNull();
    expect((await t.repo.getFinding(by.get('IMG')!.findingId))?.exposure).toEqual(exposure);
  });

  it('servedDirs defaults to empty and round-trips', async () => {
    const p = await t.repo.upsertProject('served', '/tmp/served');
    expect((await t.repo.getProject(p.id))?.servedDirs).toEqual([]);
    await t.repo.setServedDirs(p.id, ['public/vendor', 'static']);
    expect((await t.repo.getProject(p.id))?.servedDirs).toEqual(['public/vendor', 'static']);
  });

  it('runtimeScripts defaults to empty and round-trips', async () => {
    const p = await t.repo.upsertProject('demo', '/tmp/demo');
    expect((await t.repo.getProject(p.id))?.runtimeScripts).toEqual([]);
    await t.repo.setRuntimeScripts(p.id, ['serve']);
    expect((await t.repo.getProject(p.id))?.runtimeScripts).toEqual(['serve']);
  });

  /**
   * Provenance: the ANALYSIS-level taint meta carries how deep the data-flow pass
   * looked. Without it on the detail projection the UI cannot tell an app-only
   * `no-path` (blind to a dependency-internal sink) from a deep one, and would
   * keep offering a re-run that already happened.
   */
  it('getFinding exposes the analysis taint meta (scope) — and null when the pass did not run', async () => {
    const p = await t.repo.upsertProject('demo', '/tmp/demo');
    const deepId = await t.repo.createAnalysis(p.id, 'lodash');
    await t.repo.completeAnalysis(deepId, {
      ...report([finding('CVE-DEEP', 'used-in-app', 'no-path')]),
      taint: { enabled: true, scope: 'include-packages', sourcesDetected: 3, reaches: 0 },
    } as unknown as ReachabilityReport);

    const rows = await t.repo.listVulnerabilities(p.id);
    const deep = await t.repo.getFinding(rows.find((r) => r.advisoryId === 'CVE-DEEP')!.findingId);
    expect(deep?.taintMeta).toMatchObject({ scope: 'include-packages', sourcesDetected: 3 });

    // No taint pass on the report → the column stays NULL (not an empty object).
    const p2 = await t.repo.upsertProject('demo2', '/tmp/demo2');
    const plainId = await t.repo.createAnalysis(p2.id, 'lodash');
    await t.repo.completeAnalysis(plainId, report([finding('CVE-PLAIN', 'used-in-app', null)]));
    const rows2 = await t.repo.listVulnerabilities(p2.id);
    const plain = await t.repo.getFinding(rows2[0]!.findingId);
    expect(plain?.taintMeta).toBeNull();
  });
});

/**
 * The per-project approx budget. It is a real column, so FakeRepo cannot prove the
 * round trip — only the pglite harness can (a migration that never ran, or a
 * projection that drops the column, would show up here and nowhere else).
 */
describe('DrizzleRepo: approxTimeoutSec (real SQL)', () => {
  let t: TestDb;
  beforeEach(async () => {
    t = await createTestRepo();
  });
  afterEach(async () => {
    await t.close();
  });

  it('defaults to null, round-trips a value, and clears back to the default', async () => {
    const p = await t.repo.upsertProject('demo', '/tmp/demo-approx');
    // Unset means "use the built-in default" — NOT 0, which would disable approx.
    expect(p.approxTimeoutSec).toBeNull();

    await t.repo.setApproxTimeoutSec(p.id, 900);
    expect((await t.repo.getProject(p.id))!.approxTimeoutSec).toBe(900);
    // The value must survive the LIST projection too, not just the single read.
    expect((await t.repo.listProjects()).find((x) => x.id === p.id)!.approxTimeoutSec).toBe(900);

    await t.repo.setApproxTimeoutSec(p.id, null);
    expect((await t.repo.getProject(p.id))!.approxTimeoutSec).toBeNull();
  });

  it('does not disturb the other project settings', async () => {
    const p = await t.repo.upsertProject('demo', '/tmp/demo-both');
    await t.repo.setAppPackages(p.id, ['@acme/ui']);
    await t.repo.setApproxTimeoutSec(p.id, 600);
    const after = (await t.repo.getProject(p.id))!;
    expect(after.appPackages).toEqual(['@acme/ui']);
    expect(after.approxTimeoutSec).toBe(600);
  });
});

describe('DrizzleRepo: approxModuleTimeoutSec (real SQL)', () => {
  let t: TestDb;
  beforeEach(async () => {
    t = await createTestRepo();
  });
  afterEach(async () => {
    await t.close();
  });

  it('defaults to null, round-trips a value, and clears back to the default', async () => {
    const p = await t.repo.upsertProject('demo', '/tmp/demo-approx-mod');
    // Unset = Jelly's own 120s default, expressed by passing no option at all.
    expect(p.approxModuleTimeoutSec).toBeNull();

    await t.repo.setApproxModuleTimeoutSec(p.id, 30);
    expect((await t.repo.getProject(p.id))!.approxModuleTimeoutSec).toBe(30);
    // Must survive the LIST projection too, not just the single read.
    expect((await t.repo.listProjects()).find((x) => x.id === p.id)!.approxModuleTimeoutSec).toBe(30);

    await t.repo.setApproxModuleTimeoutSec(p.id, null);
    expect((await t.repo.getProject(p.id))!.approxModuleTimeoutSec).toBeNull();
  });

  it('round-trips 0 as 0 — "watchdog off" must not read back as the default', async () => {
    // Same `?? ` vs `||` slip as the fixpoint bound below, with the opposite
    // consequence: here a lost 0 silently RE-ARMS a watchdog the user turned off.
    const p = await t.repo.upsertProject('demo', '/tmp/demo-approx-mod-zero');
    await t.repo.setApproxModuleTimeoutSec(p.id, 0);
    expect((await t.repo.getProject(p.id))!.approxModuleTimeoutSec).toBe(0);
    expect((await t.repo.listProjects()).find((x) => x.id === p.id)!.approxModuleTimeoutSec).toBe(0);
  });

  it('does not disturb the other project settings', async () => {
    const p = await t.repo.upsertProject('demo', '/tmp/demo-approx-mod-both');
    await t.repo.setAppPackages(p.id, ['@acme/ui']);
    await t.repo.setApproxTimeoutSec(p.id, 600);
    await t.repo.setApproxModuleTimeoutSec(p.id, 45);
    const after = (await t.repo.getProject(p.id))!;
    expect(after.appPackages).toEqual(['@acme/ui']);
    // The two budgets are independent settings, not one value in two places.
    expect(after.approxTimeoutSec).toBe(600);
    expect(after.approxModuleTimeoutSec).toBe(45);
  });
});

describe('DrizzleRepo: maxIndirections (real SQL)', () => {
  let t: TestDb;
  beforeEach(async () => {
    t = await createTestRepo();
  });
  afterEach(async () => {
    await t.close();
  });

  it('defaults to null, round-trips a value, and clears back to the default', async () => {
    const p = await t.repo.upsertProject('demo', '/tmp/demo-indir');
    expect(p.maxIndirections).toBeNull();

    await t.repo.setMaxIndirections(p.id, 10);
    expect((await t.repo.getProject(p.id))!.maxIndirections).toBe(10);
    // Must survive the LIST projection too, not just the single read.
    expect((await t.repo.listProjects()).find((x) => x.id === p.id)!.maxIndirections).toBe(10);

    await t.repo.setMaxIndirections(p.id, null);
    expect((await t.repo.getProject(p.id))!.maxIndirections).toBeNull();
  });

  it('round-trips 0 as 0 — unbounded must not read back as the default', async () => {
    // The failure this pins is a `?? `/`||` slip in `toProject`: 0 is falsy, so
    // `row.maxIndirections || null` would store unbounded and return null, which
    // the caller resolves to the DEFAULT — silently re-bounding the analysis.
    const p = await t.repo.upsertProject('demo', '/tmp/demo-indir-zero');
    await t.repo.setMaxIndirections(p.id, 0);
    expect((await t.repo.getProject(p.id))!.maxIndirections).toBe(0);
    expect((await t.repo.listProjects()).find((x) => x.id === p.id)!.maxIndirections).toBe(0);
  });

  it('round-trips the scope cap, with 0 = no cap surviving the read', async () => {
    const p = await t.repo.upsertProject('demo', '/tmp/demo-scope-cap');
    expect(p.maxScopePackages).toBeNull();
    await t.repo.setMaxScopePackages(p.id, 12);
    expect((await t.repo.getProject(p.id))!.maxScopePackages).toBe(12);
    expect((await t.repo.listProjects()).find((x) => x.id === p.id)!.maxScopePackages).toBe(12);
    await t.repo.setMaxScopePackages(p.id, 0);
    expect((await t.repo.getProject(p.id))!.maxScopePackages).toBe(0);
    await t.repo.setMaxScopePackages(p.id, null);
    expect((await t.repo.getProject(p.id))!.maxScopePackages).toBeNull();
  });

  it('does not disturb the other project settings', async () => {
    const p = await t.repo.upsertProject('demo', '/tmp/demo-indir-both');
    await t.repo.setAppPackages(p.id, ['@acme/ui']);
    await t.repo.setApproxTimeoutSec(p.id, 600);
    await t.repo.setMaxIndirections(p.id, 5);
    const after = (await t.repo.getProject(p.id))!;
    expect(after.appPackages).toEqual(['@acme/ui']);
    expect(after.approxTimeoutSec).toBe(600);
    expect(after.maxIndirections).toBe(5);
  });
});

/**
 * Scan deletion, against real SQL. The interesting part is NOT the DELETE itself
 * but the FK behaviour around it: `findings.scan_id` and `analyses.scan_id` are
 * ON DELETE SET NULL, so dropping a scan row alone would silently orphan its
 * analysis results rather than remove them. Only the real database can prove the
 * repo compensates, which is exactly what FakeRepo cannot check.
 */
describe('DrizzleRepo: deleteScan (real SQL)', () => {
  let t: TestDb;
  beforeEach(async () => {
    t = await createTestRepo();
  });
  afterEach(async () => {
    await t.close();
  });

  const inventory = (vulnerable: number) =>
    ({
      project: '/tmp/demo',
      generatedAt: new Date().toISOString(),
      lockfileType: 'npm',
      dependencyCount: 10,
      vulnerableCount: vulnerable,
      dependencies: [],
    }) as never;

  /** A project with two scans; the FIRST one carries an analysis + 2 findings. */
  async function seed() {
    const p = await t.repo.upsertProject('demo', '/tmp/demo');
    const scanA = await t.repo.saveScan(p.id, inventory(1));
    const scanB = await t.repo.saveScan(p.id, inventory(2));
    const analysisId = await t.repo.createAnalysis(p.id, 'lodash', scanA);
    await t.repo.completeAnalysis(
      analysisId,
      report([finding('CVE-A', 'reachable', 'reaches'), finding('CVE-B', 'unknown', null)]),
    );
    return { p, scanA, scanB };
  }

  it('previews what would be removed without removing it', async () => {
    const { p, scanA } = await seed();
    expect(await t.repo.previewScanDeletion(p.id, scanA)).toEqual({ analyses: 1, findings: 2 });
    expect(await t.repo.listScans(p.id)).toHaveLength(2); // nothing gone
  });

  it('deletes the scan with its analyses and findings, leaving no orphans', async () => {
    const { p, scanA, scanB } = await seed();

    expect(await t.repo.deleteScan(p.id, scanA)).toEqual({ analyses: 1, findings: 2, logNames: [] });

    const left = await t.repo.listScans(p.id);
    expect(left.map((s) => s.id)).toEqual([scanB]);
    // The real point: no findings survive with scan_id NULL. Such rows would be
    // invisible to every as-of-scan view and to the diff, yet still counted in the
    // project's vulnerability list.
    expect(await t.repo.listVulnerabilities(p.id)).toEqual([]);
  });

  it('keeps human triage — it is keyed on (project, package, advisory), not on a scan', async () => {
    const { p, scanA } = await seed();
    const before = await t.repo.listVulnerabilities(p.id);
    expect(before.length).toBe(2);
    await t.repo.setTriage(before[0]!.triageId, 'not_affected', null);

    await t.repo.deleteScan(p.id, scanA);

    // The verdict survives the scan that produced the finding: re-analysing the
    // same advisory must not silently lose an analyst's decision.
    const projects = await t.repo.listProjects();
    expect(projects[0]!.statusCounts.not_affected).toBe(1);
  });

  it('leaves analyses that belong to no scan alone', async () => {
    const p = await t.repo.upsertProject('demo', '/tmp/demo');
    const scanA = await t.repo.saveScan(p.id, inventory(1));
    const loose = await t.repo.createAnalysis(p.id, 'lodash'); // no scanId
    await t.repo.completeAnalysis(loose, report([finding('CVE-LOOSE', 'reachable', 'reaches')]));

    expect(await t.repo.deleteScan(p.id, scanA)).toEqual({ analyses: 0, findings: 0, logNames: [] });
    expect(await t.repo.listVulnerabilities(p.id)).toHaveLength(1);
  });

  it('refuses a scan id belonging to a DIFFERENT project', async () => {
    const a = await t.repo.upsertProject('a', '/tmp/a');
    const b = await t.repo.upsertProject('b', '/tmp/b');
    const scanOfB = await t.repo.saveScan(b.id, inventory(1));

    // A valid id from another project must read as not-found, never delete.
    expect(await t.repo.deleteScan(a.id, scanOfB)).toBeUndefined();
    expect(await t.repo.previewScanDeletion(a.id, scanOfB)).toBeUndefined();
    expect(await t.repo.listScans(b.id)).toHaveLength(1);
  });

  it('returns undefined for an unknown scan id', async () => {
    const p = await t.repo.upsertProject('demo', '/tmp/demo');
    expect(
      await t.repo.deleteScan(p.id, '00000000-0000-0000-0000-000000000000'),
    ).toBeUndefined();
  });
});

/**
 * The enriched flow graph column. It is a real JSONB column read through its own
 * single-column projection, so FakeRepo cannot prove any of this — only the
 * pglite harness can. A migration that never ran, or a projection that drops the
 * column, shows up here and nowhere else.
 */
describe('DrizzleRepo: flowGraph (real SQL)', () => {
  let t: TestDb;
  beforeEach(async () => {
    t = await createTestRepo();
  });
  afterEach(async () => {
    await t.close();
  });

  const graph = {
    version: 1,
    idScope: { epoch: 'epoch-1', backend: 'dataflow' },
    techniques: {
      'cg.jelly.fun2fun': { id: 'cg.jelly.fun2fun', origin: 'jelly', epistemics: 'observed', label: 'Call observed by Jelly' },
      'cg.marabou.fw:react-native:jsx-attr:onChangeText': {
        id: 'cg.marabou.fw:react-native:jsx-attr:onChangeText',
        origin: 'marabou',
        epistemics: 'modeled',
        label: 'RN invokes TextInput.onChangeText',
        guarantee: 'TextInput: "Callback that is called when the text input\'s text changes."',
        framework: 'react-native',
        trigger: 'jsx-attr',
      },
    },
    call: {
      kind: 'call',
      nodes: [],
      edges: [
        {
          id: 'c:1->c:2',
          from: 'c:1',
          to: 'c:2',
          layer: 'call',
          origin: 'marabou',
          provenance: [{ origin: 'marabou', technique: 'cg.marabou.fw:react-native:jsx-attr:onChangeText' }],
        },
      ],
      budget: { nodeCap: 150, hops: 2, truncated: false, omitted: { capped: 0, unlocated: 0, danglingEdges: 0 } },
      frameworkEdges: { requested: 1, resolved: 1 },
    },
    stats: { jellyNodes: 0, jellyEdges: 0, marabouNodes: 0, marabouEdges: 1, byTechnique: {} },
  };

  it('round-trips the document and maps evidence ids to call-layer node ids', async () => {
    const p = await t.repo.upsertProject('demo', '/tmp/demo-flow');
    const id = await t.repo.createAnalysis(p.id, 'lodash');
    await t.repo.completeAnalysis(id, {
      ...report([{ ...finding('CVE-FLOW', 'reachable', 'reaches'), evidenceNodeIds: [0, 1, 2] }]),
      flowGraph: graph,
    } as unknown as ReachabilityReport);

    const rows = await t.repo.listVulnerabilities(p.id);
    const flow = await t.repo.getFindingFlowGraph(rows[0]!.findingId);

    // The nested prose survives JSONB verbatim — the citation is the whole point.
    expect(flow!.graph!.techniques['cg.marabou.fw:react-native:jsx-attr:onChangeText']!.guarantee)
      .toContain('Callback that is called');
    expect(flow!.graph!.call!.edges[0]!.origin).toBe('marabou');
    expect(flow!.graph!.idScope.epoch).toBe('epoch-1');

    // `evidence_node_ids` holds raw Jelly indices; the call layer namespaces them.
    expect(flow!.highlight.nodeIds).toEqual(['c:0', 'c:1', 'c:2']);
  });

  it('answers with a NULL graph — not an error — when the analysis produced none', async () => {
    const p = await t.repo.upsertProject('demo2', '/tmp/demo-flow-2');
    const id = await t.repo.createAnalysis(p.id, 'lodash');
    // A run that short-circuited (dev-only package, static load proof) or predates
    // the column. Legitimate, and the page explains it rather than erroring.
    await t.repo.completeAnalysis(id, report([finding('CVE-NONE', 'used-in-app', null)]));

    const rows = await t.repo.listVulnerabilities(p.id);
    const flow = await t.repo.getFindingFlowGraph(rows[0]!.findingId);
    expect(flow).toBeDefined();
    expect(flow!.graph).toBeNull();
    expect(flow!.highlight.nodeIds).toEqual([]);
  });

  it('does NOT drag the graph into the finding-detail read', async () => {
    const p = await t.repo.upsertProject('demo3', '/tmp/demo-flow-3');
    const id = await t.repo.createAnalysis(p.id, 'lodash');
    await t.repo.completeAnalysis(id, {
      ...report([finding('CVE-DETAIL', 'reachable', 'reaches')]),
      flowGraph: graph,
    } as unknown as ReachabilityReport);

    const rows = await t.repo.listVulnerabilities(p.id);
    const detail = await t.repo.getFinding(rows[0]!.findingId);
    // `/api/findings/:id` loads on every visit and never renders the graph. It
    // used to be a bare `select()`, which would have pulled the heaviest column
    // on the table into it.
    expect(detail).toBeDefined();
    expect((detail as Record<string, unknown>).flowGraph).toBeUndefined();
  });

  it('returns undefined for an unknown finding id', async () => {
    expect(await t.repo.getFindingFlowGraph('00000000-0000-0000-0000-000000000000')).toBeUndefined();
  });

  it('selects THIS finding’s trace through the definition layer by advisory and sink', async () => {
    const p = await t.repo.upsertProject('demo4', '/tmp/demo-flow-4');
    const id = await t.repo.createAnalysis(p.id, 'lodash');
    const definition = {
      kind: 'definition',
      nodes: [],
      edges: [],
      traces: [
        { advisoryId: 'CVE-A', sink: { file: 'src/a.ts', line: 10 }, nodeIds: ['def:0:1#1', 'def:0:9#sink'], edgeIds: ['e1'], steps: { e1: 1 } },
        { advisoryId: 'CVE-A', sink: { file: 'src/a.ts', line: 20 }, nodeIds: ['def:0:1#1', 'def:0:19#sink'], edgeIds: ['e2'], steps: { e2: 1 } },
        // A trace persisted before numbering moved onto traces: no `steps`.
        { advisoryId: 'CVE-B', sink: { file: 'src/a.ts', line: 10 }, nodeIds: ['def:0:50#1'], edgeIds: ['e3'] },
      ],
      budget: { nodeCap: 300, edgeCap: 900, hops: 1, truncated: false, omitted: { capped: 0, unlocated: 0, danglingEdges: 0, cappedEdges: 0 } },
    };
    const sinks = (lines: number[]) => lines.map((line) => ({ file: 'src/a.ts', line, label: 'sink', path: [] }));
    await t.repo.completeAnalysis(id, {
      ...report([
        { ...finding('CVE-A', 'reachable', 'reaches'), taint: { status: 'reaches', sources: [], reason: 'x', sinks: sinks([10]) } },
        { ...finding('CVE-B', 'reachable', 'reaches'), taint: { status: 'reaches', sources: [], reason: 'x', sinks: sinks([10]) } },
      ]),
      flowGraph: { ...graph, definition },
    } as unknown as ReachabilityReport);

    const rows = await t.repo.listVulnerabilities(p.id);
    const a = rows.find((r) => r.advisoryId === 'CVE-A')!;
    const b = rows.find((r) => r.advisoryId === 'CVE-B')!;
    const flowA = await t.repo.getFindingFlowGraph(a.findingId);
    // Only the trace of CVE-A's OWN sink (line 10) — not its line-20 trace, not
    // CVE-B's — with that trace's step numbers.
    expect(flowA!.highlight.definition).toEqual({ nodeIds: ['def:0:1#1', 'def:0:9#sink'], edgeIds: ['e1'], steps: { e1: 1 } });
    const flowB = await t.repo.getFindingFlowGraph(b.findingId);
    // An unnumbered trace yields no `steps` (the web then keeps the edges' own numbers).
    expect(flowB!.highlight.definition).toEqual({ nodeIds: ['def:0:50#1'], edgeIds: ['e3'] });
  });

  it('omits the definition highlight for a graph built before the layer existed', async () => {
    const p = await t.repo.upsertProject('demo5', '/tmp/demo-flow-5');
    const id = await t.repo.createAnalysis(p.id, 'lodash');
    await t.repo.completeAnalysis(id, {
      ...report([finding('CVE-OLD', 'reachable', 'reaches')]),
      flowGraph: graph,
    } as unknown as ReachabilityReport);
    const rows = await t.repo.listVulnerabilities(p.id);
    const flow = await t.repo.getFindingFlowGraph(rows[0]!.findingId);
    expect(flow!.highlight.definition).toBeUndefined();
  });
});

/**
 * The debug log lives on the filesystem; the DATABASE only holds its basename.
 * FakeRepo cannot catch a column that was added to the schema but not to the
 * insert or the projection, so the round trip is pinned against real SQL.
 */
describe('DrizzleRepo: analysis log reference (real SQL)', () => {
  let t: TestDb;
  beforeEach(async () => {
    t = await createTestRepo();
  });
  afterEach(async () => {
    await t.close();
  });

  it('round-trips the log name written at CREATE time', async () => {
    const p = await t.repo.upsertProject('demo-log', '/tmp/demo-log');
    // Written at create, NOT at complete: the analysis worth reading is the one
    // that dies, and a name recorded on success would be missing exactly then.
    const id = await t.repo.createAnalysis(p.id, 'form-data', undefined, 'abc.ndjson');

    const ref = await t.repo.getAnalysisLogRef(id);
    expect(ref).toMatchObject({
      analysisId: id,
      projectId: p.id,
      package: 'form-data',
      status: 'running',
      logPath: 'abc.ndjson',
    });
  });

  it('reports no log for an analysis created without one', async () => {
    const p = await t.repo.upsertProject('demo-log2', '/tmp/demo-log-2');
    const id = await t.repo.createAnalysis(p.id, 'lodash');
    expect((await t.repo.getAnalysisLogRef(id))?.logPath).toBeNull();
  });

  it('returns undefined for an unknown analysis id', async () => {
    expect(await t.repo.getAnalysisLogRef('00000000-0000-0000-0000-000000000000')).toBeUndefined();
  });

  it('deleteScan reports the log names it removed rows for', async () => {
    const p = await t.repo.upsertProject('demo-log3', '/tmp/demo-log-3');
    const scanId = await t.repo.saveScan(p.id, {
      project: '/tmp/demo-log-3',
      generatedAt: new Date().toISOString(),
      lockfileType: 'npm',
      dependencyCount: 2,
      vulnerableCount: 2,
      dependencies: [],
    } as never);
    await t.repo.createAnalysis(p.id, 'axios', scanId, 'to-delete.ndjson');
    await t.repo.createAnalysis(p.id, 'tar', scanId);

    const removed = await t.repo.deleteScan(p.id, scanId);
    // The files are deleted by the route; the repo's job is to name them before
    // the rows go, or they would be unreachable and accumulate on disk.
    expect(removed?.logNames).toEqual(['to-delete.ndjson']);
  });
});

describe('DrizzleRepo: scanTrend (real SQL)', () => {
  let t: TestDb;
  beforeEach(async () => {
    t = await createTestRepo();
  });
  afterEach(async () => {
    await t.close();
  });

  const inventory = (deps: number, vulnerable: number) =>
    ({
      project: '/tmp/trend',
      generatedAt: new Date().toISOString(),
      lockfileType: 'npm',
      dependencyCount: deps,
      vulnerableCount: vulnerable,
      dependencies: [],
    }) as never;

  it('returns points OLDEST first, with each scan counted separately', async () => {
    const p = await t.repo.upsertProject('trend', '/tmp/trend');
    const scanA = await t.repo.saveScan(p.id, inventory(100, 1));
    const scanB = await t.repo.saveScan(p.id, inventory(120, 3));

    const a = await t.repo.createAnalysis(p.id, 'lodash', scanA);
    await t.repo.completeAnalysis(a, report([finding('CVE-1', 'used-in-app', 'reaches')]));
    const b = await t.repo.createAnalysis(p.id, 'lodash', scanB);
    await t.repo.completeAnalysis(
      b,
      report([
        finding('CVE-1', 'used-in-app', 'reaches'), // confirmed
        finding('CVE-2', 'reachable', 'no-path'), // reachable, not confirmed
        finding('CVE-3', 'unknown', null),
        finding('CVE-4', 'not-reachable', null),
      ]),
    );

    const trend = await t.repo.scanTrend(p.id);
    expect(trend.map((s) => s.id)).toEqual([scanA, scanB]); // oldest first
    expect(trend[0]).toMatchObject({
      dependencyCount: 100,
      vulnerableCount: 1,
      analyzed: true,
      confirmedCount: 1,
      reachableCount: 1,
      unknownCount: 0,
      notReachableCount: 0,
    });
    expect(trend[1]).toMatchObject({
      dependencyCount: 120,
      vulnerableCount: 3,
      analyzed: true,
      confirmedCount: 1,
      reachableCount: 2, // used-in-app + reachable
      unknownCount: 1,
      notReachableCount: 1,
    });
  });

  it('counts the LATEST finding per (package, advisory) within a scan — never both', async () => {
    const p = await t.repo.upsertProject('trend2', '/tmp/trend-2');
    const scanId = await t.repo.saveScan(p.id, inventory(10, 1));
    // The same advisory analyzed twice in one scan: a re-run must not double-count,
    // and the SECOND verdict is the one that stands. This is the rule
    // `listVulnerabilities`/`diffScans` apply, and the chart must agree with them.
    const first = await t.repo.createAnalysis(p.id, 'lodash', scanId);
    await t.repo.completeAnalysis(first, report([finding('CVE-1', 'unknown', null)]));
    const second = await t.repo.createAnalysis(p.id, 'lodash', scanId);
    await t.repo.completeAnalysis(second, report([finding('CVE-1', 'used-in-app', 'reaches')]));

    const [point] = await t.repo.scanTrend(p.id);
    expect(point).toMatchObject({ confirmedCount: 1, reachableCount: 1, unknownCount: 0 });
  });

  it('marks a scan with no analysis `analyzed: false` — not an analysed zero', async () => {
    const p = await t.repo.upsertProject('trend3', '/tmp/trend-3');
    await t.repo.saveScan(p.id, inventory(10, 4));
    const [point] = await t.repo.scanTrend(p.id);
    // Four vulnerable packages found, none analysed. Zero confirmed here means
    // "not looked at", and the chart must be able to tell that from a real zero.
    expect(point).toMatchObject({ vulnerableCount: 4, analyzed: false, confirmedCount: 0 });
  });

  it('ignores findings whose scan was deleted, and other projects entirely', async () => {
    const p = await t.repo.upsertProject('trend4', '/tmp/trend-4');
    const other = await t.repo.upsertProject('other', '/tmp/other');
    const keep = await t.repo.saveScan(p.id, inventory(10, 1));
    const doomed = await t.repo.saveScan(p.id, inventory(10, 1));
    const otherScan = await t.repo.saveScan(other.id, inventory(99, 9));

    const a = await t.repo.createAnalysis(p.id, 'lodash', keep);
    await t.repo.completeAnalysis(a, report([finding('CVE-1', 'used-in-app', 'reaches')]));
    // `analyses.scan_id`/`findings.scan_id` are ON DELETE SET NULL, so these rows
    // SURVIVE the scan with a null scan id. They belong to no point on the chart.
    const b = await t.repo.createAnalysis(p.id, 'lodash', doomed);
    await t.repo.completeAnalysis(b, report([finding('CVE-9', 'used-in-app', 'reaches')]));
    const c = await t.repo.createAnalysis(other.id, 'lodash', otherScan);
    await t.repo.completeAnalysis(c, report([finding('CVE-X', 'used-in-app', 'reaches')]));

    // Delete the ROWS but not via deleteScan (which removes the findings too):
    // orphan them exactly as an older deletion path would have left them.
    await t.db.execute(`update findings set scan_id = null where scan_id = '${doomed}'`);

    const trend = await t.repo.scanTrend(p.id);
    expect(trend).toHaveLength(2);
    expect(trend.map((s) => s.confirmedCount)).toEqual([1, 0]);
  });
});

/**
 * Global spec enable/disable against real SQL: the column default (migration
 * 0020) must make existing and newly inserted rows enabled, the analysis read must
 * filter on it, and an upsert of the same key must not silently re-enable.
 */
describe('DrizzleRepo: global spec enabled flag (real SQL)', () => {
  let t: TestDb;
  beforeEach(async () => {
    t = await createTestRepo();
  });
  afterEach(async () => {
    await t.close();
  });

  const spec = (advisoryId: string, extra: Record<string, unknown> = {}) =>
    ({ advisoryId, aliases: [], package: 'lodash', versionRange: '<9', apiPattern: 'call <lodash>.template', ...extra }) as never;

  it('serves the library in (package, advisory) order whatever the row order', async () => {
    // Insertion order is the physical order; an upsert moves a row. Neither may
    // reach the analysis: the order feeds Jelly's pattern list and, through it,
    // which match site a finding's evidence path shows.
    await t.repo.upsertGlobalSpecs([spec('GHSA-Z'), spec('GHSA-A', { package: 'zlib' }), spec('GHSA-M')], 'uploaded');
    await t.repo.upsertGlobalSpecs([spec('GHSA-Z', { apiPattern: 'call <lodash>.merge' })], 'uploaded');
    expect((await t.repo.getGlobalSpecs()).map((s) => `${s.package}/${s.advisoryId}`)).toEqual([
      'lodash/GHSA-M',
      'lodash/GHSA-Z',
      'zlib/GHSA-A',
    ]);
    expect(await t.repo.deleteAllGlobalSpecs()).toBe(3);
  });

  it('filters disabled specs out of analysis, keeps them listed, and survives re-upload', async () => {
    const p = await t.repo.upsertProject('demo', '/tmp/demo-specs');
    await t.repo.upsertGlobalSpecs([spec('GHSA-A'), spec('GHSA-B')], 'uploaded');
    const rows = await t.repo.listGlobalSpecs();
    expect(rows.every((r) => r.enabled === true)).toBe(true);
    const a = rows.find((r) => r.advisoryId === 'GHSA-A')!;
    const editedAt = a.updatedAt;

    expect(await t.repo.setGlobalSpecEnabled(a.id, false)).toBe(true);
    expect((await t.repo.getGlobalSpecs()).map((s) => s.advisoryId)).toEqual(['GHSA-B']);
    expect((await t.repo.getEffectiveSpecs(p.id)).map((s) => s.advisoryId)).toEqual(['GHSA-B']);
    const listed = (await t.repo.listGlobalSpecs()).find((r) => r.id === a.id)!;
    expect(listed.enabled).toBe(false);
    // Toggling is not a content edit.
    expect(listed.updatedAt).toBe(editedAt);

    await t.repo.upsertGlobalSpecs([spec('GHSA-A', { apiPattern: 'call <lodash>.merge' })], 'uploaded');
    expect((await t.repo.listGlobalSpecs()).find((r) => r.id === a.id)!.enabled).toBe(false);

    expect(await t.repo.setGlobalSpecEnabled(a.id, true)).toBe(true);
    expect((await t.repo.getGlobalSpecs()).map((s) => s.advisoryId).sort()).toEqual(['GHSA-A', 'GHSA-B']);
    expect(await t.repo.setGlobalSpecEnabled('00000000-0000-0000-0000-000000000000', false)).toBe(false);
  });

  it('a finding keeps its description after its global spec is disabled', async () => {
    const p = await t.repo.upsertProject('demo', '/tmp/demo-specs-desc');
    await t.repo.upsertGlobalSpecs([spec('CVE-DESC', { description: 'template injection' })], 'uploaded');
    const analysisId = await t.repo.createAnalysis(p.id, 'lodash');
    await t.repo.completeAnalysis(analysisId, report([finding('CVE-DESC', 'reachable', null)]));
    const [row] = await t.repo.listVulnerabilities(p.id);
    const [g] = await t.repo.listGlobalSpecs();
    await t.repo.setGlobalSpecEnabled(g!.id, false);
    expect((await t.repo.getFinding(row!.findingId))?.description).toBe('template injection');
  });
});

describe('DrizzleRepo: workspaceTrend (real SQL)', () => {
  let t: TestDb;
  beforeEach(async () => {
    t = await createTestRepo();
  });
  afterEach(async () => {
    await t.close();
  });

  const inventory = (deps: number, vulnerable: number) =>
    ({
      project: '/tmp/ws',
      generatedAt: new Date().toISOString(),
      lockfileType: 'npm',
      dependencyCount: deps,
      vulnerableCount: vulnerable,
      dependencies: [],
    }) as never;

  it('sums every project’s latest scan at each scan event, with the project name joined on', async () => {
    const a = await t.repo.upsertProject('alpha', '/tmp/ws-a');
    const b = await t.repo.upsertProject('beta', '/tmp/ws-b');
    const sa1 = await t.repo.saveScan(a.id, inventory(100, 2));
    await t.repo.completeAnalysis(
      await t.repo.createAnalysis(a.id, 'lodash', sa1),
      report([finding('CVE-1', 'reachable', 'reaches'), finding('CVE-2', 'unknown', null)]),
    );
    const sb1 = await t.repo.saveScan(b.id, inventory(40, 1));
    await t.repo.completeAnalysis(
      await t.repo.createAnalysis(b.id, 'lodash', sb1),
      report([finding('CVE-3', 'not-reachable', null)]),
    );
    // A re-scanned and re-analysed: its first scan drops out of the sum.
    const sa2 = await t.repo.saveScan(a.id, inventory(90, 1));
    await t.repo.completeAnalysis(
      await t.repo.createAnalysis(a.id, 'lodash', sa2),
      report([finding('CVE-1', 'not-reachable', null)]),
    );

    const trend = await t.repo.workspaceTrend();
    expect(trend.map((p) => p.scanId)).toEqual([sa1, sb1, sa2]);
    expect(trend.map((p) => p.projectName)).toEqual(['alpha', 'beta', 'alpha']);
    expect(trend[1]).toMatchObject({
      projectsScanned: 2,
      projectsAnalyzed: 2,
      dependencyCount: 140,
      vulnerableCount: 3,
      findingCount: 3,
      confirmedCount: 1,
      reachableCount: 1,
      unknownCount: 1,
      notReachableCount: 1,
    });
    expect(trend[2]).toMatchObject({
      projectsScanned: 2,
      dependencyCount: 130,
      vulnerableCount: 2,
      findingCount: 2,
      confirmedCount: 0,
      reachableCount: 0,
      notReachableCount: 2,
    });
  });

  it('counts the LATEST finding per (package, advisory) within a scan, and ignores undated findings', async () => {
    const p = await t.repo.upsertProject('gamma', '/tmp/ws-c');
    const s = await t.repo.saveScan(p.id, inventory(10, 1));
    await t.repo.completeAnalysis(await t.repo.createAnalysis(p.id, 'lodash', s), report([finding('CVE-1', 'unknown', null)]));
    await t.repo.completeAnalysis(await t.repo.createAnalysis(p.id, 'lodash', s), report([finding('CVE-1', 'used-in-app', 'reaches')]));
    const [point] = await t.repo.workspaceTrend();
    expect(point).toMatchObject({ findingCount: 1, confirmedCount: 1, reachableCount: 1, unknownCount: 0 });
  });

  it('a scan nobody analysed contributes inventory only, flagged by projectsAnalyzed', async () => {
    const p = await t.repo.upsertProject('delta', '/tmp/ws-d');
    await t.repo.saveScan(p.id, inventory(10, 4));
    const [point] = await t.repo.workspaceTrend();
    expect(point).toMatchObject({ projectsScanned: 1, projectsAnalyzed: 0, analyzed: false, vulnerableCount: 4, confirmedCount: 0 });
  });

  it('stored-tier review level: listed with review=true, never confirmed, in no confirmed count; the project setting defaults on', async () => {
    const p = await t.repo.upsertProject('demo', '/tmp/demo');
    expect((await t.repo.getProject(p.id))?.storageSources).toBe(true);
    await t.repo.setStorageSources(p.id, false);
    expect((await t.repo.getProject(p.id))?.storageSources).toBe(false);
    await t.repo.setStorageSources(p.id, true);
    const analysisId = await t.repo.createAnalysis(p.id, 'lodash');
    await t.repo.completeAnalysis(analysisId, report([
      { package: 'lodash', advisoryId: 'STORED', verdict: 'reachable', reason: 'r', aliases: [], taint: { status: 'reaches', trust: 'stored', sources: ['localStorage.getItem() (stored, lower trust)'], reason: 'x' } },
      finding('DIRECT', 'reachable', 'reaches'),
      finding('NOFLOW', 'reachable', 'no-path'),
      { package: 'lodash', advisoryId: 'MIXED', verdict: 'reachable', reason: 'r', aliases: [], taint: { status: 'reaches', sources: [], reason: 'x', sinks: [{ file: 'a.js', line: 1, label: 's', path: [] }], reviewSinks: [{ file: 'a.js', line: 9, label: 's', path: [] }, { file: 'b.js', line: 2, label: 's', path: [] }] } },
    ]));
    const by = new Map((await t.repo.listVulnerabilities(p.id)).map((r) => [r.advisoryId, r]));
    expect([by.get('STORED')?.review, by.get('STORED')?.confirmed, by.get('STORED')?.taintStatus]).toEqual([true, false, 'reaches']);
    expect([by.get('DIRECT')?.review, by.get('DIRECT')?.confirmed]).toEqual([false, true]);
    expect([by.get('NOFLOW')?.review, by.get('NOFLOW')?.confirmed]).toEqual([false, false]);
    // Additive review sinks: the finding stays confirmed and not `review`; the list carries how many.
    expect([by.get('MIXED')?.review, by.get('MIXED')?.confirmed, by.get('MIXED')?.reviewSinks]).toEqual([false, true, 2]);
    expect([by.get('DIRECT')?.reviewSinks, by.get('STORED')?.reviewSinks]).toEqual([0, 0]);
    const proj = (await t.repo.listProjects()).find((x) => x.id === p.id)!;
    expect(proj.confirmedCount).toBe(2);
    expect(proj.verdictCounts).toMatchObject({ exploitable: 2, reachable: 2 });
  });

  it('provedBy round-trips: the static proof behind a not-reachable is on the finding, null elsewhere', async () => {
    const p = await t.repo.upsertProject('demo', '/tmp/demo');
    const analysisId = await t.repo.createAnalysis(p.id, 'lodash');
    await t.repo.completeAnalysis(analysisId, report([
      { package: 'lodash', advisoryId: 'API', verdict: 'not-reachable', reason: 'r', aliases: [], provedBy: 'api-absence' },
      { package: 'lodash', advisoryId: 'LOAD', verdict: 'not-reachable', reason: 'r', aliases: [], provedBy: 'static-load' },
      finding('PLAIN', 'reachable', 'reaches'),
    ]));
    const by = new Map((await t.repo.listVulnerabilities(p.id)).map((r) => [r.advisoryId, r.findingId]));
    expect((await t.repo.getFinding(by.get('API')!))?.provedBy).toBe('api-absence');
    expect((await t.repo.getFinding(by.get('LOAD')!))?.provedBy).toBe('static-load');
    expect((await t.repo.getFinding(by.get('PLAIN')!))?.provedBy).toBeNull();
  });
});

