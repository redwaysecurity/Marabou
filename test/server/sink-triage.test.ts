import { describe, expect, it } from 'vitest';
import type { ReachabilityReport } from '../../src/reachability/index.js';
import { FakeRepo } from './fake-repo.js';

/** A finding with 3 taint sinks; the advisory VEX must derive from per-sink marks. */
function report(): ReachabilityReport {
  const base = { package: 'axios', reason: 'r', targets: [], aliases: [] as string[], versionRange: '<1', installedVersions: ['1.0.0'] };
  const sink = (file: string, line: number, label: string) => ({ file, line, label, path: [] });
  return {
    project: '/app',
    generatedAt: new Date().toISOString(),
    entryPoints: ['index.ts'],
    scopeMode: 'include-packages',
    analysisReduced: true,
    jelly: { analysisErrors: 0, analysisWarnings: 0, reachablePackages: 1, reachableUnresolvedCalls: 0, truncated: false, approx: true },
    specCount: 1,
    applicableSpecCount: 1,
    summary: { reachable: 1, 'used-in-app': 0, unknown: 0, 'not-reachable': 0 },
    confirmedCount: 1,
    findings: [
      {
        ...base,
        advisoryId: 'GHSA-x',
        verdict: 'reachable',
        confirmed: true,
        taint: {
          status: 'reaches',
          sources: ['TextInput'],
          reason: 'flow',
          sinks: [sink('src/a.ts', 10, 'a.get()'), sink('src/b.ts', 20, 'b.get()'), sink('src/c.ts', 30, 'c.get()')],
        },
      },
    ],
  } as ReachabilityReport;
}

describe('per-sink triage derives the advisory VEX', () => {
  async function setup() {
    const repo = new FakeRepo();
    const project = await repo.upsertProject('app', '/app');
    const analysisId = await repo.createAnalysis(project.id, 'axios');
    await repo.completeAnalysis(analysisId, report());
    const [row] = await repo.listVulnerabilities(project.id);
    return { repo, projectId: project.id, triageId: row!.triageId };
  }
  const vexOf = async (repo: FakeRepo, projectId: string) =>
    (await repo.listVulnerabilities(projectId))[0]!.vexStatus;
  const keyA = 'src/a.ts:10:a.get()';
  const keyB = 'src/b.ts:20:b.get()';
  const keyC = 'src/c.ts:30:c.get()';

  it('starts under_investigation with no marks', async () => {
    const { repo, projectId } = await setup();
    expect(await vexOf(repo, projectId)).toBe('under_investigation');
    expect(await repo.getSinkTriage((await repo.listVulnerabilities(projectId))[0]!.triageId)).toEqual([]);
  });

  it('≥1 sink vulnerable → affected', async () => {
    const { repo, projectId, triageId } = await setup();
    await repo.setSinkTriage(triageId, keyA, 'vulnerable');
    expect(await vexOf(repo, projectId)).toBe('affected');
  });

  it('all sinks not_vulnerable → not_affected', async () => {
    const { repo, projectId, triageId } = await setup();
    await repo.setSinkTriage(triageId, keyA, 'not_vulnerable');
    await repo.setSinkTriage(triageId, keyB, 'not_vulnerable');
    expect(await vexOf(repo, projectId)).toBe('under_investigation'); // c still undetermined
    await repo.setSinkTriage(triageId, keyC, 'not_vulnerable');
    expect(await vexOf(repo, projectId)).toBe('not_affected');
  });

  it('vulnerable wins over not_vulnerable, and reset → under_investigation', async () => {
    const { repo, projectId, triageId } = await setup();
    await repo.setSinkTriage(triageId, keyA, 'not_vulnerable');
    await repo.setSinkTriage(triageId, keyB, 'vulnerable');
    expect(await vexOf(repo, projectId)).toBe('affected'); // b vulnerable dominates
    await repo.setSinkTriage(triageId, keyB, 'undetermined');
    expect(await vexOf(repo, projectId)).toBe('under_investigation');
  });

  it('supports an incremental comment thread per sink (add many, remove each)', async () => {
    const { repo, triageId } = await setup();
    await repo.addSinkComment(triageId, keyC, 'looks guarded by a size check');
    const c2 = await repo.addSinkComment(triageId, keyC, 'confirmed: rejects >256KiB');
    await repo.addSinkComment(triageId, keyA, 'the real sink');

    let onC = (await repo.getSinkComments(triageId)).filter((c) => c.sinkKey === keyC);
    expect(onC.map((c) => c.body)).toEqual(['confirmed: rejects >256KiB', 'looks guarded by a size check']); // newest first
    expect((await repo.getSinkComments(triageId)).filter((c) => c.sinkKey === keyA)).toHaveLength(1);

    await repo.deleteSinkComment(c2.id);
    onC = (await repo.getSinkComments(triageId)).filter((c) => c.sinkKey === keyC);
    expect(onC.map((c) => c.body)).toEqual(['looks guarded by a size check']);
  });
});
