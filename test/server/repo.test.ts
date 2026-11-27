import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { ReachabilityReport } from '../../src/reachability/index.js';
import { createDb } from '../../src/server/db/index.js';
import { DrizzleRepo } from '../../src/server/repo.js';

/**
 * Real Postgres integration for the persistence boundary. OPT-IN: skipped
 * unless TEST_DATABASE_URL is set (keeps `npm test` green offline). Run against
 * the docker-compose DB with a migrated schema:
 *   TEST_DATABASE_URL=postgres://marabou:marabou@localhost:5432/marabou npx vitest run test/server/repo.test.ts
 */
const url = process.env.TEST_DATABASE_URL;
const fixture = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures/rn-vulnerable-app');

const report: ReachabilityReport = {
  project: fixture,
  generatedAt: '2026-01-01T00:00:00Z',
  entryPoints: ['index.js'],
  scopeMode: 'include-packages',
  analysisReduced: true,
  includedPackages: ['lodash'],
  jelly: { analysisErrors: 0, analysisWarnings: 0, reachablePackages: 1, reachableUnresolvedCalls: 0, truncated: false, approx: false },
  specCount: 1,
  applicableSpecCount: 1,
  summary: { reachable: 1, 'used-in-app': 0, unknown: 0, 'not-reachable': 0 },
  findings: [
    {
      advisoryId: 'GHSA-repo-test',
      package: 'lodash',
      verdict: 'reachable',
      reason: 'reachable',
      targets: [],
      aliases: ['CVE-x'],
      versionRange: '<4.17.21',
      vulnerableSymbol: '_.template',
      installedVersions: ['4.17.15'],
    },
  ],
};

describe.skipIf(!url)('DrizzleRepo (real Postgres)', () => {
  let close: () => Promise<void>;
  let repo: DrizzleRepo;
  let rootPath: string;

  beforeAll(() => {
    const conn = createDb(url!);
    close = conn.close;
    repo = new DrizzleRepo(conn.db);
    rootPath = `/tmp/marabou-repo-test-${Date.now()}`;
  });
  afterAll(async () => {
    await close();
  });

  it('persists an analysis, exposes the finding, and triages it with history', async () => {
    const project = await repo.upsertProject('repo-test', rootPath);
    const analysisId = await repo.createAnalysis(project.id, 'lodash');
    await repo.completeAnalysis(analysisId, report);

    const vulns = await repo.listVulnerabilities(project.id);
    const row = vulns.find((v) => v.advisoryId === 'GHSA-repo-test');
    expect(row?.verdict).toBe('reachable');
    expect(row?.vexStatus).toBe('under_investigation');

    await repo.setTriage(row!.triageId, 'affected', 'confirmed');
    const after = await repo.listVulnerabilities(project.id);
    expect(after.find((v) => v.advisoryId === 'GHSA-repo-test')?.vexStatus).toBe('affected');

    const history = await repo.getTriageHistory(row!.triageId);
    expect(history[0]?.vexStatus).toBe('affected');

    const detail = await repo.getFinding(row!.findingId);
    expect(detail?.advisoryId).toBe('GHSA-repo-test');
  });

  it('completeAnalysis is idempotent — re-running does not duplicate findings', async () => {
    const project = await repo.upsertProject('repo-idempotent', `${rootPath}-idem`);
    const analysisId = await repo.createAnalysis(project.id, 'lodash');
    await repo.completeAnalysis(analysisId, report);
    // Re-run the SAME completion (a retry): the transaction clears prior findings
    // for the analysis first, so the finding count stays 1, not 2.
    await repo.completeAnalysis(analysisId, report);
    const rows = (await repo.listVulnerabilities(project.id)).filter(
      (v) => v.advisoryId === 'GHSA-repo-test',
    );
    expect(rows).toHaveLength(1);
  });
});
