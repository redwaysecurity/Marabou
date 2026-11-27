import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { FastifyInstance } from 'fastify';
import { createServer } from '../../src/server/index.js';
import { openScanLog } from '../../src/util/scan-log.js';
import { analysisLogName } from '../../src/server/scan-logs.js';
import { FakeRepo } from './fake-repo.js';

/**
 * The log route reads the FILESYSTEM, so these tests point MARABOU_LOG_DIR at a
 * temp directory and write real files. The cases that matter are the ones where
 * the row and the file DISAGREE — a log that was pruned, an analysis that never
 * had one — because those are the states a database-backed log could not have
 * and must therefore be reported as data, not as an error.
 */
let app: FastifyInstance;
let repo: FakeRepo;
let logDir: string;
let projectId: string;

beforeAll(async () => {
  logDir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-logroute-'));
  process.env.MARABOU_LOG_DIR = logDir;
  repo = new FakeRepo();
  app = createServer({ concurrency: 1, logger: false, serveWeb: false }, { repo });
  projectId = (await repo.upsertProject('app', '/tmp/app')).id;
});

afterAll(async () => {
  await app.close();
  await fs.rm(logDir, { recursive: true, force: true });
  delete process.env.MARABOU_LOG_DIR;
});

describe('GET /api/analyses/:id/log', () => {
  it('404s for an analysis that does not exist', async () => {
    const res = await app.inject({ url: '/api/analyses/00000000-0000-0000-0000-000000000000/log' });
    expect(res.statusCode).toBe(404);
  });

  it('reports "no log" as data, with a reason, when the row names none', async () => {
    const id = await repo.createAnalysis(projectId, 'lodash');
    const res = await app.inject({ url: `/api/analyses/${id}/log` });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.available).toBe(false);
    expect(body.package).toBe('lodash');
    expect(body.reason).toMatch(/short-circuited|before debug logging/i);
  });

  it('reports a PRUNED log as unavailable rather than as an empty one', async () => {
    // The row names a file that is not on disk — exactly what retention leaves behind.
    const id = await repo.createAnalysis(projectId, 'axios', undefined, 'gone.ndjson');
    const body = (await app.inject({ url: `/api/analyses/${id}/log` })).json();
    expect(body.available).toBe(false);
    expect(body.reason).toMatch(/no longer on disk/i);
  });

  it('serves the deduplicated digest, with counts and the raw first occurrence', async () => {
    const id = await repo.createAnalysis(projectId, 'form-data', undefined, undefined);
    const name = analysisLogName(id);
    const sink = openScanLog(path.join(logDir, name), { package: 'form-data' });
    sink.write({ level: 'warn', actor: 'jelly', how: 'subprocess', msg: 'Warning: Dynamic property read at /a/b.js:1:1' });
    sink.write({ level: 'warn', actor: 'jelly', how: 'subprocess', msg: 'Warning: Dynamic property read at /c/d.js:9:2' });
    sink.write({
      level: 'step',
      actor: 'jelly',
      how: 'subprocess',
      step: 'jelly-invoke',
      msg: 'Jelly invocation',
      detail: { commandLine: 'node main.js -b /app --approx' },
    });
    sink.close();
    // FakeRepo has no UPDATE for log_path; re-create with the name now that we have it.
    const analysisId = await repo.createAnalysis(projectId, 'form-data', undefined, name);

    const body = (await app.inject({ url: `/api/analyses/${analysisId}/log` })).json();
    expect(body.available).toBe(true);
    // 4 records (header + 3), collapsing the two identical warnings into one.
    expect(body.digest.total).toBe(4);
    expect(body.digest.distinct).toBe(3);

    const warn = body.digest.entries.find((e: { level: string }) => e.level === 'warn');
    expect(warn.count).toBe(2);
    expect(warn.sample).toBe('Warning: Dynamic property read at /a/b.js:1:1');

    const jelly = body.digest.entries.find((e: { step?: string }) => e.step === 'jelly-invoke');
    expect(jelly.detail.commandLine).toBe('node main.js -b /app --approx');
    void id;
  });

  it('serves the whole file as a text download under ?format=raw', async () => {
    const tmpId = await repo.createAnalysis(projectId, 'tar');
    const name = analysisLogName(tmpId);
    const sink = openScanLog(path.join(logDir, name));
    sink.write({ level: 'error', actor: 'jelly', msg: "Error: Unable to resolve module 'expo'" });
    sink.close();
    const analysisId = await repo.createAnalysis(projectId, 'tar', undefined, name);

    const res = await app.inject({ url: `/api/analyses/${analysisId}/log?format=raw` });
    expect(res.statusCode).toBe(200);
    expect(res.headers['content-type']).toMatch(/text\/plain/);
    expect(res.headers['content-disposition']).toMatch(/attachment; filename=".*tar.*\.log"/);
    expect(res.body).toContain("Error: Unable to resolve module 'expo'");
  });

  it('refuses to resolve a stored name that is not a plain basename', async () => {
    // The name reaches the filesystem from a database row that a route wrote;
    // a traversal must read as "not available", never as a file outside the dir.
    const id = await repo.createAnalysis(projectId, 'evil', undefined, '../../../etc/passwd');
    const body = (await app.inject({ url: `/api/analyses/${id}/log` })).json();
    expect(body.available).toBe(false);
  });
});
