import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { FastifyInstance } from 'fastify';
import { createServer, type ServerContext } from '../../src/server/index.js';
import { CANCELLED_MESSAGE, JobQueue, type ForkRunner } from '../../src/server/job-queue.js';
import { MAX_BULK_DELETE, removeProjects } from '../../src/server/routes/projects.js';
import { MarabouError } from '../../src/core/index.js';
import { FakeRepo } from './fake-repo.js';

/**
 * Deleting projects — one, or several in one action. What the row deletion alone
 * does not do is pinned here: the debug-log FILES go too, and an analysis still
 * running for a deleted project is cancelled instead of left to finish into nothing.
 */
let app: FastifyInstance;
let repo: FakeRepo;
let logDir: string;

beforeAll(async () => {
  logDir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-projdel-'));
  process.env.MARABOU_LOG_DIR = logDir;
  repo = new FakeRepo();
  app = createServer({ concurrency: 1, logger: false, serveWeb: false }, { repo });
});
afterAll(async () => {
  await app.close();
  await fs.rm(logDir, { recursive: true, force: true });
  delete process.env.MARABOU_LOG_DIR;
});

async function projectWithLog(name: string): Promise<{ id: string; log: string }> {
  const p = await repo.upsertProject(name, `/tmp/${name}`);
  const log = `${name}.ndjson`;
  await fs.writeFile(path.join(logDir, log), '{}\n');
  await repo.createAnalysis(p.id, 'lodash', undefined, log);
  return { id: p.id, log };
}
const exists = (f: string) => fs.stat(path.join(logDir, f)).then(() => true, () => false);
const bulk = (ids: unknown) => app.inject({ method: 'POST', url: '/api/projects/delete', payload: { ids } });

describe('POST /api/projects/delete', () => {
  it('deletes every selected project with its analyses and log files, and leaves the others', async () => {
    const a = await projectWithLog('bulk-a');
    const b = await projectWithLog('bulk-b');
    const keep = await projectWithLog('bulk-keep');

    const res = await bulk([a.id, b.id]);
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.deleted.map((d: { name: string }) => d.name).sort()).toEqual(['bulk-a', 'bulk-b']);
    expect(body.deleted.every((d: { analyses: number }) => d.analyses === 1)).toBe(true);
    expect(body).toMatchObject({ notFound: [], cancelledJobs: 0, logsDeleted: 2 });

    const left = (await repo.listProjects()).map((p) => p.id);
    expect(left).toContain(keep.id);
    expect(left).not.toContain(a.id);
    expect(left).not.toContain(b.id);
    expect(await exists(a.log)).toBe(false);
    expect(await exists(b.log)).toBe(false);
    expect(await exists(keep.log)).toBe(true);
  });

  it('an id that names no project is reported and does not fail the rest', async () => {
    const a = await projectWithLog('bulk-c');
    const ghost = '00000000-0000-4000-8000-000000000000';
    const body = (await bulk([a.id, ghost, 'not-an-id', a.id])).json();
    expect(body.deleted.map((d: { id: string }) => d.id)).toEqual([a.id]);
    expect(body.notFound.sort()).toEqual([ghost, 'not-an-id'].sort());
  });

  it.each([[undefined], [[]], [['']], [[1, 2]], ['one-id']])('rejects a body without a list of ids (%j)', async (ids) => {
    expect((await bulk(ids)).statusCode).toBe(400);
  });

  it('rejects more ids than the bound', async () => {
    const res = await bulk(Array.from({ length: MAX_BULK_DELETE + 1 }, (_, i) => `id-${i}`));
    expect(res.statusCode).toBe(400);
  });
});

describe('DELETE /api/projects/:id', () => {
  it('removes the log files too', async () => {
    const a = await projectWithLog('single-a');
    expect((await app.inject({ method: 'DELETE', url: `/api/projects/${a.id}` })).statusCode).toBe(204);
    expect(await exists(a.log)).toBe(false);
  });
});

describe('removeProjects and running analyses', () => {
  it('cancels the running and queued jobs of the deleted projects, and no one else\'s', async () => {
    const started: string[] = [];
    // Runs until aborted, like the real fork after its Jelly group is killed.
    const runner: ForkRunner = (p, _onProgress, signal) =>
      new Promise((_resolve, reject) => {
        started.push(p.projectPath);
        signal?.addEventListener('abort', () => reject(new MarabouError(CANCELLED_MESSAGE)));
      });
    const queue = new JobQueue(runner, 2);
    const r = new FakeRepo();
    const doomed = await r.upsertProject('doomed', '/tmp/doomed');
    const other = await r.upsertProject('other', '/tmp/other');
    const params = (projectPath: string, pkg: string) => ({ projectPath, package: pkg, includePackages: [], specs: [] });
    const onError = vi.fn();
    const running = queue.enqueue(params(doomed.rootPath, 'lodash'), { onError });
    const survivor = queue.enqueue(params(other.rootPath, 'lodash'));
    const queued = queue.enqueue(params(doomed.rootPath, 'axios'), { onError }); // concurrency 2: waits
    await vi.waitFor(() => expect(started).toHaveLength(2));

    const out = await removeProjects({ repo: r, queue } as unknown as ServerContext, [doomed.id]);
    expect(out.cancelledJobs).toBe(2);
    expect(out.deleted.map((d) => d.name)).toEqual(['doomed']);
    await vi.waitFor(() => expect(queue.get(running)!.finished && queue.get(queued)!.finished).toBe(true));
    expect(onError).toHaveBeenCalledWith(CANCELLED_MESSAGE);
    expect(queue.get(survivor)!.status).toBe('running');
    expect(started).not.toContain('/tmp/doomed-never'); // the queued job never started
    expect(started.filter((p) => p === doomed.rootPath)).toHaveLength(1);
    queue.cancelAll();
  });
});
