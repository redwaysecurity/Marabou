import { describe, expect, it, vi } from 'vitest';
import { JobQueue, CANCELLED_MESSAGE, type ForkRunner, type JobEvent } from '../../src/server/job-queue.js';
import { MarabouError } from '../../src/core/index.js';
import type { PackageAnalysisParams } from '../../src/reachability/per-package/protocol.js';

const params = (pkg: string): PackageAnalysisParams => ({
  projectPath: '/p',
  package: pkg,
  includePackages: [],
  specs: [],
});

async function until(cond: () => boolean, ms = 1000): Promise<void> {
  const start = Date.now();
  while (!cond() && Date.now() - start < ms) await new Promise((r) => setTimeout(r, 5));
  if (!cond()) throw new Error('timeout waiting for condition');
}

describe('JobQueue.cancel', () => {
  it('aborts a RUNNING job via the signal and finishes it as cancelled', async () => {
    // A runner that starts, then rejects only when its abort signal fires — the
    // real fork-runner does the same after killing the Jelly process group.
    const runner: ForkRunner = (_p, onProgress, signal) =>
      new Promise((_resolve, reject) => {
        onProgress.phase('running');
        signal?.addEventListener('abort', () => reject(new MarabouError(CANCELLED_MESSAGE)));
      });
    const onError = vi.fn();
    const queue = new JobQueue(runner, 1);
    const jobId = queue.enqueue(params('lodash'), { onError });
    const job = queue.get(jobId)!;
    const events: JobEvent[] = [...job.events];
    job.emitter.on('event', (e) => events.push(e));

    await until(() => job.status === 'running');
    expect(queue.cancel(jobId)).toBe(true);
    await until(() => job.finished);

    expect(job.status).toBe('error');
    expect(events.some((e) => e.type === 'error' && e.message === CANCELLED_MESSAGE)).toBe(true);
    expect(events.at(-1)?.type).toBe('done');
    expect(onError).toHaveBeenCalledWith(CANCELLED_MESSAGE);
  });

  it('cancels a QUEUED job without ever running it', async () => {
    let forks = 0;
    const runner: ForkRunner = () => {
      forks++;
      return new Promise(() => {}); // the first job hangs, keeping the slot busy
    };
    const queue = new JobQueue(runner, 1);
    queue.enqueue(params('a')); // occupies the only slot
    const onError = vi.fn();
    const secondId = queue.enqueue(params('b'), { onError }); // stays queued
    const job2 = queue.get(secondId)!;
    expect(job2.status).toBe('queued');
    const events: JobEvent[] = [];
    job2.emitter.on('event', (e) => events.push(e));

    expect(queue.cancel(secondId)).toBe(true);
    expect(job2.status).toBe('error');
    expect(job2.finished).toBe(true);
    expect(events.some((e) => e.type === 'error' && e.message === CANCELLED_MESSAGE)).toBe(true);
    expect(events.at(-1)?.type).toBe('done');
    expect(forks).toBe(1); // only the first job ever forked
    expect(onError).toHaveBeenCalledWith(CANCELLED_MESSAGE);
  });

  it('returns false for an unknown or already-finished job', async () => {
    const runner: ForkRunner = () => Promise.reject(new MarabouError('boom'));
    const queue = new JobQueue(runner, 1);
    expect(queue.cancel('nope')).toBe(false);
    const jobId = queue.enqueue(params('a'));
    const job = queue.get(jobId)!;
    await until(() => job.finished);
    expect(queue.cancel(jobId)).toBe(false); // already finished
  });
});

/**
 * Shutdown must take the analyses down with the server. Each fork holds a Jelly
 * process group that is DETACHED on purpose — so a signal sent to the server's own
 * process group never reaches it, and it kept running for hours after the server
 * was stopped (measured: five orphaned `approx` processes, two still burning CPU).
 * Cancelling is what makes each fork reap its group before exiting.
 */
describe('JobQueue.cancelAll (shutdown)', () => {
  it('cancels the running job AND the ones still queued', async () => {
    const started: string[] = [];
    const runner: ForkRunner = (p, onProgress, signal) =>
      new Promise((_resolve, reject) => {
        started.push(p.package);
        onProgress.phase('running');
        signal?.addEventListener('abort', () => reject(new MarabouError(CANCELLED_MESSAGE)));
      });
    const queue = new JobQueue(runner, 1); // serialised: one runs, two wait
    const ids = ['a', 'b', 'c'].map((pkg) => queue.enqueue(params(pkg)));
    await until(() => started.length === 1);

    expect(queue.cancelAll()).toBe(3);
    for (const id of ids) await until(() => queue.get(id)!.finished);

    for (const id of ids) expect(queue.get(id)!.status).toBe('error');
    // The queued ones must never have been handed to a fork after the cancel.
    expect(started).toEqual(['a']);
  });

  it('is a no-op when nothing is in flight, and never throws', () => {
    const queue = new JobQueue(async () => ({}) as never, 1);
    expect(queue.cancelAll()).toBe(0);
  });
});
