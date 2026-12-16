import { EventEmitter } from 'node:events';
import { randomUUID } from 'node:crypto';
import type { ReachabilityReport } from '../reachability/index.js';
import type { ProgressReporter } from '../util/progress.js';
import type { ForkRunner } from '../reachability/per-package/fork-runner.js';
import type { PackageAnalysisParams } from '../reachability/per-package/protocol.js';

/** A single streamed event for a job (relayed to SSE subscribers). */
export type JobEvent =
  | { type: 'phase'; label: string }
  | { type: 'progress'; current: number; total: number }
  // The report is persisted before this fires and the client reloads from the
  // DB — it is NOT carried here (it would pin the whole report, incl. call graph,
  // in `events` for the job's lifetime → memory leak over uptime).
  | { type: 'result' }
  | { type: 'error'; message: string; hint?: string }
  | { type: 'done' };

export type JobStatus = 'queued' | 'running' | 'done' | 'error';

/** Persistence hooks fired on job completion, kept out of the queue itself so
 * it stays storage-agnostic (the route wires these to the repo). */
export interface JobHooks {
  onResult?: (report: ReachabilityReport) => Promise<void> | void;
  onError?: (message: string) => Promise<void> | void;
}

export interface Job {
  id: string;
  package: string;
  /** The analysed project's root path — how a project's jobs are found again (`cancelForProject`). */
  projectPath: string;
  status: JobStatus;
  /** All events emitted so far — replayed to late SSE subscribers. */
  events: JobEvent[];
  emitter: EventEmitter;
  /** True once a terminal ('done') event has been emitted. */
  finished: boolean;
  /** Set while running; aborting it cancels the fork (kills its Jelly group). */
  controller?: AbortController;
}

/** Message surfaced when a job is cancelled by the user (vs a real failure). */
export const CANCELLED_MESSAGE = 'Analysis cancelled.';

/** How long a finished job is kept resident (for a late SSE reconnect to replay)
 *  before it is evicted from the `jobs` map — bounds memory over long uptime. */
const FINISHED_JOB_TTL_MS = 5 * 60_000;

/**
 * In-memory queue that runs per-package analyses with a bounded concurrency (the
 * constructor defaults to 1; the shipped server passes `resolveConcurrency()`) and fans their progress out to SSE subscribers. Each job forks an
 * isolated worker via the injected `ForkRunner`, so memory is reclaimed between
 * jobs — the whole point of running one package at a time.
 */
export class JobQueue {
  private readonly jobs = new Map<string, Job>();
  private readonly pending: Array<{ job: Job; params: PackageAnalysisParams; hooks?: JobHooks }> = [];
  private active = 0;

  constructor(
    private readonly runner: ForkRunner,
    private readonly concurrency = 1,
  ) {}

  /** Enqueue a per-package analysis; returns the created job's id. */
  enqueue(params: PackageAnalysisParams, hooks?: JobHooks): string {
    const job: Job = {
      id: randomUUID(),
      package: params.package,
      projectPath: params.projectPath,
      status: 'queued',
      events: [],
      emitter: new EventEmitter(),
      finished: false,
    };
    // Many SSE clients may attach; lift the default 10-listener cap.
    job.emitter.setMaxListeners(0);
    this.jobs.set(job.id, job);
    this.pending.push({ job, params, ...(hooks ? { hooks } : {}) });
    this.pump();
    return job.id;
  }

  get(id: string): Job | undefined {
    return this.jobs.get(id);
  }

  /**
   * Cancel a job. A RUNNING job is aborted via its `AbortController` — the fork
   * kills its whole Jelly process group (jelly + approx) and exits, so nothing is
   * left orphaned; the resulting rejection flows through `run()`'s catch. A still-
   * QUEUED job is removed from the backlog and terminated directly. Returns false
   * for an unknown or already-finished job.
   */
  cancel(jobId: string): boolean {
    const job = this.jobs.get(jobId);
    if (!job || job.finished) return false;
    if (job.status === 'running') {
      job.controller?.abort();
      return true;
    }
    // Still queued: drop it from pending and finish it here (run() never fires).
    const idx = this.pending.findIndex((p) => p.job.id === jobId);
    const removed = idx >= 0 ? this.pending.splice(idx, 1)[0] : undefined;
    job.status = 'error';
    void removed?.hooks?.onError?.(CANCELLED_MESSAGE);
    this.emit(job, { type: 'error', message: CANCELLED_MESSAGE });
    job.finished = true;
    this.emit(job, { type: 'done' });
    this.scheduleEviction(job.id);
    return true;
  }

  /**
   * Cancel every running or queued job of one project (by its root path). Used
   * when the project is deleted: its analyses' rows are about to go, and a fork
   * left running would spend minutes on a result nothing can store.
   */
  cancelForProject(projectPath: string): number {
    let n = 0;
    for (const [id, job] of [...this.jobs]) if (job.projectPath === projectPath && this.cancel(id)) n++;
    return n;
  }

  /**
   * Cancel every job that is running or still queued. Used on shutdown: each
   * running fork is aborted, which reaps its detached Jelly process group before
   * exiting — without this, stopping the server leaves that group orphaned,
   * because it is deliberately NOT in the server's own process group.
   */
  cancelAll(): number {
    let n = 0;
    for (const id of [...this.jobs.keys()]) if (this.cancel(id)) n++;
    return n;
  }

  private emit(job: Job, event: JobEvent): void {
    job.events.push(event);
    job.emitter.emit('event', event);
  }

  private pump(): void {
    while (this.active < this.concurrency && this.pending.length > 0) {
      const next = this.pending.shift()!;
      void this.run(next.job, next.params, next.hooks);
    }
  }

  private async run(job: Job, params: PackageAnalysisParams, hooks?: JobHooks): Promise<void> {
    this.active++;
    job.status = 'running';
    const controller = new AbortController();
    job.controller = controller;
    const onProgress: ProgressReporter = {
      phase: (label) => this.emit(job, { type: 'phase', label }),
      progress: (current, total) => this.emit(job, { type: 'progress', current, total }),
    };
    try {
      const report = await this.runner(params, onProgress, controller.signal);
      // Persist BEFORE emitting `result`, so a client that reloads on `result`
      // reads the saved record. Persistence failure surfaces as a job error.
      await hooks?.onResult?.(report);
      job.status = 'done';
      this.emit(job, { type: 'result' });
    } catch (err) {
      job.status = 'error';
      const message = err instanceof Error ? err.message : String(err);
      const hint = (err as { hint?: string }).hint;
      await hooks?.onError?.(message);
      this.emit(job, { type: 'error', message, ...(hint ? { hint } : {}) });
    } finally {
      job.finished = true;
      this.emit(job, { type: 'done' });
      this.scheduleEviction(job.id);
      this.active--;
      this.pump();
    }
  }

  /** Evict a finished job from memory after a grace period (late reconnects). */
  private scheduleEviction(jobId: string): void {
    setTimeout(() => this.jobs.delete(jobId), FINISHED_JOB_TTL_MS).unref();
  }
}
