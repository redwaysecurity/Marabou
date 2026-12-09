import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { fork } from 'node:child_process';
import os from 'node:os';
import { MarabouError } from '../../core/index.js';
import type { ReachabilityReport } from '../index.js';
import type { ProgressReporter } from '../../util/progress.js';
import type { ChildMessage, PackageAnalysisParams, ParentMessage, StartMessage } from './protocol.js';
import {
  HEAP_MB_ENV,
  HEAP_PRESSURE_ENV,
  heapPressurePolicy,
  resolveHeapMb,
  workerExecArgv,
} from '../../util/heap.js';
import { logResourceFailure } from '../../util/resource-failure.js';
import { startRssSampler } from '../../util/proc-rss.js';
import { logger } from '../../util/logger.js';

/**
 * Runs one per-package analysis and resolves with its typed report, relaying
 * progress via `onProgress`. Injectable so routes/tests can substitute a fake
 * (no real Jelly).
 */
export type ForkRunner = (
  params: PackageAnalysisParams,
  onProgress: ProgressReporter,
  signal?: AbortSignal,
) => Promise<ReachabilityReport>;

/** How long to wait for the child to exit gracefully after a cancel before we
 *  SIGKILL it (its Jelly group is already reaped, so this only reaps the fork). */
const CANCEL_GRACE_MS = 4_000;

/** Resolve the sibling child module with the SAME extension as this file
 * (`.ts` under tsx in dev, `.js` under node in prod). */
function childModulePath(): string {
  const here = fileURLToPath(import.meta.url);
  const ext = path.extname(here);
  return path.join(path.dirname(here), `analyze-one-package${ext}`);
}

/**
 * Default `ForkRunner`: forks `analyze-one-package` in a fresh process so the
 * OS reclaims all of Jelly's memory when it exits. `execArgv` carries the
 * parent's flags (the tsx loader in dev), so the same code path works for both
 * `.ts` (dev) and `.js` (built) children — plus the heap cap configured via
 * `MARABOU_MAX_OLD_SPACE_MB`, which must be an explicit flag: a fork does NOT
 * pick up a cap the parent lacks, and Node's host-derived default (~4 GB) is
 * what aborts a worker on a large app.
 */
export const forkRunner: ForkRunner = (params, onProgress, signal) =>
  new Promise<ReachabilityReport>((resolve, reject) => {
    // The worker's stdout is PIPED and forwarded to stderr, never inherited.
    //
    // The report travels over IPC, so nothing the worker writes to stdout is ever
    // report data — but the CLI's stdout IS the report channel, and inheriting the
    // fd let anything in the worker's process TREE corrupt it. That is not
    // hypothetical: with Jelly running in-process (fused), its `ProcessManager`
    // forks approx children with `stdio: "inherit"`, and those grandchildren write
    // straight to the inherited descriptor. A `process.stdout.write` patch in the
    // worker cannot intercept another process's writes, so the JSON report came out
    // with Jelly's log interleaved into it.
    //
    // Piping keeps the guarantee structural rather than relying on every code path
    // to be well behaved. stderr stays inherited — that is where diagnostics belong.
    const child = fork(childModulePath(), [], {
      stdio: ['ignore', 'pipe', 'inherit', 'ipc'],
      execArgv: workerExecArgv(),
    });
    child.stdout?.pipe(process.stderr);

    let settled = false;
    let aborted = false;
    let result: ReachabilityReport | undefined;
    let failure: MarabouError | undefined;
    let backstop: NodeJS.Timeout | undefined;
    /** Set when OUR memory watchdog stopped the worker (not the user, not the OS). */
    let pressureKilled = false;
    let pressureSustainedMs = 0;

    // Watch the WORKER's resident memory, on both surfaces — this runner is what
    // the CLI orchestrator and the server's job queue both fork, so the Web gets
    // the same protection and the same diagnosis as the CLI.
    //
    // Two things come out of it. The PEAK is evidence: a worker that dies leaves
    // nothing behind (V8 aborts, or the kernel kills it), so the parent has to have
    // recorded how much it was holding. The active WATCHDOG preempts the death: a
    // worker pinned above its heap ceiling is thrashing GC in the taint pass, and
    // waiting for V8 to give up costs minutes and produces the same nothing.
    const pressure = heapPressurePolicy(resolveHeapMb());
    const rss = child.pid
      ? startRssSampler(child.pid, {
          ...(pressure.enabled
            ? {
                pressure: {
                  thresholdBytes: pressure.thresholdBytes,
                  sustainedMs: pressure.sustainedMs,
                  onPressure: ({ rssBytes, sustainedMs }) => {
                    pressureKilled = true;
                    pressureSustainedMs = sustainedMs;
                    logger.warn(
                      `Analysis worker for "${params.package}" has been at its memory ceiling for ` +
                        `${Math.round(sustainedMs / 1000)}s (RSS ${Math.round(rssBytes / 1024 / 1024)} MB ` +
                        `against a ${pressure.capMb} MB heap cap) — stopping it.`,
                    );
                    // Ask first, kill second: the child reaps its own Jelly process
                    // group on abort, and a bare SIGKILL here would orphan it.
                    //
                    // The send is guarded because it races the child's own exit: a
                    // worker that dies between the last sample and this line has a
                    // closed IPC channel, and an unhandled `send` failure surfaces
                    // as the child's 'error' event — which would reject the whole
                    // analysis with "Failed to start analysis worker", a message
                    // about the wrong end of its life.
                    try {
                      child.send({ type: 'cancel' } as ParentMessage, () => {});
                    } catch {
                      /* channel already closed — the exit handler has the truth */
                    }
                    backstop = setTimeout(() => child.kill('SIGKILL'), CANCEL_GRACE_MS);
                  },
                },
              }
            : {}),
        })
      : undefined;

    // Cancellation: ask the child to abort (it kills its Jelly group, then exits),
    // and SIGKILL it after a grace period if it hasn't exited. Since the child
    // reaps the detached Jelly group on abort, no process is left orphaned.
    const onAbort = (): void => {
      aborted = true;
      child.send({ type: 'cancel' } as ParentMessage);
      backstop = setTimeout(() => child.kill('SIGKILL'), CANCEL_GRACE_MS);
    };
    if (signal) {
      if (signal.aborted) onAbort();
      else signal.addEventListener('abort', onAbort, { once: true });
    }
    const cleanup = (): void => {
      if (backstop) clearTimeout(backstop);
      rss?.stop();
      signal?.removeEventListener('abort', onAbort);
    };

    child.on('message', (msg: ChildMessage) => {
      switch (msg.type) {
        case 'phase':
          onProgress.phase(msg.label);
          break;
        case 'progress':
          onProgress.progress(msg.current, msg.total);
          break;
        case 'result':
          result = msg.report;
          break;
        case 'error':
          failure = new MarabouError(msg.message, msg.hint);
          break;
      }
    });

    child.on('error', (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(new MarabouError(`Failed to start analysis worker: ${err.message}`));
    });

    const decide = (code: number | null, exitSignal: NodeJS.Signals | null): void => {
      if (settled) return;
      settled = true;
      cleanup();
      if (result) {
        resolve(result);
        return;
      }
      if (failure) {
        reject(failure);
        return;
      }
      // OUR memory watchdog stopped it. Checked BEFORE `aborted` (the watchdog
      // cancels the child to reap its Jelly group, so both look like a cancel from
      // here) and before the signal-based OOM story below: this is observed
      // evidence — a sustained plateau at the ceiling — not an inference from how
      // the process happened to die.
      if (pressureKilled) {
        const peak = rss?.peakBytes();
        logResourceFailure(
          {
            role: 'worker',
            cause: 'heap-pressure',
            pkg: params.package,
            ...(peak !== undefined ? { peakRssBytes: peak } : {}),
            signal: exitSignal,
            exitCode: code,
            note:
              `RSS stayed above ${Math.round(pressure.thresholdBytes / 1024 / 1024)} MB for ` +
              `${Math.round(pressureSustainedMs / 1000)}s against a ${pressure.capMb} MB heap cap.`,
          },
          params.logFile,
        );
        reject(
          new MarabouError(
            `Analysis worker for "${params.package}" was stopped: it sat at its memory ceiling ` +
              `for ${Math.round(pressureSustainedMs / 1000)}s (thrashing GC, not merely slow).`,
            `A bigger TIME budget would not have helped — the worker was collecting garbage, not ` +
              `making progress. Prefer:\n` +
              `  • --concurrency 1                   analyze one package at a time\n` +
              `  • --max-indirections 3              bound Jelly's fixpoint\n` +
              `  • --no-taint / a narrower --taint-scope   the worker peaks in the taint pass\n` +
              `  • raise ${HEAP_MB_ENV}              only if the host has the RAM to spare\n` +
              `  • ${HEAP_PRESSURE_ENV}=off          to let it run to a real abort instead`,
          ),
        );
        return;
      }
      // Cancelled: the child was aborted/killed on purpose — surface it as a clean
      // cancellation, not the OOM-labeled "exited without a result" below.
      if (aborted) {
        reject(new MarabouError('Analysis cancelled.'));
        return;
      }
      // No result and no reported error: the worker ran out of memory. The two
      // signals mean OPPOSITE things and need opposite remedies, so they must not
      // share a hint:
      //   SIGABRT — V8 hit ITS OWN cap (`FATAL ERROR: Reached heap limit`). The
      //             process asked for more than it was allowed. RAISE the cap.
      //   SIGKILL — the OS OOM killer took it because the HOST ran out of RAM.
      //             Raising the cap here makes it WORSE: the worker would climb
      //             further before the kernel intervenes. LOWER the footprint.
      const oom = code === null || exitSignal === 'SIGKILL' || exitSignal === 'SIGABRT';
      const heapMb = resolveHeapMb();
      const totalGb = (os.totalmem() / 1024 ** 3).toFixed(1);
      const freeGb = (os.freemem() / 1024 ** 3).toFixed(1);
      const capNow =
        heapMb === undefined
          ? `${HEAP_MB_ENV} is not set, so the worker used Node's default heap cap ` +
            `(host-derived, ~${Math.round((os.totalmem() / 1024 ** 3) * 0.25)} GB on this machine)`
          : `${HEAP_MB_ENV}=${heapMb} (${(heapMb / 1024).toFixed(1)} GB) was in effect`;
      const host = `Host RAM: ${totalGb} GB total, ${freeGb} GB free at the time of the failure.`;

      const killedByOs = exitSignal === 'SIGKILL';
      const hint = killedByOs
        ? `The OS OUT-OF-MEMORY KILLER terminated the worker — the whole machine ran out ` +
          `of RAM, not just this process's heap. ${capNow}. ${host}\n` +
          `Do NOT raise ${HEAP_MB_ENV}: a higher cap lets the worker climb further before ` +
          `the kernel steps in. Reduce the footprint instead —\n` +
          `  • --concurrency 1                   analyze one package at a time\n` +
          `  • lower ${HEAP_MB_ENV}              so workers stay well inside free RAM\n` +
          `  • drop --taint-scope full           it descends into EVERY dependency; ` +
          `use the default auto (targeted) or app-only\n` +
          `  • --max-indirections 3              bound Jelly's fixpoint\n` +
          `  • close other memory-heavy programs, or run on a larger machine`
        : `The worker exceeded ITS OWN heap cap (V8 aborted with "Reached heap limit"). ` +
          `${capNow}. ${host}\n` +
          `Raise ${HEAP_MB_ENV} in .env (e.g. ${heapMb ? Math.min(heapMb * 2, Math.floor((os.totalmem() / 1024 ** 2) * 0.7)) : 8192}) ` +
          `— but keep it well under total RAM, or the OS killer takes over instead. ` +
          `Auto-concurrency budgets the raised cap per worker, so raising it lowers parallelism.`;

      // The worker cannot write its own post-mortem — it was aborted by V8 or
      // killed by the kernel, so its log ends mid-step. Append the diagnosis to
      // THAT file (the one the UI serves) as well as to ours, naming which
      // process ran out and what it was allowed to hold.
      if (oom) {
        logResourceFailure(
          {
            role: 'worker',
            cause: killedByOs ? 'os-oom' : 'heap-cap',
            pkg: params.package,
            // The peak is the only quantitative evidence that survives the kill —
            // the worker itself is gone and wrote nothing.
            ...(rss?.peakBytes() !== undefined ? { peakRssBytes: rss.peakBytes()! } : {}),
            signal: exitSignal,
            exitCode: code,
          },
          params.logFile,
        );
      }
      reject(
        new MarabouError(
          `Analysis worker for "${params.package}" exited without a result ` +
            `(code=${code ?? 'null'}, signal=${exitSignal ?? 'none'}).`,
          oom ? hint : undefined,
        ),
      );
    };

    // `exit` can fire BEFORE the last IPC message is delivered: the worker awaits
    // the send callback (the payload reached the kernel pipe) and exits 0, and
    // the parent may observe the exit before it has read that pipe. Deciding on
    // `exit` alone turned a finished analysis into "exited without a result
    // (code=0, signal=none)" — once in 780 corpus analyses (2026-12-04, a
    // react-router job whose scan log ends after a completed pass 2). A clean
    // exit with nothing received waits for `disconnect`, which Node emits only
    // after the channel has drained; everything else (a signal, a non-zero code,
    // a cancel, the watchdog) is decided at once, as before.
    child.on('exit', (code, exitSignal) => {
      if (settled) return;
      const cleanExitNothingReceived = code === 0 && !exitSignal && !result && !failure && !aborted && !pressureKilled;
      if (!cleanExitNothingReceived || !child.connected) {
        decide(code, exitSignal);
        return;
      }
      const grace = setTimeout(() => decide(code, exitSignal), 5_000);
      grace.unref();
      child.once('disconnect', () => {
        clearTimeout(grace);
        // Messages that were in the pipe have been dispatched by now.
        setImmediate(() => decide(code, exitSignal));
      });
    });

    const start: StartMessage = { type: 'start', params };
    child.send(start);
  });
