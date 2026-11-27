/**
 * Memory watchdog — warn BEFORE the OS kills us.
 *
 * There are two ways an analysis dies for memory, and only one of them can report
 * itself:
 *
 *  - **V8 heap cap** (`FATAL ERROR: Reached heap limit` → SIGABRT). The process
 *    exceeded its OWN limit. Node prints the error, and for a forked worker the
 *    parent turns it into an actionable message.
 *  - **OS OOM killer** (SIGKILL). The whole machine ran out of RAM. SIGKILL cannot
 *    be caught, cannot be handled, and leaves NOTHING behind — the user sees the
 *    process vanish and a shell exit code of 137, with no explanation. Observed on
 *    a real run: `--taint-scope full` on a 895-package web app climbed to 7.9 GB
 *    RSS on a 15 GB host and was killed mid-analysis, printing nothing at all.
 *
 * Since the second case can never be reported after the fact, this reports it
 * BEFORE: it samples the process's own RSS against total host memory and warns as
 * it enters the danger zone. The warning is what survives the kill.
 *
 * Deliberately cheap and quiet: one `process.memoryUsage.rss()` call per interval
 * (no allocation), an unref'd timer so it never keeps the process alive, and each
 * threshold fires at most once so a long run cannot spam the log.
 */
import os from 'node:os';
import { logger } from './logger.js';

/** Fractions of TOTAL host RAM at which to warn, in ascending order. */
const THRESHOLDS = [0.55, 0.75, 0.9] as const;

const SAMPLE_MS = 3_000;

export interface MemoryWatchdog {
  /** Stop sampling. Safe to call more than once. */
  stop(): void;
}

/** A no-op watchdog, for callers that disable monitoring. */
const NOOP: MemoryWatchdog = { stop() {} };

/**
 * Start watching this process's memory footprint.
 *
 * `context` names what is running (e.g. the taint scope) so the warning can point
 * at the specific knob that is likely responsible rather than giving generic
 * advice.
 */
export function startMemoryWatchdog(context: string, opts: { enabled?: boolean } = {}): MemoryWatchdog {
  if (opts.enabled === false) return NOOP;
  const totalBytes = os.totalmem();
  if (!Number.isFinite(totalBytes) || totalBytes <= 0) return NOOP;

  let nextThreshold = 0;
  const totalGb = totalBytes / 1024 ** 3;

  const timer = setInterval(() => {
    // `memoryUsage.rss()` is the cheap variant — it does not build the full usage
    // object, so sampling every few seconds costs effectively nothing.
    const rss = process.memoryUsage.rss();
    const fraction = rss / totalBytes;
    while (nextThreshold < THRESHOLDS.length && fraction >= THRESHOLDS[nextThreshold]!) {
      const pct = Math.round(THRESHOLDS[nextThreshold]! * 100);
      nextThreshold++;
      logger.warn(
        `Memory: ${(rss / 1024 ** 3).toFixed(1)} GB of ${totalGb.toFixed(1)} GB host RAM ` +
          `(>${pct}%) during ${context}. ` +
          (nextThreshold === THRESHOLDS.length
            ? 'The OS may kill this process WITHOUT any error message (exit code 137). ' +
              'If that happens, reduce the analysis footprint — see the options below.'
            : 'Watch for an out-of-memory kill.'),
      );
      // Only spell out the remedies once, at the first threshold, so a long run
      // stays readable.
      if (nextThreshold === 1) {
        logger.warn(
          'To reduce it: --concurrency 1 · avoid --taint-scope full (it descends into ' +
            'EVERY dependency; include-packages is targeted) · --max-indirections 3 · ' +
            'or run on a machine with more RAM.',
        );
      }
    }
  }, SAMPLE_MS);
  // Never hold the process open for the sake of monitoring.
  timer.unref?.();

  return {
    stop() {
      clearInterval(timer);
    },
  };
}
