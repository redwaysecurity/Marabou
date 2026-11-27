/**
 * Resident memory of ANOTHER process, sampled from `/proc`.
 *
 * `process.memoryUsage.rss()` answers only for the CURRENT process, which is why
 * `memory-watchdog.ts` can watch the orchestrator but not the Jelly subprocess.
 * Jelly is routinely the biggest process in the tree, and when it dies the only
 * evidence left is what the parent recorded before the kill — so the parent has to
 * do the recording.
 *
 * Why this is needed at all: a process that is thrashing GC just under its heap cap
 * looks EXACTLY like a slow one from the outside. It prints nothing (V8 only reports
 * once it gives up), and when Marabou's watchdog kills it the signal is SIGKILL —
 * the same signal the OS OOM killer uses. Measured on a real app: Jelly sat at
 * 10 602 MB against a 10 240 MB cap and was reported as a plain `timeout`, sending
 * the analyst to raise a time budget that was never the problem. The peak RSS is the
 * missing evidence.
 *
 * Linux-only by construction (`/proc`). Everywhere else this returns `undefined` and
 * every caller degrades to the behaviour it had before this existed — a missing
 * reading must never be mistaken for a low one.
 */
import { readFileSync } from 'node:fs';

/**
 * Resident set size of `pid` in bytes, or `undefined` when it cannot be read
 * (not Linux, process already gone, permissions).
 *
 * Reads `VmRSS` from `/proc/<pid>/status` rather than `/proc/<pid>/statm`: statm
 * counts PAGES, so it would need the kernel page size, which is 4 KiB on x86-64 but
 * may be 16 KiB or 64 KiB on arm64 — a silent 4–16× error on the platforms where we
 * guessed wrong. `VmRSS` is reported in kB explicitly.
 */
export function readRssBytes(pid: number): number | undefined {
  let text: string;
  try {
    text = readFileSync(`/proc/${pid}/status`, 'utf8');
  } catch {
    return undefined;
  }
  const m = /^VmRSS:\s+(\d+)\s+kB$/m.exec(text);
  if (!m) return undefined;
  const kb = Number(m[1]);
  return Number.isFinite(kb) ? kb * 1024 : undefined;
}

/** Tracks the high-water mark of a process's RSS. Stop is idempotent. */
export interface RssSampler {
  /** Highest RSS seen, in bytes; `undefined` if nothing could ever be read. */
  peakBytes(): number | undefined;
  /**
   * How long the process has been continuously at or above the pressure
   * threshold, in ms; 0 when it is below it or no threshold was configured.
   *
   * Kept as EVIDENCE even when no kill is armed: "it spent 4 minutes pinned at its
   * ceiling" is what separates a memory-bound run from a merely slow one after the
   * fact, and it costs nothing to record.
   */
  sustainedPressureMs(): number;
  stop(): void;
}

/**
 * An active memory watchdog: kill the process when it stays in a critical memory
 * region long enough that its death is no longer in doubt.
 *
 * `thresholdBytes` is compared against RSS, and `sustainedMs` is how long it must
 * stay there CONTINUOUSLY — one sample above the line proves nothing (a transient
 * peak before a successful major GC is normal), a sustained plateau at the ceiling
 * is a process that is spending its time collecting rather than working.
 */
export interface RssPressureWatch {
  thresholdBytes: number;
  sustainedMs: number;
  /** Called ONCE, when the condition first holds. */
  onPressure: (info: { rssBytes: number; sustainedMs: number }) => void;
}

export interface RssSamplerOptions {
  intervalMs?: number;
  pressure?: RssPressureWatch;
}

const NOOP: RssSampler = { peakBytes: () => undefined, sustainedPressureMs: () => 0, stop() {} };

/**
 * Sample `pid`'s RSS until stopped, keeping the peak.
 *
 * Samples the named process ONLY, not its descendants, and that is the right grain
 * for the question it answers: "was THIS process near ITS OWN heap cap?" Jelly's
 * `--approx` interpreter runs in a separate child with a separate cap and a separate
 * failure mode, so folding it in here would blur the very distinction the reading
 * exists to make.
 *
 * The timer is `unref`'d so it can never hold the process open, and one small
 * `/proc` read every few seconds is cheap enough to leave on unconditionally.
 */
export function startRssSampler(
  pid: number,
  opts: RssSamplerOptions | number = {},
): RssSampler {
  // Back-compat: the original signature was `(pid, intervalMs)`.
  const { intervalMs = 2_000, pressure } = typeof opts === 'number' ? { intervalMs: opts } : opts;
  let peak: number | undefined;
  /** Timestamp of the first sample in the CURRENT run above the threshold. */
  let pressureSince: number | undefined;
  let sustained = 0;
  let fired = false;
  let timer: NodeJS.Timeout | undefined;

  const sample = (): void => {
    const rss = readRssBytes(pid);
    if (rss === undefined) return; // process gone / not Linux — never read as "low"
    if (peak === undefined || rss > peak) peak = rss;
    if (!pressure) return;
    if (rss < pressure.thresholdBytes) {
      // Dropped back below the line: the plateau is broken, so the clock restarts.
      // This is what keeps a single spike from ever tripping the kill.
      pressureSince = undefined;
      sustained = 0;
      return;
    }
    const now = Date.now();
    pressureSince ??= now;
    sustained = now - pressureSince;
    if (fired || sustained < pressure.sustainedMs) return;
    fired = true;
    // Stop sampling before handing over: the callback typically kills the process,
    // and continuing to poll a dead pid is pointless.
    if (timer) clearInterval(timer);
    pressure.onPressure({ rssBytes: rss, sustainedMs: sustained });
  };

  sample(); // take one immediately: a short-lived process may never see a tick
  if (peak === undefined) return NOOP; // not Linux, or the pid is already gone
  timer = setInterval(sample, intervalMs);
  timer.unref?.();
  return {
    peakBytes: () => peak,
    sustainedPressureMs: () => sustained,
    stop() {
      if (timer) clearInterval(timer);
    },
  };
}
