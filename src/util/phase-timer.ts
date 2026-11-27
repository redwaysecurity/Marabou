/**
 * Opt-in wall-clock breakdown for the reachability pipeline, enabled by the
 * `MARABOU_TIMING` env var. Off by default (zero overhead, no output), so normal
 * runs and tests are unaffected and the stdout=report contract is untouched
 * (timing goes to stderr). Used to find where a long single app pass spends its
 * time — closure resolution vs Jelly (call-graph + approx) vs the taint pass.
 */
export interface PhaseTimer {
  /** Record the elapsed time since the previous mark/reset under `label`. */
  mark(label: string): void;
  /** Restart the clock without recording (e.g. after setup, before phase 1). */
  reset(): void;
}

const noop: PhaseTimer = { mark: () => {}, reset: () => {} };

export function phaseTimer(scope = 'reachability'): PhaseTimer {
  if (!process.env.MARABOU_TIMING) return noop;
  let last = process.hrtime.bigint();
  return {
    mark(label: string): void {
      const now = process.hrtime.bigint();
      const secs = Number(now - last) / 1e9;
      last = now;
      process.stderr.write(`  ⏱ [${scope}] ${label}: ${secs.toFixed(1)}s\n`);
    },
    reset(): void {
      last = process.hrtime.bigint();
    },
  };
}
