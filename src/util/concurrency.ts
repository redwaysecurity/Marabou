import os from 'node:os';
import { jobMemoryBudgetBytes } from './heap.js';

/**
 * Realistic peak resident memory of ONE per-package JOB, in bytes.
 *
 * A job is the forked worker AND the Jelly subprocess tree it spawns. Per-package
 * analysis is bounded by design (each fork descends only into a single package's
 * prod dependency path, `includePackages`), so neither side approaches Jelly's
 * 8 GB heap CAP — measured peaks sit in the low GBs. See `jobMemoryBudgetBytes`
 * for why the two are combined with `max` rather than summed.
 *
 * The budget only rises when there is genuinely enough free RAM for that many
 * concurrent jobs, so it is never an OOM regression over the old hard-coded
 * default of 1 (a fork OOM rejects the whole run — see `runPool`).
 *
 * When `MARABOU_MAX_OLD_SPACE_MB` raises a cap the budget FOLLOWS it — otherwise
 * N jobs at the raised cap would overcommit the host, trading a diagnosable heap
 * abort for an OS OOM kill.
 */

/** Never auto-select more than this, regardless of a very large host. */
const AUTO_CONCURRENCY_CAP = 8;

/**
 * A safe default for per-package concurrency, from cores AND free RAM.
 *
 * `min(cores - 1, floor(0.85 * freeRAM / per-job-budget), CAP)`, floored at 1.
 * Leaving a core for the orchestrator/OS and budgeting free RAM per job means
 * a small box stays sequential (== the old default) while a big server
 * parallelizes for free. Overridden by `--concurrency` / `MARABOU_CONCURRENCY`.
 */
export function autoConcurrency(): number {
  const byCores = Math.max(1, (os.cpus()?.length ?? 1) - 1);
  const byRam = Math.max(1, Math.floor((os.freemem() * 0.85) / jobMemoryBudgetBytes()));
  return Math.max(1, Math.min(byCores, byRam, AUTO_CONCURRENCY_CAP));
}

/**
 * The concurrency EVERY surface runs with — the servers (`server/main.ts`,
 * `marabou serve`) and the CLI's per-package orchestration: an explicit setting
 * wins, else `MARABOU_CONCURRENCY`, else `autoConcurrency()`.
 *
 * Exists because the front doors had drifted apart: `server/main.ts` read the env
 * var and fell back to `autoConcurrency()`, while the `marabou serve` subcommand
 * carried a hard-coded default of 1 and consulted neither — so the same server,
 * started two ways, used a different amount of the machine. `marabou reachability`
 * drifted the same way later (it ignored the env var while its log told the user to
 * set it). The rule is flag > env > auto, exactly like `--database-url`.
 *
 * An explicit value is trusted (the operator asked for it) but must be a positive
 * integer; anything else is a typo and falls through to the auto policy rather
 * than silently becoming `NaN` — which `JobQueue` would read as "never run a job".
 */
export function resolveConcurrency(
  explicit?: number,
  env: NodeJS.ProcessEnv = process.env,
): number {
  const fromEnv = env.MARABOU_CONCURRENCY ? Number(env.MARABOU_CONCURRENCY) : undefined;
  return validConcurrency(explicit) ?? validConcurrency(fromEnv) ?? autoConcurrency();
}

/** Which rule of `resolveConcurrency` decided — for an honest log line. */
export function concurrencySource(
  explicit?: number,
  env: NodeJS.ProcessEnv = process.env,
): 'flag' | 'env' | 'auto' {
  if (validConcurrency(explicit) !== undefined) return 'flag';
  const fromEnv = env.MARABOU_CONCURRENCY ? Number(env.MARABOU_CONCURRENCY) : undefined;
  return validConcurrency(fromEnv) !== undefined ? 'env' : 'auto';
}

function validConcurrency(n: number | undefined): number | undefined {
  return n !== undefined && Number.isFinite(n) && Number.isInteger(n) && n >= 1 ? n : undefined;
}
