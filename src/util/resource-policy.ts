/**
 * ONE resource policy for every Marabou entry point.
 *
 * Marabou has three front doors — the CLI (`marabou reachability`), the CLI's own
 * `serve`, and the standalone server entry (`npm run serve` / `scripts/marabou.sh`)
 * — and all three end up running the SAME forked analysis. Before this module each
 * one adopted the memory settings on its own, and they had drifted:
 *
 *  - `cli.ts` re-exec'd itself with `--max-old-space-size` (correct: the CLI runs
 *    the shared taint pass in-process), and did so even for `serve`, where the
 *    analysis never runs in this process and re-exec'ing a LISTENING process costs
 *    a doubled process tree and complicates signal handling.
 *  - `server/main.ts` adopted the cap for its workers and sized the pool with
 *    `autoConcurrency()`, honouring `MARABOU_CONCURRENCY`.
 *  - `cli.ts serve` did NEITHER for concurrency: it carried a hard-coded default of
 *    1, so the same server started through the CLI ran strictly sequentially and
 *    ignored `MARABOU_CONCURRENCY` — a silent, surface-dependent difference in how
 *    much of the machine an analysis was allowed to use.
 *
 * The policy itself lives in `heap.ts` (what the numbers mean) and `concurrency.ts`
 * (how many jobs fit). This module only decides WHICH of the two shapes an entry
 * point needs, so that adding a fourth front door is one call, not four rules.
 *
 * Two shapes, and the difference is not cosmetic:
 *
 *  - `orchestrator` — this process will itself hold an analysis (the CLI's shared
 *    taint pass peaks here). A process cannot raise its own heap cap after start,
 *    so the cap must be applied by RE-EXEC.
 *  - `supervisor`   — this process only forks analyses (both servers). The cap is
 *    normalized into the environment, where `workerExecArgv` and `autoConcurrency`
 *    read it; the supervisor's own heap never holds an analysis, so re-exec'ing it
 *    would buy nothing.
 */
import { logger } from './logger.js';
import {
  adoptApproxHeapCap,
  adoptHeapCapForWorkers,
  applyHeapCapFromEnv,
} from './heap.js';

/** Which shape of process is adopting the policy (see the module comment). */
export type ResourceRoleMode = 'orchestrator' | 'supervisor';

export interface AppliedResourcePolicy {
  mode: ResourceRoleMode;
  /** Analysis heap cap in MB, or `undefined` when unset (Node's default). */
  heapMb: number | undefined;
  /** Approx-interpreter heap cap in MB, or `undefined` when it inherits. */
  approxHeapMb: number | undefined;
}

/**
 * Adopt the memory settings for this process. Call ONCE, before any analysis and
 * before `resolveConcurrency` — the pool is sized from the cap this normalizes
 * into `process.env`.
 *
 * `argv` is only used by the `orchestrator` mode's re-exec (it forwards it), and
 * defaults to the real one.
 *
 * NOTE this never returns from `applyHeapCapFromEnv` when a re-exec happens: that
 * function exits the parent after mirroring the child's status.
 */
export function applyResourcePolicy(
  mode: ResourceRoleMode,
  argv: string[] = process.argv,
): AppliedResourcePolicy {
  const heapMb =
    mode === 'orchestrator'
      ? (applyHeapCapFromEnv(argv), heapFromEnv())
      : adoptHeapCapForWorkers();
  // The interpreter's cap only has to be PRESENT in the environment Jelly is
  // spawned with — Marabou never applies it to itself — so it needs no re-exec and
  // is identical in both modes.
  const approxHeapMb = adoptApproxHeapCap();
  return { mode, heapMb, approxHeapMb };
}

/** The cap `applyHeapCapFromEnv` normalized into the environment, if any. */
function heapFromEnv(): number | undefined {
  // Re-read rather than re-resolve: `applyHeapCapFromEnv` has already written the
  // resolved value (environment or `.env`) back into `process.env`, and reading it
  // again there is the one place both modes agree on.
  const raw = process.env.MARABOU_MAX_OLD_SPACE_MB;
  if (!raw) return undefined;
  const mb = Number(raw);
  return Number.isFinite(mb) ? mb : undefined;
}

/** Log what was adopted, for the surfaces that report their configuration. */
export function logResourcePolicy(p: AppliedResourcePolicy, concurrency: number): void {
  if (p.heapMb !== undefined) logger.info(`Analysis heap cap: ${p.heapMb} MB per worker.`);
  if (p.approxHeapMb !== undefined) logger.info(`Approx interpreter heap cap: ${p.approxHeapMb} MB.`);
  logger.info(`Analysis concurrency: ${concurrency}.`);
}
