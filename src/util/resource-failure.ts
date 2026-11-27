/**
 * One vocabulary for "a process in the analysis tree ran out of memory".
 *
 * A scan runs FOUR Node processes and only three of them can die of memory:
 *
 *     orchestrator/server
 *       └── analysis worker            ← V8 cap `MARABOU_MAX_OLD_SPACE_MB`
 *             └── Jelly                ← same cap, delivered via NODE_OPTIONS
 *                   └── approx interpreter  ← `JELLY_APPROX_MAX_OLD_SPACE_MB`
 *
 * From the outside they are almost indistinguishable — every one of them dies with
 * SIGABRT or SIGKILL and leaves the caller holding "no result" — yet the remedy is
 * different for each, and for two of them the remedies are OPPOSITE (raise the cap
 * vs lower the footprint). Before this, the scan log recorded the death but not
 * WHICH process died or what allowance it had, so tuning a host was guesswork.
 *
 * Everything here is pure except `logResourceFailure`, which writes the record.
 */
import os from 'node:os';
import { APPROX_HEAP_MB_ENV, HEAP_MB_ENV, jellyHeapMb, resolveApproxHeapMb, resolveHeapMb } from './heap.js';
import { ACTOR, HOW, appendScanLogRecord, scanLog } from './scan-log.js';
import { logger } from './logger.js';

/** WHICH process ran out. Each has a different allowance and a different knob. */
export type ResourceRole = 'worker' | 'jelly' | 'approx';

/**
 * WHY it ran out. The distinction that matters is whose limit was hit:
 *  - `heap-cap`      the process hit ITS OWN V8 cap and said so. Raise the cap.
 *  - `heap-pressure` it was killed on a time budget while sitting at that cap —
 *                    thrashing GC, not merely slow. More time buys more thrashing.
 *  - `os-oom`        the KERNEL took it: the host ran out. Raising the cap makes
 *                    this strictly worse.
 */
export type ResourceCause = 'heap-cap' | 'heap-pressure' | 'os-oom';

export interface ResourceFailure {
  role: ResourceRole;
  cause: ResourceCause;
  /** Package under analysis, when known — a log file is per package. */
  pkg?: string;
  /** Peak RSS observed for the process, in bytes, when it was sampled. */
  peakRssBytes?: number;
  signal?: string | null;
  exitCode?: number | null;
  /** Free-form extra shown as-is (e.g. the last line the process printed). */
  note?: string;
}

/** Human name of the process, as it appears in the log message. */
const ROLE_NAME: Record<ResourceRole, string> = {
  worker: 'the ANALYSIS WORKER (Marabou; runs the taint pass in-process)',
  jelly: 'the JELLY SUBPROCESS (static analysis / points-to fixpoint)',
  approx: 'the APPROX INTERPRETER (Jelly\'s forked child; force-executes library code)',
};

/** Scan-log actor per role, so the file stays groupable by who did what. */
const ROLE_ACTOR: Record<ResourceRole, string> = {
  worker: ACTOR.worker,
  jelly: ACTOR.jelly,
  approx: ACTOR.jelly,
};

/** The env var that sets THIS process's allowance. */
export function capEnvFor(role: ResourceRole): string {
  return role === 'approx' ? APPROX_HEAP_MB_ENV : HEAP_MB_ENV;
}

/**
 * The allowance THIS process actually had, in MB, and whether it was configured.
 *
 * The approx interpreter is the interesting case: with no cap of its own it
 * INHERITS the analysis cap through `NODE_OPTIONS`, so reporting "not configured"
 * without the inherited number would understate what it was allowed to take.
 */
export function capForRole(
  role: ResourceRole,
  env: NodeJS.ProcessEnv = process.env,
): { mb: number | undefined; configured: boolean; inherited: boolean } {
  if (role === 'approx') {
    const own = resolveApproxHeapMb(env);
    if (own !== undefined) return { mb: own, configured: true, inherited: false };
    return { mb: jellyHeapMb(env), configured: false, inherited: true };
  }
  const configured = resolveHeapMb(env) !== undefined;
  return { mb: jellyHeapMb(env), configured, inherited: false };
}

const mb = (bytes: number): number => Math.round(bytes / 1024 / 1024);

/**
 * The full, self-contained diagnosis: what ran out, what it was allowed, what the
 * host had, and what to change. Written to be readable months later by someone who
 * was not here — that is the whole point of the scan log.
 */
export function describeResourceFailure(
  f: ResourceFailure,
  env: NodeJS.ProcessEnv = process.env,
): { summary: string; remedy: string; detail: Record<string, unknown> } {
  const cap = capForRole(f.role, env);
  const totalMb = mb(os.totalmem());
  const freeMb = mb(os.freemem());
  const capEnv = capEnvFor(f.role);
  const peakMb = f.peakRssBytes === undefined ? undefined : mb(f.peakRssBytes);

  const allowance =
    cap.mb === undefined
      ? `it had Node's host-derived default (no ${capEnv} in effect)`
      : cap.inherited
        ? `it had ${cap.mb} MB — INHERITED from the analysis cap, because ${capEnv} is not set. ` +
          'Until that variable is set the interpreter may claim the whole analysis allowance ' +
          'and compete with its own parent for the host\'s RAM'
        : cap.configured
          ? `it was allowed ${cap.mb} MB (${capEnv}=${cap.mb})`
          : `it was allowed ${cap.mb} MB (Marabou's default; ${capEnv} is not set)`;

  const observed =
    peakMb === undefined ? '' : ` Peak RSS observed: ${peakMb} MB.`;

  const summary =
    `Out of memory in ${ROLE_NAME[f.role]} — ` +
    (f.cause === 'os-oom'
      ? 'the OS out-of-memory killer terminated it, so the HOST ran out of RAM, not just this process.'
      : f.cause === 'heap-pressure'
        ? 'it was killed on its time budget while sitting at its heap ceiling — thrashing GC, not merely slow.'
        : 'V8 hit this process\'s own --max-old-space-size and aborted.') +
    ` At the time, ${allowance}.${observed}` +
    ` Host RAM: ${totalMb} MB total, ${freeMb} MB free.`;

  // The remedies split on WHOSE limit was hit, then on which process it was: a
  // knob that helps the worker does nothing for the interpreter and vice versa.
  const raise = `raise ${capEnv} in .env`;
  const perRole =
    f.role === 'approx'
      ? [
          `set/raise ${APPROX_HEAP_MB_ENV} — but keep it INSIDE the Jelly budget: the ` +
            'interpreter and Jelly peak AT THE SAME TIME (Jelly keeps solving while its ' +
            'child runs), so the pair must fit the host together',
          '--no-approx — sound (approx only ADDS call-graph edges), so the only loss is ' +
            'recall on dynamic code',
          '--app-packages narrows what the interpreter force-executes; a whole private ' +
            'scope is what makes this child expensive',
        ]
      : f.role === 'jelly'
        ? [
            '--max-indirections 3 bounds the points-to fixpoint — this is the single ' +
              'biggest lever, and it only REMOVES edges, so it can downgrade a verdict but ' +
              'never manufacture a false "safe"',
            '--analyze-packages <pkg...> narrows what is analysed',
            '--no-approx: approx drags far more dependency code into the analysis',
          ]
        : [
            '--concurrency 1 analyzes one package at a time',
            'the worker peaks in the TAINT pass — --no-taint or a narrower --taint-scope ' +
              'cuts it directly',
          ];

  const remedy =
    f.cause === 'os-oom'
      ? [
          `Do NOT ${raise}: a higher cap only lets this process climb further before the ` +
            'kernel steps in. Reduce the footprint instead —',
          `  • lower ${HEAP_MB_ENV} so the whole tree stays inside free RAM`,
          ...perRole.map((r) => `  • ${r}`),
          '  • close other memory-heavy programs, or run on a larger machine',
        ].join('\n')
      : [
          `${cap.inherited ? `Set ${capEnv} so this process stops borrowing the analysis's allowance, or ` : `${raise} (`}` +
            `${cap.mb !== undefined && !cap.inherited ? `e.g. ${Math.min(cap.mb * 2, Math.floor(totalMb * 0.7))}) ` : ''}` +
            '— but keep the SUM of the tree\'s caps well under total RAM, or the OS killer ' +
            'takes over and you lose the diagnostic. Options that cost no RAM at all:',
          ...perRole.map((r) => `  • ${r}`),
        ].join('\n');

  const detail: Record<string, unknown> = {
    role: f.role,
    process: ROLE_NAME[f.role],
    cause: f.cause,
    capMb: cap.mb ?? null,
    capEnv,
    capConfigured: cap.configured,
    capInherited: cap.inherited,
    ...(peakMb !== undefined ? { peakRssMb: peakMb } : {}),
    hostTotalMb: totalMb,
    hostFreeMb: freeMb,
    ...(f.signal !== undefined ? { signal: f.signal } : {}),
    ...(f.exitCode !== undefined ? { exitCode: f.exitCode } : {}),
    ...(f.pkg ? { package: f.pkg } : {}),
    ...(f.note ? { note: f.note } : {}),
  };

  return { summary, remedy, detail };
}

/**
 * Record a resource failure in the scan log — and, when the dead process owned a
 * DIFFERENT file than ours, in that file too.
 *
 * `file` is that other file: the worker writes its own log, and when the worker is
 * the process that died it cannot write its own post-mortem. The record has to be
 * appended from outside or the file simply stops mid-step, which says "killed" but
 * not "killed by what, holding how much".
 */
export function logResourceFailure(f: ResourceFailure, file?: string): void {
  const { summary, remedy, detail } = describeResourceFailure(f);
  const entry = {
    level: 'error' as const,
    actor: ROLE_ACTOR[f.role],
    how: HOW.subprocess,
    step: 'resource-exhausted',
    msg: `${summary}\n${remedy}`,
    detail,
  };
  scanLog.write(entry);
  if (file) appendScanLogRecord(file, entry);
  // Also on stderr: the CLI has no other surface, and on the server this lands in
  // the process log next to the failed job.
  logger.error(summary);
}
