import v8 from 'node:v8';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import url from 'node:url';
import { spawnSync } from 'node:child_process';
import { logger } from './logger.js';

/**
 * Env var setting the V8 old-space (heap) cap of an ANALYSIS WORKER, in MB.
 *
 * Analysis memory is dominated by the two Jelly passes, and the taint pass runs
 * IN-PROCESS inside the worker — so when the heap cap is reached V8 aborts the
 * whole worker (`FATAL ERROR: Reached heap limit` → SIGABRT), which surfaces as
 * a failed analysis. Node's default cap depends on the host (~4 GB on a 16 GB
 * machine) and is NOT enough for a large app: a 1500-file Next.js closure
 * exceeds it. Raising it is the supported fix, hence a user-facing setting.
 *
 * Read from the environment (`.env` is exported by `scripts/marabou.sh`, so the
 * server and every worker it forks inherit it). Unset = keep Node's default,
 * i.e. behavior is unchanged unless the user opts in.
 */
export const HEAP_MB_ENV = 'MARABOU_MAX_OLD_SPACE_MB';

/** Below this a worker cannot complete even a small analysis — reject as a typo. */
const MIN_HEAP_MB = 512;

/**
 * Env var setting the V8 old-space cap of the APPROX INTERPRETER, in MB.
 *
 * The interpreter is a GRANDCHILD: Marabou spawns Jelly, Jelly forks it, and it
 * loads and force-executes the app's real dependency tree. It needs a knob of its
 * own because the cap Marabou delivers to Jelly travels in `NODE_OPTIONS`, which
 * applies to EVERY Node process in the tree — so the interpreter inherited the
 * analysis's whole allowance and could compete with its own parent for the host's
 * RAM. The Jelly fork reads this variable in `approxExecArgv` and overrides the
 * inherited cap for that child only.
 *
 * Unset = inherit (the historical behaviour, unchanged).
 */
export const APPROX_HEAP_MB_ENV = 'JELLY_APPROX_MAX_OLD_SPACE_MB';

/**
 * The configured approx-interpreter cap in MB, or `undefined` when unset/invalid.
 *
 * Same contract as `resolveHeapMb`: an invalid value warns and is ignored, never
 * fatal — a typo must not stop an analysis, and inheriting is the behaviour that
 * predates the setting.
 */
export function resolveApproxHeapMb(env: NodeJS.ProcessEnv = process.env): number | undefined {
  const raw = env[APPROX_HEAP_MB_ENV]?.trim();
  if (!raw) return undefined;
  const mb = Number(raw);
  if (!Number.isFinite(mb) || !Number.isInteger(mb) || mb < MIN_HEAP_MB) {
    if (!warnedApprox) {
      warnedApprox = true;
      logger.warn(
        `${APPROX_HEAP_MB_ENV}="${raw}" is not a valid heap size — expected an integer ` +
          `number of MB >= ${MIN_HEAP_MB} (e.g. 2048). Ignoring it; the approx interpreter ` +
          'will inherit the analysis heap cap.',
      );
    }
    return undefined;
  }
  return mb;
}

/**
 * Sentinel marking the re-executed child (see `applyHeapCapFromEnv`). Its only
 * job is to make a re-exec loop impossible: the child never re-execs again,
 * whatever its cap turns out to be.
 */
const REEXEC_ENV = 'MARABOU_HEAP_REEXEC';

/**
 * Peak RSS of a worker over its heap cap: V8's cap covers the old space only,
 * while the OS accounts code, stacks, buffers and external allocations too.
 * Measured on a real failing run: 4.05 GB cap → 4.93 GB peak RSS (~1.22×).
 * Used to keep auto-concurrency honest when the cap is raised.
 */
const RSS_OVER_HEAP = 1.25;

/** Per-fork RAM budget when no cap is configured (the historical default). */
const DEFAULT_FORK_BUDGET_BYTES = 3 * 1024 * 1024 * 1024;

/**
 * Heap cap handed to the JELLY SUBPROCESS when nothing is configured.
 *
 * Jelly is memory-hungry on a large tree and Node's host-derived default would
 * abort it early, so Marabou has always requested 8 GB. That number stays the
 * DEFAULT, but it is no longer the only value: `jellyHeapMb` now honours a
 * configured `MARABOU_MAX_OLD_SPACE_MB` instead of pinning 8192 unconditionally.
 */
const DEFAULT_JELLY_HEAP_MB = 8192;

/**
 * Expected peak RSS of the Jelly subprocess TREE — `jelly` plus the `approx`
 * child it forks — at the default cap.
 *
 * Measured with `/usr/bin/time -v` (which accounts waited-for children) on
 * `react_native_vuln`, replaying Marabou's own argv: 2.5 GB without `--approx`
 * and 3.8 GB with it on the react-native scope. the corpus measured
 * 6.5–7.1 GB for the jelly ROLE on bluesky/rocketchat, so 4 GB is an expectation
 * for a typical per-package scope, not a ceiling — exactly the same status as
 * `DEFAULT_FORK_BUDGET_BYTES`, which is likewise a measured expectation and not
 * the worker's cap.
 */
const DEFAULT_JELLY_BUDGET_BYTES = 4 * 1024 * 1024 * 1024;

/** Warn once per process — `resolveHeapMb` is called per fork. */
let warned = false;
/** Same, for the approx-interpreter cap. */
let warnedApprox = false;

/**
 * The configured worker heap cap in MB, or `undefined` when unset/invalid.
 *
 * An invalid value is a WARNING, never fatal: a typo in `.env` must not stop an
 * analysis, and falling back to Node's default is the safe direction (the run
 * behaves exactly as it did before the setting existed).
 */
export function resolveHeapMb(env: NodeJS.ProcessEnv = process.env): number | undefined {
  const raw = env[HEAP_MB_ENV]?.trim();
  if (!raw) return undefined;
  const mb = Number(raw);
  if (!Number.isFinite(mb) || !Number.isInteger(mb) || mb < MIN_HEAP_MB) {
    if (!warned) {
      warned = true;
      logger.warn(
        `${HEAP_MB_ENV}="${raw}" is not a valid heap size — expected an integer ` +
          `number of MB >= ${MIN_HEAP_MB} (e.g. 8192). Ignoring it and using Node's default.`,
      );
    }
    return undefined;
  }
  return mb;
}

/**
 * Read ONE named key out of a `.env` file, or `undefined` when the file is
 * missing/unreadable or does not set it.
 *
 * Deliberately extracts only the keys it is asked for instead of loading the whole
 * file: the CLI has never read `.env`, and silently pulling in `DATABASE_URL` &
 * friends would change behavior far beyond the memory settings. Handles
 * `export KEY=…`, optional quotes and trailing comments; a commented-out line is
 * not a value. Returns the RAW string — validation belongs to the caller, so an
 * invalid value produces the same warning it would from the environment.
 */
export function readDotEnvRaw(file: string, key: string): string | undefined {
  let text: string;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch {
    return undefined;
  }
  let found: string | undefined;
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (line.startsWith('#')) continue;
    const m = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(line);
    if (!m || m[1] !== key) continue;
    let value = m[2]!.trim();
    const quoted = /^(['"])(.*)\1$/.exec(value);
    if (quoted) value = quoted[2]!;
    else value = value.split('#')[0]!.trim(); // strip a trailing comment
    // LAST assignment wins, mirroring how a shell sourcing the file behaves.
    if (value !== '') found = value;
  }
  return found;
}

/** `MARABOU_MAX_OLD_SPACE_MB` from a `.env` file, validated. */
export function readDotEnvHeapMb(file: string): number | undefined {
  const raw = readDotEnvRaw(file, HEAP_MB_ENV);
  return raw === undefined ? undefined : resolveHeapMb({ [HEAP_MB_ENV]: raw });
}

/**
 * Candidate `.env` locations, in precedence order: the working directory (where
 * a developer runs `npx tsx src/cli.ts` from the repo — the documented setup),
 * then the installed package root (so a globally installed CLI still finds the
 * config that ships beside it).
 */
function dotEnvCandidates(): string[] {
  const here = path.dirname(url.fileURLToPath(import.meta.url)); // src/util or dist
  return [path.join(process.cwd(), '.env'), path.resolve(here, '..', '..', '.env')];
}

/**
 * The heap cap for THIS run: the real environment first (an explicit
 * `MARABOU_MAX_OLD_SPACE_MB=… marabou …` must win), else the first `.env` that
 * sets it. Mirrors `scripts/marabou.sh`, which also lets the environment
 * override the file.
 */
export function resolveHeapMbWithDotEnv(env: NodeJS.ProcessEnv = process.env): number | undefined {
  const fromEnv = resolveHeapMb(env);
  if (fromEnv !== undefined) return fromEnv;
  for (const file of dotEnvCandidates()) {
    const mb = readDotEnvHeapMb(file);
    if (mb !== undefined) return mb;
  }
  return undefined;
}

/**
 * The approx-interpreter cap for THIS run: the real environment first, else the
 * first `.env` that sets it. Same precedence as the analysis cap.
 */
export function resolveApproxHeapMbWithDotEnv(
  env: NodeJS.ProcessEnv = process.env,
): number | undefined {
  const fromEnv = resolveApproxHeapMb(env);
  if (fromEnv !== undefined) return fromEnv;
  for (const file of dotEnvCandidates()) {
    const raw = readDotEnvRaw(file, APPROX_HEAP_MB_ENV);
    if (raw === undefined) continue;
    const mb = resolveApproxHeapMb({ [APPROX_HEAP_MB_ENV]: raw });
    if (mb !== undefined) return mb;
  }
  return undefined;
}

/**
 * Normalize the approx-interpreter cap into `process.env` so everything
 * downstream sees one number.
 *
 * Needed because the value has to survive TWO process boundaries to reach the
 * interpreter — Marabou → Jelly → the forked interpreter — and only the last one
 * reads it (`approxExecArgv` in the fork). Marabou itself never applies it to its
 * own process; it only has to be present in the environment Jelly is spawned with.
 *
 * Called from BOTH surfaces, unlike before: `.env` was previously read for the
 * analysis cap only, so a CLI run silently ignored this key and the interpreter
 * kept inheriting the analysis's whole allowance — the exact coupling the setting
 * exists to break.
 */
export function adoptApproxHeapCap(): number | undefined {
  const want = resolveApproxHeapMbWithDotEnv();
  if (want === undefined) return undefined;
  process.env[APPROX_HEAP_MB_ENV] = String(want);
  return want;
}

/**
 * Adopt the configured cap for a process that only FORKS the analysis — the
 * SERVER. Reads `.env` when the environment does not set it, and normalizes the
 * value into `process.env` so everything downstream sees one number:
 * `workerExecArgv` (the fork's explicit `--max-old-space-size`, which is the cap
 * that actually matters, since a fork does NOT inherit one the parent lacks) and
 * `autoConcurrency` (which budgets per worker from it — so this must run BEFORE
 * concurrency is computed, or the pool is sized against the wrong number).
 *
 * No re-exec, unlike the CLI's `applyHeapCapFromEnv`, and the difference is not an
 * oversight: the CLI runs the shared taint pass — its memory peak — in the
 * orchestrator, so it must raise its OWN cap and a process cannot do that after
 * start. The server runs every analysis in a forked worker; raising the server's
 * own cap would buy nothing, and re-exec'ing a listening process is a real cost
 * (double process, signal and port handling).
 *
 * `scripts/marabou.sh` already exports the value, so this is what closes the gap
 * for `npm run serve` and any other launcher — which until now silently gave the
 * workers Node's host-derived default (~4 GB on a 16 GB machine).
 *
 * Only the heap key is read out of `.env`, never the whole file: the server takes
 * `DATABASE_URL` & friends from its real environment, and quietly inheriting them
 * from a file it was never told to load would be a different (and surprising)
 * behaviour.
 */
export function adoptHeapCapForWorkers(): number | undefined {
  const want = resolveHeapMbWithDotEnv();
  if (want === undefined) return undefined;
  process.env[HEAP_MB_ENV] = String(want);
  warnIfCapExceedsRam(want, os.totalmem());
  return want;
}

/**
 * Make the configured cap actually take effect for the CLI, reading `.env` when
 * the environment does not set it.
 *
 * A process CANNOT raise its own heap cap after start, and the CLI's per-package
 * flow runs the shared taint pass — the memory peak — in THIS process. So merely
 * reading the setting would only help the forked workers and still abort the
 * orchestrator (measured: a large Next.js app aborts at Node's ~4 GB default).
 * The only way to honor it is to re-exec ourselves with an explicit
 * `--max-old-space-size`, forwarding argv and stdio unchanged.
 *
 * Returns without doing anything when the cap is unset, already in effect, or we
 * ARE the re-executed child (loop-proof). The cap is also written back into the
 * environment so the workers and `autoConcurrency` see one consistent value.
 */
export function applyHeapCapFromEnv(argv: string[] = process.argv): void {
  const want = resolveHeapMbWithDotEnv();
  if (want === undefined) return;
  // Normalize: everything downstream (workerExecArgv, autoConcurrency) reads the
  // env, so a value that came from `.env` must be visible there too.
  process.env[HEAP_MB_ENV] = String(want);
  warnIfCapExceedsRam(want, os.totalmem());
  if (process.env[REEXEC_ENV] === '1') return;
  if (capApplied(want, currentHeapCapMb())) return;
  // Don't spawn a second process just to print usage.
  if (argv.slice(2).some((a) => a === '-h' || a === '--help' || a === '-V' || a === '--version')) return;

  const args = [...withMaxOldSpace(process.execArgv, want), ...argv.slice(1)];
  const res = spawnSync(process.execPath, args, {
    stdio: 'inherit',
    env: { ...process.env, [REEXEC_ENV]: '1' },
  });
  if (res.error) {
    // Re-exec failed: carry on in THIS process rather than aborting the run. The
    // cap won't apply here, so say so instead of failing mysteriously later.
    logger.warn(
      `Could not re-exec with --max-old-space-size=${want} (${res.error.message}). ` +
        `Continuing with this process's cap of ${currentHeapCapMb()} MB; a large app may ` +
        `abort. Run with NODE_OPTIONS=--max-old-space-size=${want} to apply it directly.`,
    );
    return;
  }
  // Mirror the child's outcome: a signal death becomes 128+signo, as a shell reports it.
  if (res.signal) process.exit(128 + (constantsSignal(res.signal) ?? 6));
  process.exit(res.status ?? 0);
}

/** Signal name → number, for mirroring a child's signal death in our exit code. */
function constantsSignal(sig: NodeJS.Signals): number | undefined {
  const table: Partial<Record<NodeJS.Signals, number>> = {
    SIGABRT: 6, SIGKILL: 9, SIGTERM: 15, SIGINT: 2, SIGSEGV: 11,
  };
  return table[sig];
}

/**
 * RAM to budget for ONE analysis worker, in bytes.
 *
 * When the user raises the heap cap, auto-concurrency MUST follow: N workers at
 * 8 GB each would otherwise overcommit the host and trade a heap abort for an
 * OS OOM kill — a worse failure (no diagnostic).
 */
export function forkMemoryBudgetBytes(env: NodeJS.ProcessEnv = process.env): number {
  const mb = resolveHeapMb(env);
  if (mb === undefined) return DEFAULT_FORK_BUDGET_BYTES;
  return Math.round(mb * RSS_OVER_HEAP * 1024 * 1024);
}

/**
 * Heap cap for the Jelly SUBPROCESS, in MB.
 *
 * Jelly runs as a child of the analysis worker, and it is routinely the biggest
 * process in the tree — so the cap the user configured has to reach it. It did
 * not: `jellyChildEnv` pinned 8192 unless `NODE_OPTIONS` already carried a cap,
 * and Marabou delivers the cap through `execArgv` (`workerExecArgv`) or a
 * re-exec, never through `NODE_OPTIONS`. `MARABOU_MAX_OLD_SPACE_MB` therefore
 * reached Jelly only by the side effect of `scripts/marabou.sh` exporting it —
 * so `npm run serve`, `npx tsx src/cli.ts` and `node dist/cli.js` all silently
 * gave Jelly 8 GB no matter what was configured.
 *
 * Reads the ENVIRONMENT only, not `.env`: both entry points normalize the
 * resolved value into `process.env` before any analysis runs
 * (`applyHeapCapFromEnv` for the CLI, `adoptHeapCapForWorkers` for the server),
 * so re-reading the file on every Jelly spawn would add IO for no new answer.
 *
 * NOTE this cap is inherited by the `approx` grandchild too: `NODE_OPTIONS`
 * applies to every Node process in the tree. The fork can give the interpreter a
 * budget of its own — `JELLY_APPROX_MAX_OLD_SPACE_MB`, applied by `approxExecArgv()`
 * in `vendor/jelly/src/approx/processmanager.ts` (see `resolveApproxHeapMb`).
 */
export function jellyHeapMb(env: NodeJS.ProcessEnv = process.env): number {
  return resolveHeapMb(env) ?? DEFAULT_JELLY_HEAP_MB;
}

/**
 * RAM to budget for the Jelly subprocess tree of ONE job, in bytes.
 *
 * Scaled linearly off the configured cap so the property that matters holds:
 * raising the cap LOWERS concurrency rather than overcommitting the host, and
 * lowering it raises concurrency. At the default cap this is the measured
 * expectation (`DEFAULT_JELLY_BUDGET_BYTES`).
 */
export function jellyMemoryBudgetBytes(env: NodeJS.ProcessEnv = process.env): number {
  const jelly = Math.round(DEFAULT_JELLY_BUDGET_BYTES * (jellyHeapMb(env) / DEFAULT_JELLY_HEAP_MB));
  // The interpreter is ADDED, not maxed: unlike the worker-vs-Jelly pair, these two
  // peaks DO coexist. Jelly forks the interpreter and keeps solving while it runs,
  // so at the moment the interpreter is at its cap Jelly is holding its own graph.
  // Only counted when a cap is configured — without one the interpreter's cost is
  // already inside `DEFAULT_JELLY_BUDGET_BYTES`, which was measured on a tree that
  // included it, and adding it again would double-count.
  const approxMb = resolveApproxHeapMb(env);
  if (approxMb === undefined) return jelly;
  return jelly + Math.round(approxMb * RSS_OVER_HEAP * 1024 * 1024);
}

/**
 * RAM to budget for ONE whole analysis job — the worker AND the Jelly tree it
 * spawns — in bytes.
 *
 * `max`, not a sum, and the reason is the ORDER the two peaks happen in. A job
 * is sequential: the worker spawns Jelly and waits (holding only the closure
 * file list, the specs and the dep graph — megabytes), Jelly peaks and EXITS,
 * and only then does the worker peak, parsing the call graph and running the
 * taint pass in-process. The two maxima never coexist, so summing them would
 * budget a job twice over and drive concurrency to 1 on any ordinary host.
 *
 * What it fixes: `autoConcurrency` budgeted the worker ALONE, and the worker is
 * frequently the SMALLER of the two — measured 3.8 GB for the Jelly tree against
 * a 3 GB worker budget on the reference app, and the corpus measured
 * the jelly role at 6.5–7.1 GB against an orchestrator at 1.3–2.5 GB. N jobs
 * sized on the worker alone overcommit the host and trade a diagnosable heap
 * abort for an OS OOM kill.
 */
export function jobMemoryBudgetBytes(env: NodeJS.ProcessEnv = process.env): number {
  return Math.max(forkMemoryBudgetBytes(env), jellyMemoryBudgetBytes(env));
}

/**
 * `execArgv` for a forked worker: the parent's flags (which carry the tsx loader
 * in dev — dropping them breaks the `.ts` child) with the configured heap cap
 * applied, replacing any cap the parent already had.
 */
export function withMaxOldSpace(
  parentExecArgv: readonly string[],
  mb: number | undefined,
): string[] {
  const isCapFlag = (a: string): boolean =>
    a.startsWith('--max-old-space-size') || a.startsWith('--max_old_space_size');
  const out: string[] = [];
  for (let i = 0; i < parentExecArgv.length; i++) {
    const arg = parentExecArgv[i]!;
    if (!isCapFlag(arg)) {
      out.push(arg);
      continue;
    }
    // Space-separated form (`--max-old-space-size 4096`) — drop its value too.
    if (!arg.includes('=') && parentExecArgv[i + 1] !== undefined) i++;
  }
  if (mb !== undefined) out.push(`--max-old-space-size=${mb}`);
  return out;
}

/** `execArgv` for an analysis worker, from the current process + environment. */
export function workerExecArgv(env: NodeJS.ProcessEnv = process.env): string[] {
  return withMaxOldSpace(process.execArgv, resolveHeapMb(env));
}

/** THIS process's actual heap cap in MB — what V8 will abort on. */
export function currentHeapCapMb(): number {
  return Math.round(v8.getHeapStatistics().heap_size_limit / (1024 * 1024));
}

/**
 * Is the requested cap actually in effect? V8's reported limit does not match the
 * flag exactly (it adds the young generation: `--max-old-space-size=8192` reports
 * ~8244 MB), so compare with a tolerance instead of for equality.
 */
export function capApplied(wantMb: number, haveMb: number): boolean {
  return haveMb >= wantMb * 0.95;
}

/**
 * Warn when a configured cap is NOT in effect for the CURRENT process.
 *
 * A process cannot raise its own cap after start, and the CLI's per-package flow
 * runs the shared taint pass — the memory peak — in the ORCHESTRATOR process,
 * not in a worker (`deferTaint`). So `MARABOU_MAX_OLD_SPACE_MB` alone fixes the
 * server (taint runs inside the fork) but NOT the CLI, which would keep aborting
 * with the cap seemingly configured. Surfaced, never silent.
 */
export function warnIfCapNotApplied(env: NodeJS.ProcessEnv = process.env): void {
  const want = resolveHeapMb(env);
  if (want === undefined) return;
  const have = currentHeapCapMb();
  if (capApplied(want, have)) return;
  logger.warn(
    `${HEAP_MB_ENV}=${want} is set, but THIS process's heap cap is ${have} MB — a ` +
      'process cannot raise its own cap. Forked workers do get the configured cap, ' +
      'but the CLI runs the shared taint pass in this process, so it can still abort. ' +
      `Re-run with: NODE_OPTIONS=--max-old-space-size=${want} <command>`,
  );
}

/**
 * Is the requested cap larger than the machine can actually back? V8 would then
 * happily grow past the free RAM and the OS OOM killer takes the process (SIGKILL,
 * no diagnostic) instead of V8 aborting with a readable message. Surfaced, never
 * silent — but never fatal either: the user may know their swap situation.
 */
export function warnIfCapExceedsRam(mb: number, totalRamBytes: number): void {
  const totalMb = Math.round(totalRamBytes / (1024 * 1024));
  if (mb <= totalMb * 0.9) return;
  logger.warn(
    `${HEAP_MB_ENV}=${mb} is close to or above this machine's total RAM (${totalMb} MB). ` +
      'V8 will not stop before the OS does, so the process may be OOM-killed (SIGKILL, ' +
      'no diagnostic) instead of aborting with a readable heap error.',
  );
}

/**
 * Env knobs for the ACTIVE memory watchdog (see `heapPressurePolicy`).
 *
 * `MARABOU_HEAP_PRESSURE=off` disables the preemptive kill entirely (the RSS peak
 * is still recorded, so the post-mortem classification is unaffected). The other
 * two exist because the right plateau length is host-dependent — a machine with
 * fast NVMe swap can survive longer at the ceiling than one without.
 */
export const HEAP_PRESSURE_ENV = 'MARABOU_HEAP_PRESSURE';
export const HEAP_PRESSURE_RATIO_ENV = 'MARABOU_HEAP_PRESSURE_RATIO';
export const HEAP_PRESSURE_SUSTAIN_ENV = 'MARABOU_HEAP_PRESSURE_SUSTAIN_SEC';

/**
 * Fraction of the HEAP cap, measured against RSS, at which a process is treated as
 * being at its ceiling.
 *
 * Deliberately ABOVE 1.0, and that is the whole safety argument. V8's cap bounds
 * the OLD SPACE; RSS additionally carries code, stacks, buffers and external
 * allocations and runs about `RSS_OVER_HEAP` (1.25×) the heap on a real failing run
 * (measured: 4.05 GB cap → 4.93 GB peak RSS). So RSS at 1.15× the cap implies a
 * heap around 0.92× the cap: V8 is in its final major-GC thrash and an abort is
 * imminent. Killing there preempts a death that is already decided; killing at, say,
 * 0.9× RSS would kill runs that were going to finish.
 *
 * The passive classifier in `jelly/adapter.ts` uses a LOWER ratio (0.9) because it
 * only labels a process that has ALREADY been killed — a wrong guess there costs a
 * misleading sentence, not a lost analysis.
 */
const HEAP_PRESSURE_KILL_RATIO = 1.15;

/** How long RSS must stay above the line CONTINUOUSLY before the kill, in seconds. */
const HEAP_PRESSURE_SUSTAIN_SEC = 90;

export interface HeapPressurePolicy {
  /** False when disabled, or when there is no cap to measure against. */
  enabled: boolean;
  thresholdBytes: number;
  sustainedMs: number;
  /** The cap the threshold was derived from, in MB (for the diagnosis text). */
  capMb: number;
}

function positiveNumber(raw: string | undefined): number | undefined {
  if (!raw) return undefined;
  const n = Number(raw.trim());
  return Number.isFinite(n) && n > 0 ? n : undefined;
}

/**
 * The active-watchdog policy for a process whose heap cap is `capMb`.
 *
 * Conservative by construction: the watchdog can only fire when a cap is actually
 * KNOWN. Without one there is no ceiling to be near — a process using a lot of RAM
 * on a big machine is not in trouble, and guessing a threshold from host RAM would
 * turn "this host is busy" into "this analysis is doomed", which is exactly the
 * false positive the spec warns about.
 */
export function heapPressurePolicy(
  capMb: number | undefined,
  env: NodeJS.ProcessEnv = process.env,
): HeapPressurePolicy {
  const off = (env[HEAP_PRESSURE_ENV] ?? '').trim().toLowerCase();
  const disabled = off === 'off' || off === '0' || off === 'false';
  const ratio = positiveNumber(env[HEAP_PRESSURE_RATIO_ENV]) ?? HEAP_PRESSURE_KILL_RATIO;
  const sustainSec = positiveNumber(env[HEAP_PRESSURE_SUSTAIN_ENV]) ?? HEAP_PRESSURE_SUSTAIN_SEC;
  return {
    enabled: !disabled && capMb !== undefined && capMb > 0,
    thresholdBytes: Math.round((capMb ?? 0) * ratio * 1024 * 1024),
    sustainedMs: Math.round(sustainSec * 1000),
    capMb: capMb ?? 0,
  };
}
