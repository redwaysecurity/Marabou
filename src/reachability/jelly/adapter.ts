import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { JellyError } from '../../core/index.js';
import {
  HEAP_MB_ENV,
  HEAP_PRESSURE_ENV,
  heapPressurePolicy,
  jellyHeapMb,
  resolveHeapMb,
} from '../../util/heap.js';
import { logResourceFailure } from '../../util/resource-failure.js';
import { logger } from '../../util/logger.js';
import { startRssSampler } from '../../util/proc-rss.js';
import { ACTOR, HOW, beginStep, scanLog } from '../../util/scan-log.js';
import type { ScanLogLevel } from '../../util/scan-log.js';
import { locateJelly } from './locate.js';
import type {
  JellyCallGraph,
  JellyMatches,
  JellyReachable,
  JellyRunResult,
  LocationJSON,
} from './types.js';
import type { JellyVulnerability } from '../spec/to-jelly.js';
import { jellyBasedir, rebaseCallGraph } from './basedir.js';

/** Grace between Jelly's `--timeout` (graceful) and Marabou's hard SIGKILL, so
 *  Jelly gets a chance to stop cleanly before we kill the process group. */
const APPROX_KILL_GRACE_MS = 15_000;

export interface RunJellyOptions {
  /** Project root; used as Jelly's basedir so emitted paths are stable. */
  projectPath: string;
  /** Jelly's basedir when it differs from the project: the workspace root of a member (`jellyBasedir`). Set by the runners. */
  basedir?: string;
  /** Entry files (absolute or project-relative) to root the analysis at. */
  entryFiles: string[];
  /** Vulnerability file content (from specsToJellyVulnFile). */
  vulnFile: JellyVulnerability[];
  /** Explicit Jelly binary override. */
  jellyBin?: string;
  /** Analysis timeout in seconds (maps to Jelly `--timeout`). */
  timeoutSec?: number;
  /** Restrict analysis to these packages (Jelly `--include-packages`). */
  includePackages?: string[];
  /**
   * Analyze only the entry files (the app source) without descending into ANY
   * dependency (Jelly `--ignore-dependencies`). Vulnerable-API pattern matching
   * still works — Jelly builds the `<pkg>` access path from the import string —
   * at a fraction of the memory, and without needing node_modules installed.
   * Ignored when `includePackages` is set (explicit scope wins).
   */
  ignoreDependencies?: boolean;
  /** Bound the points-to fixpoint (Jelly `--max-indirections`). */
  maxIndirections?: number;
  /**
   * Enable approximate interpretation (Jelly `--approx`): interpret modules to
   * resolve dynamic require/property access and patch the static call graph with
   * the discovered edges. Improves recall on dynamic code (e.g. React Native's
   * dynamic requires) — over-approximation-safe (adds edges, never hides paths).
   */
  approx?: boolean;
  /**
   * Wall-clock bound (seconds) for the `--approx` attempt specifically. Approx
   * force-executes library code, which on a large app closure can run for a very
   * long time (the force-execution cost is CPU-bound, not memory-bound). When the
   * bounded approx attempt exceeds this, Marabou falls back to a plain no-approx
   * run (fast + sound). Only applies when `approx` is on. Undefined = unbounded.
   */
  approxTimeoutSec?: number;
  /**
   * Per-MODULE watchdog (seconds) inside the `--approx` pass (Jelly
   * `--approx-module-timeout`); **0 turns it off**, undefined keeps Jelly's own
   * default (`DEFAULT_APPROX_MODULE_TIMEOUT_SEC`, 120s).
   *
   * Distinct from `approxTimeoutSec`, which bounds the whole phase. The phase
   * budget cannot cover a single wedged file: the interpreter runs third-party
   * code for real, and a force-executed function can spin in a loop the
   * instrumented `$loop` counter never bounds — the child stays ALIVE and simply
   * stops answering, which the death handlers cannot see. Reproduced in the fork:
   * silence from 78s in at 100% CPU until an external SIGKILL 65 minutes later.
   * The unit is a FILE (one interpretation request), not a package, and its cost
   * includes whatever that file's top-level requires drag in.
   *
   * Jelly clamps it to what is left of the phase budget, so this can only ever
   * make the approx pass END EARLIER — and hints only ADD call-graph edges, so
   * abandoning a module costs recall on dynamic code and can never manufacture a
   * false `not-reachable`.
   */
  approxModuleTimeoutSec?: number;
  /**
   * Serialize the solved value-flow graph to this path (Jelly `--dataflow-json`).
   * Pass 1 already computes the value flow; writing it out lets the taint pass
   * consume it instead of solving a SECOND fixpoint — and, unlike the fused
   * strategy, pass 1 stays a subprocess whose heap is freed on exit. The file is
   * written by Jelly, so the CALLER owns the directory and its cleanup.
   */
  dataflowJsonPath?: string;
  /**
   * Module resolutions the load closure made that Jelly's Node-like resolver would
   * not (aliases, extra `exports`/`imports` conditions, the source of an unbuilt
   * workspace member) and the files a non-literal `import()`/`require()` can name
   * (fork flag `--resolution-map`). Added to Jelly's own resolution, never
   * replacing it. Absolute, canonical paths.
   */
  resolutionMap?: { imports: Record<string, Record<string, string[]>>; sites: Record<string, Record<string, string[]>> };
  /** Hard wall-clock cap for the subprocess in ms (safety net). */
  killAfterMs?: number;
  /** Abort the run: kills the whole Jelly process group (jelly + approx child). */
  signal?: AbortSignal;
}

/** Is there anything in the map worth a file and a flag? */
export function hasResolutions(m: RunJellyOptions['resolutionMap']): boolean {
  return !!m && (Object.keys(m.imports).length > 0 || Object.keys(m.sites).length > 0);
}

/** Scratch output paths for a Jelly run. */
interface JellyPaths {
  /** The resolution map written for this run, when there is one. */
  mapPath?: string;
  cgPath: string;
  vulnPath: string;
  matchesPath: string;
  reachPath: string;
}

/**
 * Build Jelly's argv. Pure (no I/O) so the flag wiring is unit-testable.
 * NOTE: entry files are positional and MUST precede the variadic
 * `--include-packages`, or Jelly's parser swallows them as package names.
 */
export function buildJellyArgs(opts: RunJellyOptions, prefixArgs: string[], p: JellyPaths): string[] {
  const args = [
    ...prefixArgs,
    '-b', opts.basedir ?? opts.projectPath,
    '-j', p.cgPath,
    '-v', p.vulnPath,
    '--matches-file', p.matchesPath,
    '--reachable-file', p.reachPath,
    '--no-tty',
    '--no-print-progress',
    '--loglevel', 'info',
    '--ignore-unresolved',
    // Log each unsupported feature (with location) so we can isolate the dynamic
    // module loads (require/import) from benign dynamic property/method access —
    // only the former can hide a package load and gate `not-reachable`.
    '--warnings-unsupported',
    // --- Modeling switches, ON for every scan (Jelly defaults them OFF) ---------
    // Both ADD value flow that is otherwise dropped, so they can only widen the
    // analysis — they can never manufacture a false `not-reachable`. Kept
    // unconditional (no Marabou flag) so pass 1, the shared value-flow export and
    // the in-process solves cannot drift apart: a graph built with different
    // modeling is a DIFFERENT analysis, and the shared value-flow artifact is read to
    // replace the other. The in-process counterparts are set in `jelly/in-process.ts` and
    // `taint/analyze.ts`.
    //
    // Model `{...obj}` in object literals. Without it Jelly logs
    // "SpreadElement in ObjectExpression (use --obj-spread)" and the properties of
    // the spread source simply do not reach the new object — a taint-transparent
    // gap that `taint/engine.ts` can only bridge coarsely (source → container).
    '--obj-spread',
    // Model assignments to `__proto__` as prototype-chain operations rather than
    // hiding it behind Jelly's internal `%[[Prototype]]` name. Relevant because a
    // large share of the curated advisories are prototype-pollution gadgets.
    '--proto',
    // Skip files that look like tests, inside `node_modules` only (`misc/files.ts`):
    // `test`/`spec`/`__test__` DIRECTORIES only while expanding a directory argument,
    // but `*.test.js`/`*.spec.js` FILES even when passed explicitly — so a closure
    // file under node_modules with such a name (`--app-packages`) is dropped. App
    // files are never affected. Included so a directory argument (a future caller,
    // or a manual run reusing these args) never drags a dependency's test suite in.
    '--skip-tests',
  ];
  if (opts.dataflowJsonPath) args.push('--dataflow-json', opts.dataflowJsonPath);
  if (p.mapPath) args.push('--resolution-map', p.mapPath);
  if (opts.timeoutSec) args.push('--timeout', String(opts.timeoutSec));
  if (opts.maxIndirections !== undefined) args.push('--max-indirections', String(opts.maxIndirections));
  if (opts.approx) args.push('--approx');
  // The interpretation phase gets a budget of its OWN, separate from --timeout.
  //
  // --timeout never covered interpretation: every checkTimeout() in Jelly sits in
  // the solver, the analyzer or the pattern matcher. So the only way to bound the
  // approx phase was to kill the whole process from outside — which threw away the
  // static analysis with it and forced a full re-run without approx. With
  // --approx-timeout the phase stops on its own and the run CONTINUES to static
  // analysis with the hints collected so far (sound: hints only ADD edges).
  if (opts.approx && opts.approxTimeoutSec !== undefined)
    args.push('--approx-timeout', String(opts.approxTimeoutSec));
  // ...and the phase budget in turn cannot bound ONE wedged module: it is checked
  // between interpretation requests, so a file that never answers is never
  // reached by it. The per-module watchdog is the only thing that can. `!==
  // undefined` and never truthiness: 0 is a MEANINGFUL value here (disable the
  // watchdog) and must reach Jelly, whereas omitting the option is what selects
  // Jelly's own 120s default.
  if (opts.approx && opts.approxModuleTimeoutSec !== undefined)
    args.push('--approx-module-timeout', String(opts.approxModuleTimeoutSec));
  // Measurement seam (off unless MARABOU_JELLY_DIAG=<dir>): make Jelly emit its own
  // diagnostics JSON per run — phase timings (analysisTime, totalApproxPatchingTime)
  // and ApproxDiagnostics (approx time, modules executed, functions force-executed,
  // hint counts). The file is named after the run's unique scratch dir, so the name
  // is a pure function of the inputs and survives the scratch dir's removal.
  const diagDir = process.env.MARABOU_JELLY_DIAG;
  if (diagDir) {
    const runId = path.basename(path.dirname(p.cgPath));
    args.push('--diagnostics', '--diagnostics-json', path.join(diagDir, `${runId}.json`));
  }
  // Explicit --include-packages wins over --ignore-dependencies.
  const ignoreDeps = opts.ignoreDependencies && !opts.includePackages?.length;
  if (ignoreDeps) args.push('--ignore-dependencies');
  args.push(...opts.entryFiles);
  if (opts.includePackages?.length) args.push('--include-packages', ...opts.includePackages);
  return args;
}

/** One Jelly invocation's raw outputs (call graph absent ⇒ the run failed). */
interface JellyAttempt {
  run: JellyRun;
  callGraph?: JellyCallGraph;
  matches: JellyMatches;
  reachable: JellyReachable;
  /** Set only when THIS attempt actually wrote the value-flow artifact. */
  dataflowArtifact?: string;
}

/**
 * Whether a failed/bounded `--approx` attempt should be retried without approx.
 * Approx concretely interprets modules and can (a) hard-crash Jelly's Node
 * process on certain library code (e.g. `react-csv`'s `new Blob(...)` aborts
 * Node 22 with a native assertion → no call graph) or (b) run for a very long
 * time force-executing a large closure. Approx only ADDS edges, so a plain
 * static run is a sound fallback. Retry when:
 *  - approx yielded NO call graph (crash), OR
 *  - approx hit its dedicated `approxTimeoutSec` bound (too slow here → fall back
 *    to the fast no-approx run, which does no force-execution).
 * Without an approx bound we do NOT retry a hard timeout (it would just repeat
 * and double the wall-clock). Pure (unit-testable).
 */
export function approxRetryWarranted(
  opts: Pick<RunJellyOptions, 'approx' | 'approxTimeoutSec'>,
  run: Pick<JellyRun, 'timedOut'>,
  hasCallGraph: boolean,
): boolean {
  if (!opts.approx) return false;
  // A timeout retries ONLY when the approx pass had its own budget (it was too
  // slow → fall back); an unbounded hard timeout would just repeat and double
  // the wall-clock, so it does not retry.
  if (run.timedOut) return opts.approxTimeoutSec !== undefined;
  // Not a timeout: retry when approx produced no call graph (a crash).
  return !hasCallGraph;
}

/**
 * Run Jelly once: static call graph (`-j`) + vulnerability pattern matching
 * (`-v` + `--matches-file`) + reachable packages (`--reachable-file`). Parses
 * the JSON outputs in a temp dir that is removed afterwards. A missing call
 * graph (`callGraph === undefined`) signals a failed run — the caller decides
 * whether to retry or surface the failure.
 */
async function runJellyAttempt(
  opts: RunJellyOptions,
  inv: ReturnType<typeof locateJelly>,
): Promise<JellyAttempt> {
  const workdir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-jelly-'));
  const cgPath = path.join(workdir, 'callgraph.json');
  const vulnPath = path.join(workdir, 'vulns.json');
  const matchesPath = path.join(workdir, 'matches.json');
  const reachPath = path.join(workdir, 'reachable.json');

  try {
    await fs.writeFile(vulnPath, JSON.stringify(opts.vulnFile), 'utf8');
    // Each attempt writes the value-flow artifact to the SAME caller-owned path, so
    // clear it first: after an approx crash the retry's "the file is there" check
    // would otherwise pick up the dead attempt's graph, which describes a different
    // analysis than the call graph we end up returning.
    if (opts.dataflowJsonPath) await fs.rm(opts.dataflowJsonPath, { force: true }).catch(() => {});

    const mapPath = hasResolutions(opts.resolutionMap) ? path.join(workdir, 'resolution-map.json') : undefined;
    if (mapPath) await fs.writeFile(mapPath, JSON.stringify(opts.resolutionMap), 'utf8');
    const args = buildJellyArgs(opts, inv.prefixArgs, { cgPath, vulnPath, matchesPath, reachPath, ...(mapPath ? { mapPath } : {}) });
    const env = jellyChildEnv(Boolean(opts.approx));

    // The exact command line is the single most useful thing in the log: it lets
    // an analyst re-run this identical analysis by hand outside Marabou.
    const endJelly = beginStep({
      actor: ACTOR.jelly,
      how: HOW.subprocess,
      step: 'jelly-invoke',
      msg: `Jelly invocation (${opts.approx ? 'with' : 'without'} --approx)`,
      detail: {
        commandLine: shellQuote([inv.command, ...args]),
        command: inv.command,
        args,
        resolvedVia: inv.source,
        workdir,
        approx: Boolean(opts.approx),
        ...(opts.timeoutSec !== undefined ? { timeoutSec: opts.timeoutSec } : {}),
        ...(opts.killAfterMs !== undefined ? { killAfterMs: opts.killAfterMs } : {}),
        // ONLY the variables Marabou sets. The full environment is deliberately
        // not recorded — it carries DATABASE_URL and whatever tokens the shell
        // holds, and this file is meant to be attachable to a bug report.
        env: { NODE_OPTIONS: env.NODE_OPTIONS ?? '(unset)' },
        // The vulnerability file Jelly was given. Recorded because it is the one
        // INPUT that lives in the temp directory this run deletes on the way out,
        // so without it the command line above cannot be re-run — and because the
        // patterns it holds are worth reading on their own, to see exactly what
        // Jelly was asked to look for. Small (a few KB); the command line, which
        // carries the whole file list, is the heavy field and is NOT duplicated.
        vulnFile: opts.vulnFile,
      },
    });

    let run: JellyRun;
    try {
      run = await spawnJelly(inv.command, args, env, opts.killAfterMs, opts.signal);
    } catch (err) {
      endJelly({ failed: true, error: (err as Error).message });
      throw err;
    }
    endJelly({
      exitCode: run.code,
      signal: run.signal ?? null,
      timedOut: run.timedOut,
      outputBytes: run.log.length,
    });
    logger.debug(`Jelly finished: exit=${run.code}, signal=${run.signal ?? 'none'}`);

    // The approx interpreter can die on its own and Jelly will finish anyway, with
    // fewer hints and no error — so this attempt may be about to SUCCEED with
    // quietly reduced recall. Say which process died and what allowance it had, or
    // the only trace is one line buried in Jelly's output.
    const approxDeath = approxChildResourceCause(run.log);
    if (approxDeath) {
      logResourceFailure({
        role: 'approx',
        cause: approxDeath.cause,
        signal: approxDeath.signal,
        exitCode: approxDeath.exitCode,
        note:
          'Jelly CONTINUED with the hints collected before the death: the call graph is ' +
          'sound (approx only ADDS edges), but recall on dynamic require/dispatch is lower ' +
          'than a completed approx pass would give.',
      });
    }

    const callGraph = await readJsonOptional<JellyCallGraph>(cgPath);
    // matches / reachable may be absent if Jelly found nothing relevant; tolerate.
    const matches = (await readJsonOptional<JellyMatches>(matchesPath)) ?? {};
    const reachable =
      (await readJsonOptional<JellyReachable>(reachPath)) ?? { packages: [], modules: [] };
    // Jelly writes the artifact only when it reached its output phase; report it
    // only if it is really on disk (a crash/timeout leaves nothing, and the taint
    // pass must then solve for itself rather than read a truncated graph).
    const dataflowArtifact =
      opts.dataflowJsonPath && (await fileExists(opts.dataflowJsonPath))
        ? opts.dataflowJsonPath
        : undefined;
    return { run, callGraph, matches, reachable, ...(dataflowArtifact ? { dataflowArtifact } : {}) };
  } finally {
    await fs.rm(workdir, { recursive: true, force: true }).catch(() => {});
  }
}

/**
 * Run Jelly and return the parsed outputs. When `--approx` was requested but the
 * run produced no call graph (approx can hard-crash Jelly's Node process on some
 * library code — see `approxRetryWarranted`), retry once WITHOUT approx: it only
 * adds call-graph edges, so the plain static run is sound and lets the analysis
 * proceed instead of failing the whole package. When both attempts fail, the
 * RETRY's failure is surfaced, with the approx attempt's cause appended as context.
 */
export async function runJelly(optsIn: RunJellyOptions): Promise<JellyRunResult> {
  // A workspace member is rooted at the workspace root, or Jelly skips the hoisted
  // dependencies and the sibling members as "outside basedir".
  const basedir = optsIn.basedir ?? (await jellyBasedir(optsIn.projectPath));
  const opts: RunJellyOptions = basedir === optsIn.projectPath ? optsIn : { ...optsIn, basedir };
  const inv = locateJelly(opts.jellyBin);
  logger.debug(`Using Jelly via ${inv.source}`);

  // Bound the --approx attempt: force-execution is CPU-bound and can run for
  // ages on a large closure. Cap it with Jelly's own `--timeout` AND a hard
  // wall-clock SIGKILL (the approx interpreter runs in a forked grandchild that
  // Jelly's timeout may not stop), then fall back to the fast no-approx run.
  const approxBounded = Boolean(opts.approx) && opts.approxTimeoutSec !== undefined;
  const firstOpts: RunJellyOptions = approxBounded
    ? {
        ...opts,
        // `--timeout` stays the OVERALL budget and is no longer collapsed onto the
        // approx budget. It used to be `min(approx, overall)`, which was the only
        // bound available before the engine honoured a phase budget — but it also
        // meant that when the approx budget was spent, the solver's own deadline had
        // been spent too, so there was nothing left to continue with. Now
        // `--approx-timeout` stops the phase and the solver runs on.
        //
        // The external kill stays as a BACKSTOP, not as the mechanism: it covers the
        // engine failing to stop itself. It has to allow the static analysis after
        // the approx phase, so it is the approx budget plus a static allowance —
        // the caller's own `--timeout` when it set one, else the same again.
        killAfterMs:
          opts.approxTimeoutSec! * 1000 +
          (opts.timeoutSec ?? opts.approxTimeoutSec!) * 1000 +
          APPROX_KILL_GRACE_MS,
      }
    : opts;
  let attempt = await runJellyAttempt(firstOpts, inv);
  let approxDropped = false;
  let approxDroppedReason: JellyFailureKind | undefined;

  if (approxRetryWarranted(opts, attempt.run, Boolean(attempt.callGraph))) {
    // Classify BEFORE the retry: once the fallback succeeds, `jellyFailure` is
    // never called and the cause would survive only in the scan log — leaving
    // `approxDropped` a bare boolean that cannot say WHY. An OOM and a spent
    // time budget call for opposite remedies, so the analyst needs the reason.
    approxDroppedReason = classifyJellyFailure(attempt.run, true);
    // A MEMORY drop is a resource event even though the run recovers: the fallback
    // succeeding does not mean the host was adequate, and the record is what tells
    // the next person which process was short and by how much.
    if (
      approxDroppedReason === 'heap-cap' ||
      approxDroppedReason === 'heap-pressure' ||
      approxDroppedReason === 'os-oom'
    ) {
      logResourceFailure({
        role: 'jelly',
        cause: approxDroppedReason,
        ...(attempt.run.peakRssBytes !== undefined
          ? { peakRssBytes: attempt.run.peakRssBytes }
          : {}),
        signal: attempt.run.signal ?? null,
        exitCode: attempt.run.code,
        note: 'This was the --approx attempt; Marabou is retrying WITHOUT approx, which uses less memory.',
      });
    }
    logger.warn(
      attempt.run.timedOut
        ? `Jelly's --approx pass exceeded its ${opts.approxTimeoutSec}s budget on this app ` +
            '(approx force-executes library code, which is slow on a large closure). Retrying ' +
            'without --approx — sound (approx only adds edges), recall on dynamic code slightly reduced.'
        : 'Jelly produced no call graph with --approx (it can crash while interpreting ' +
            'library code, e.g. a Blob/native-assertion abort). Retrying without --approx — ' +
            'sound (approx only adds edges), but recall on dynamic code is slightly reduced.',
    );
    // The fallback uses the ORIGINAL (non-approx) timeout and no approx kill.
    const fallback = await runJellyAttempt({ ...opts, approx: false }, inv);
    if (fallback.callGraph) {
      attempt = fallback;
      approxDropped = true;
    } else {
      // Neither worked. Surface the FALLBACK's cause, not the approx attempt's.
      //
      // It used to be the other way round ("the original approx crash is the more
      // informative one"), and that was measured to be actively misleading: on a
      // real Next.js micro-frontend the approx attempt spent its time budget
      // (SIGKILL) while the fallback aborted on the V8 heap cap (SIGABRT) 393 s
      // later — and the analyst was told "exceeded its time budget", sending them
      // after a timeout when the remedy was memory. The fallback is the run that
      // had every advantage (no force-execution, the full time budget), so when it
      // fails too, ITS cause is the one that is intrinsic to this app and scope.
      // The approx cause is kept as context rather than dropped.
      const err = jellyFailure(fallback.run, false);
      const approxWhy = jellyFailureSummary(classifyJellyFailure(attempt.run, true));
      throw new JellyError(
        `${err.message}\n\n(--approx was dropped first: that attempt ${approxWhy}. ` +
          'The failure reported above is from the retry WITHOUT approx.)',
        err.hint,
      );
    }
  }

  const { run, callGraph, matches, reachable, dataflowArtifact } = attempt;
  if (!callGraph) throw jellyFailure(run, Boolean(opts.approx));

  const { analysisErrors, analysisWarnings } = parseDiagnostics(run.log);
  const dynamicLoadSites = parseDynamicLoadSites(run.log);
  const truncated = run.timedOut || TIMEOUT_LOG_RE.test(run.log);
  return {
    callGraph: rebaseCallGraph(callGraph, basedir, opts.projectPath),
    matches,
    reachable,
    log: run.log,
    analysisErrors,
    analysisWarnings,
    dynamicLoadSites,
    truncated,
    approxDropped,
    ...(approxDroppedReason ? { approxDroppedReason } : {}),
    ...(dataflowArtifact ? { dataflowArtifact } : {}),
  };
}

async function fileExists(file: string): Promise<boolean> {
  try {
    await fs.access(file);
    return true;
  } catch {
    return false;
  }
}

/** Jelly is memory-hungry on large node_modules; give its Node child a larger
 * heap by default (respecting a user-provided NODE_OPTIONS if present). */
/**
 * The `--approx` crash guard, shipped as plain CJS outside `dist/` so the same
 * path works from source (`npx tsx`) and from the built CLI. Resolved by walking
 * up to the package root rather than assuming a layout.
 */
function approxGuardPath(): string | undefined {
  let dir = path.dirname(fileURLToPath(import.meta.url));
  for (let i = 0; i < 6; i++) {
    const candidate = path.join(dir, 'runtime', 'approx-guard.cjs');
    if (existsSync(candidate)) return candidate;
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return undefined;
}

/**
 * Render an argv as a line that can be pasted into a shell verbatim. Quoting is
 * deliberately conservative — anything outside a safe set is single-quoted — so
 * a path with a space or a glob character survives the round trip.
 */
export function shellQuote(argv: readonly string[]): string {
  return argv
    .map((a) => (/^[A-Za-z0-9_@%+=:,./-]+$/.test(a) ? a : `'${a.replace(/'/g, `'\\''`)}'`))
    .join(' ');
}

/**
 * The heap cap the Jelly subprocess ACTUALLY runs with, and where it came from.
 *
 * `jellyChildEnv` lets a `--max-old-space-size` already present in `NODE_OPTIONS`
 * win over `MARABOU_MAX_OLD_SPACE_MB` / the 8 GB default — that flag is what V8
 * enforces. Everything that reasons about "Jelly's cap" (the memory watchdog, the
 * failure classifier, the remedy text) must read the SAME number, or a user who
 * set `NODE_OPTIONS=--max-old-space-size=16384` gets a watchdog that kills a
 * healthy Jelly at ~9.4 GB (1.15 × 8192) and a hint quoting the wrong cap.
 * Node applies the LAST occurrence of the flag, so the last match wins here too.
 */
export function effectiveJellyHeap(
  childEnv: NodeJS.ProcessEnv,
): { mb: number; source: 'node-options' | 'env' | 'default' } {
  const flags = [...(childEnv.NODE_OPTIONS ?? '').matchAll(/--max[-_]old[-_]space[-_]size[= ]+(\d+)/g)];
  const last = flags.at(-1)?.[1];
  if (last !== undefined && Number(last) > 0) return { mb: Number(last), source: 'node-options' };
  return resolveHeapMb(childEnv) !== undefined
    ? { mb: jellyHeapMb(childEnv), source: 'env' }
    : { mb: jellyHeapMb(childEnv), source: 'default' };
}

export function jellyChildEnv(
  approx: boolean,
  baseEnv: NodeJS.ProcessEnv = process.env,
): NodeJS.ProcessEnv {
  const env = { ...baseEnv };
  // The cap comes from `jellyHeapMb`, which honours MARABOU_MAX_OLD_SPACE_MB and
  // falls back to the historical 8 GB. It used to be pinned at 8192 here, which
  // meant the configured cap reached Jelly only when something else had already
  // put it in NODE_OPTIONS — in practice only `scripts/marabou.sh`. An explicit
  // NODE_OPTIONS cap from the caller still wins, as it always did.
  // Node accepts the flag with `-` or `_` separators; an explicit cap in EITHER
  // spelling must win, or appending ours after it would override the caller's cap
  // (Node applies the last occurrence). Same pattern as `effectiveJellyHeap`.
  if (!/--max[-_]old[-_]space[-_]size/.test(env.NODE_OPTIONS ?? '')) {
    env.NODE_OPTIONS = `${env.NODE_OPTIONS ? `${env.NODE_OPTIONS} ` : ''}--max-old-space-size=${jellyHeapMb(baseEnv)}`;
  }
  // Approx force-executes library code with a universal Proxy standing in for
  // values it cannot resolve. When that proxy reaches `Module._resolveFilename`
  // as the `parent`, Node reads a truthy non-string `filename`, slips past its
  // own `if (!parentPath)` check and hits `CHECK(args[0]->IsString())` in
  // `GetNearestParentPackageJSON` — aborting the process with SIGABRT, which is
  // NOT a catchable exception. The guard turns that state into MODULE_NOT_FOUND,
  // which approx already handles.
  //
  // Injected via NODE_OPTIONS because the abort happens in the children Jelly's
  // ProcessManager forks (`stdio: "inherit"`), not in Jelly itself — a require
  // inside our own process would never reach them.
  if (approx) {
    const guard = approxGuardPath();
    if (guard) env.NODE_OPTIONS = `--require ${guard} ${env.NODE_OPTIONS ?? ''}`.trim();
    else logger.debug('approx crash guard not found on disk; running without it.');
  }
  return env;
}

/**
 * Every live Jelly process GROUP, and a last-resort reaper for them.
 *
 * Jelly is spawned `detached`, in its own process group, so that a timeout or a
 * cancel can signal the WHOLE tree — Jelly plus the approx interpreter it forks.
 * The cost of that isolation is the case this registry exists for: when OUR
 * process dies, the group is not part of our tree and nothing reaps it. Measured
 * in the wild — stopping the server left five `approx.js` processes reparented to
 * init, two of them still burning CPU and ~470 MB each an hour later, past their
 * own `--timeout`.
 *
 * `exit` covers a normal or thrown death; the signal handlers cover the way a
 * parent is usually stopped, and re-raise afterwards so the exit status still
 * reflects the signal. Handlers are installed ONCE, on first use, so a long-lived
 * server does not accumulate them.
 */
const liveJellyGroups = new Set<number>();
let reaperInstalled = false;

function reapJellyGroups(): void {
  for (const pid of liveJellyGroups) {
    try {
      process.kill(-pid, 'SIGKILL'); // negative pid = the whole group
    } catch {
      /* already gone */
    }
  }
  liveJellyGroups.clear();
}

function installJellyReaper(): void {
  if (reaperInstalled) return;
  reaperInstalled = true;
  // Must be synchronous: `exit` allows no async work.
  process.on('exit', reapJellyGroups);
  for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP'] as const) {
    const onSignal = (): void => {
      reapJellyGroups();
      // Re-raise so the exit status still reflects the signal. Only OUR listener
      // is removed — `removeAllListeners` would silently take out the worker's
      // abort handler and anything a library consumer installed.
      process.off(sig, onSignal);
      if (process.listenerCount(sig) === 0) process.kill(process.pid, sig);
    };
    process.on(sig, onSignal);
  }
}


/**
 * Severity for a line of Jelly's output.
 *
 * Jelly's logger prints the MESSAGE ONLY — `winston.format.printf(({message}) =>
 * message)` — and conveys the level as an ANSI colour, which `--no-tty` (which
 * Marabou always passes) suppresses. So the level is simply not present in the
 * stream, and it has to be recovered from the text.
 *
 * Most call sites hand-write a `Warning:` / `Error:` prefix, but 24 of them do
 * not, and those are the interesting ones — a sandbox escape during `--approx`,
 * a module that failed to load or parse. Matching only the prefix filed all of
 * them as `info`, where a reader filtering for problems would never see them.
 *
 * The table below is DERIVED from `vendor/jelly/src` (we vendor the fork, so the
 * source is right here) and `jelly-log-levels.test.ts` re-derives it to fail if
 * the fork gains a message this misses. Patterns rather than prefixes because
 * several messages begin with an interpolated value.
 */
const JELLY_UNPREFIXED: { re: RegExp; level: ScanLogLevel }[] = [
  // --- error ---
  { re: /^Call .* is outside module function/, level: 'error' },
  { re: /^Call graph contains file .* without functions/, level: 'error' },
  { re: /^Location .* not found/, level: 'error' },
  { re: /^No function surrounding call/, level: 'error' },
  { re: /^Time limit reached, pattern matching aborted/, level: 'error' },
  { re: /^TypeScript internal error while querying type at/, level: 'error' },
  { re: /^Unexpected message from child process/, level: 'error' },
  // --- warn ---
  { re: /^Entry .* found in .*, missing in/, level: 'warn' },
  { re: /^File .* found in .*, missing in/, level: 'warn' },
  { re: /^Ignoring module /, level: 'warn' },
  { re: /^Missed match for pattern #/, level: 'warn' },
  { re: /^Multiple patterns with ID/, level: 'warn' },
  { re: /^No synthetic module function for file/, level: 'warn' },
  { re: /^Received abort signal, analysis aborted/, level: 'warn' },
  { re: /^Relative module reference from/, level: 'warn' },
  { re: /^Time limit reached, analysis aborted/, level: 'warn' },
  { re: /^TypeScript internal error while querying type:/, level: 'warn' },
  { re: /^Unable to determine module function for/, level: 'warn' },
  { re: /^Unable to load /, level: 'warn' },
  { re: /^Unable to parse /, level: 'warn' },
  { re: /^Unable to resolve module/, level: 'warn' },
  { re: /^Unexpected exception \(insufficient sandboxing\?\)/, level: 'warn' },
  { re: /^Unexpected match for pattern #/, level: 'warn' },
  { re: /^Zero files analyzed/, level: 'warn' },
];

/** Recover the severity of one line of Jelly output. See JELLY_UNPREFIXED. */
export function classifyJellyLine(line: string): ScanLogLevel {
  if (line.startsWith('Error')) return 'error';
  if (line.startsWith('Warning')) return 'warn';
  for (const { re, level } of JELLY_UNPREFIXED) if (re.test(line)) return level;
  return 'info';
}


interface JellyRun {
  code: number | null;
  signal: NodeJS.Signals | null;
  timedOut: boolean;
  log: string;
  /**
   * Highest resident memory the Jelly process reached, in bytes; `undefined` when
   * it could not be sampled (non-Linux). This is the ONLY evidence that separates
   * "slow" from "thrashing GC just under the heap cap" — see `classifyJellyFailure`.
   */
  peakRssBytes?: number;
  /**
   * Set when MARABOU'S OWN memory watchdog killed the process: RSS stayed above
   * the pressure threshold continuously for the sustain window (see
   * `heapPressurePolicy`). It is direct evidence, not an inference from a peak, so
   * it outranks every other signal except V8's own heap message.
   */
  memoryPressureKill?: boolean;
  /** How long RSS sat at the ceiling, in ms — the evidence behind the label. */
  sustainedPressureMs?: number;
  /** The heap cap this process ran with (`effectiveJellyHeap`) and its origin. */
  heapCap?: { mb: number; source: 'node-options' | 'env' | 'default' };
}

function spawnJelly(
  command: string,
  args: string[],
  env: NodeJS.ProcessEnv,
  killAfterMs?: number,
  signal?: AbortSignal,
): Promise<JellyRun> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new JellyError('Analysis cancelled.'));
      return;
    }
    // `detached` puts Jelly in its OWN process group so the hard-kill can signal
    // the WHOLE tree — Jelly's --approx interpreter runs in a forked grandchild
    // that a plain `child.kill()` on the parent would orphan (leaking a stuck,
    // CPU-burning process).
    const child = spawn(command, args, { stdio: ['ignore', 'pipe', 'pipe'], env, detached: true });
    // The group is only reapable while we know its pid; register it for the
    // last-resort reaper and drop it again the moment the process is gone.
    installJellyReaper();
    if (child.pid) liveJellyGroups.add(child.pid);
    let log = '';
    let timedOut = false;
    let aborted = false;
    let memoryPressureKill = false;
    let sustainedPressureMs = 0;
    // Stream Jelly's output into the scan log LINE BY LINE instead of dumping
    // `log` when it exits. If this process is killed mid-analysis (a V8 heap
    // abort, an approx SIGABRT) the accumulated string dies with it — and that
    // is precisely the run whose output would have explained the failure.
    const streaming = scanLog.enabled();
    let pending = '';
    const emit = (line: string): void => {
      if (!line) return;
      scanLog.write({
        level: classifyJellyLine(line),
        actor: ACTOR.jelly,
        how: HOW.subprocess,
        msg: line,
      });
    };
    const onData = (b: Buffer) => {
      const chunk = b.toString();
      log += chunk;
      if (!streaming) return;
      pending += chunk;
      const lines = pending.split('\n');
      // The last element is an incomplete line — hold it until more arrives.
      pending = lines.pop() ?? '';
      for (const l of lines) emit(l.trimEnd());
    };
    const flushPending = (): void => {
      if (!streaming || !pending) return;
      emit(pending.trimEnd());
      pending = '';
    };
    child.stdout.on('data', onData);
    child.stderr.on('data', onData);

    const killTree = (): void => {
      try {
        if (child.pid) process.kill(-child.pid, 'SIGKILL'); // negative pid = the group
      } catch {
        child.kill('SIGKILL'); // group gone/single process — fall back to the child
      }
    };
    // Watch Jelly's own memory. The peak has to be recorded WHILE it runs: if the
    // watchdog below kills it, the process is gone before anything can be asked of
    // it, and SIGKILL leaves no diagnostic of its own.
    //
    // The sampler ALSO arms the active watchdog: a process pinned at its heap
    // ceiling is thrashing GC, and left alone it either aborts anyway or burns the
    // whole time budget and is then reported as a plain `timeout` — sending the
    // analyst to raise a time budget that was never the constraint (measured:
    // 10 602 MB against a 10 240 MB cap). Killing it here preempts a death that is
    // already decided AND, unlike the timeout path, records WHY.
    // The cap V8 really enforces for THIS child — a NODE_OPTIONS cap included.
    const heapCap = effectiveJellyHeap(env);
    const pressure = heapPressurePolicy(heapCap.mb);
    const rss = child.pid
      ? startRssSampler(child.pid, {
          ...(pressure.enabled
            ? {
                pressure: {
                  thresholdBytes: pressure.thresholdBytes,
                  sustainedMs: pressure.sustainedMs,
                  onPressure: ({ rssBytes, sustainedMs }) => {
                    memoryPressureKill = true;
                    sustainedPressureMs = sustainedMs;
                    logger.warn(
                      `Jelly has been at its memory ceiling for ${Math.round(sustainedMs / 1000)}s ` +
                        `(RSS ${Math.round(rssBytes / 1024 / 1024)} MB against a ${pressure.capMb} MB ` +
                        'heap cap) — stopping it. A process that stays there is collecting garbage, ' +
                        'not making progress; more time would not have helped.',
                    );
                    killTree();
                  },
                },
              }
            : {}),
        })
      : undefined;
    const timer = killAfterMs
      ? setTimeout(() => {
          timedOut = true;
          killTree();
        }, killAfterMs)
      : undefined;
    // Cancellation: kill the WHOLE Jelly group (jelly + approx grandchild) — the
    // same reap the timeout uses — so nothing is left orphaned, then reject.
    const onAbort = (): void => {
      aborted = true;
      killTree();
    };
    signal?.addEventListener('abort', onAbort, { once: true });
    const cleanup = (): void => {
      if (timer) clearTimeout(timer);
      rss?.stop();
      signal?.removeEventListener('abort', onAbort);
      // A killed Jelly can leave its last line unterminated; it is often the
      // most informative one, so it must not be dropped for lack of a newline.
      flushPending();
    };

    child.on('error', (err) => {
      if (child.pid) liveJellyGroups.delete(child.pid);
      cleanup();
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        reject(
          new JellyError(
            `Could not launch Jelly ("${command}").`,
            'Jelly ships with Marabou as a vendored fork — run `npm install` to build it ' +
              '(vendor/jelly), or point at another copy with --jelly-bin / JELLY_BIN. See SETUP.md.',
            { cause: err },
          ),
        );
      } else {
        reject(new JellyError(`Jelly failed to start: ${err.message}`, undefined, { cause: err }));
      }
    });

    child.on('close', (code, sig) => {
      if (child.pid) liveJellyGroups.delete(child.pid);
      cleanup();
      // A cancel killed the group — surface it as a cancellation, not a result.
      if (aborted) {
        reject(new JellyError('Analysis cancelled.'));
        return;
      }
      // Jelly exits 0 even with analysis warnings. A crash (missing call graph)
      // is diagnosed by the caller via jellyFailure().
      const peakRssBytes = rss?.peakBytes();
      resolve({
        code,
        signal: sig,
        timedOut,
        log,
        ...(peakRssBytes ? { peakRssBytes } : {}),
        ...(memoryPressureKill ? { memoryPressureKill, sustainedPressureMs } : {}),
        heapCap,
      });
    });
  });
}

/** V8 aborting on its OWN heap cap. Unambiguous, and it names the real remedy. */
const V8_HEAP_LIMIT_RE = /JavaScript heap out of memory|Reached heap limit|heap out of memory/i;

/**
 * The native assertion approx can trigger — NOT a memory problem at all.
 * `runtime/approx-guard.cjs` exists to prevent the `_resolveFilename` variant;
 * the `Blob`/`File` variant is handled by a patch in the vendored Jelly fork.
 */
const NATIVE_ABORT_RE = /Assertion failed|CHECK\(|GetNearestParentPackageJSON|node::Abort/i;

/**
 * The Jelly fork's report that its approx interpreter died on its own.
 *
 * This is the ONLY notice that the interpreter is gone: since the fork gained an
 * `exit`/`error` handler the analysis CONTINUES with the hints already collected
 * (sound — hints only ADD edges) and Jelly exits 0 with a call graph, so nothing
 * downstream fails. The death is therefore invisible unless this line is read: a
 * package can come back with quietly reduced recall and no signal at all.
 */
const APPROX_CHILD_DEATH_RE =
  /Approximate interpretation process died unexpectedly \((?:signal (\w+)|exit code (-?\d+))\)/;

/**
 * Was the approx interpreter killed for a MEMORY reason, and which one?
 *
 * SIGABRT is V8 aborting on its own `--max-old-space-size`; SIGKILL with no
 * message is the kernel's OOM killer. Any other death (a native assertion, a
 * clean non-zero exit) is not a resource problem and must not be reported as one —
 * the remedies would be wrong.
 */
export function approxChildResourceCause(
  log: string,
): { cause: 'heap-cap' | 'os-oom'; signal: string | null; exitCode: number | null } | undefined {
  const m = APPROX_CHILD_DEATH_RE.exec(log);
  if (!m) return undefined;
  const signal = m[1] ?? null;
  const exitCode = m[2] === undefined ? null : Number(m[2]);
  if (signal === 'SIGABRT') return { cause: 'heap-cap', signal, exitCode };
  if (signal === 'SIGKILL') return { cause: 'os-oom', signal, exitCode };
  return undefined;
}

/**
 * Why a Jelly run failed to produce a call graph. Each cause needs a DIFFERENT
 * remedy, and several of them were previously indistinguishable:
 *
 *  - `timeout`       our watchdog killed the process group after `killAfterMs`,
 *                    and memory was not the constraint. Raise the budget.
 *  - `heap-pressure` our watchdog killed it while it sat just under its heap cap.
 *                    A bigger time budget mostly buys more GC thrashing; raise the
 *                    CAP or narrow the scope. (Measured: 10 602 MB against a
 *                    10 240 MB cap, reported as a plain `timeout` before this.)
 *  - `heap-cap`      V8 hit ITS OWN `--max-old-space-size` and said so. RAISE it.
 *  - `os-oom`        the kernel's OOM killer took it: the HOST ran out of RAM.
 *                    Raising the cap makes this WORSE — lower the footprint.
 *  - `native-abort`  approx's universal Proxy reached native code that asserts.
 *                    A memory setting cannot help; drop approx or fix the guard.
 *  - `silent-exit`   Jelly exited 0 having produced nothing. The cause originally
 *                    measured (the `--approx` child dying with no `exit`/`error`
 *                    handler in `ProcessManager`) is fixed in the fork, delta 12;
 *                    kept as the catch-all for any other exit-0-without-output.
 */
export type JellyFailureKind =
  | 'timeout'
  | 'heap-pressure'
  | 'heap-cap'
  | 'os-oom'
  | 'native-abort'
  | 'silent-exit'
  | 'unknown';

/**
 * Fraction of the configured cap at which a killed run is read as memory-bound
 * rather than merely slow.
 *
 * RSS is compared against the HEAP cap, which is not an apples-to-apples bound —
 * RSS also carries code, stacks and external allocations, and runs about 1.25× the
 * heap (`RSS_OVER_HEAP` in `util/heap.ts`). That makes this threshold conservative
 * in the safe direction: at 0.9 the heap itself is only ~72% full, so a process has
 * to be genuinely close to the cap to trip it. The measured case was 1.03×.
 */
const HEAP_PRESSURE_RATIO = 0.9;

/**
 * Classify a failed Jelly run. Pure (unit-testable).
 *
 * The LOG is consulted before the signal, because the signal alone cannot tell
 * these apart: Marabou's own approx watchdog kills the group with SIGKILL
 * (`killTree`), which is the same signal the kernel's OOM killer uses; and
 * SIGABRT is emitted BOTH by V8 on `Reached heap limit` and by Node's native
 * assertions when approx force-executes library code. Only Jelly's output
 * separates them, so an explicit V8 heap message wins over everything —
 * including `timedOut`, since a run that printed it was already out of memory
 * when our timer happened to fire.
 */
export function classifyJellyFailure(
  run: JellyRun,
  approx: boolean,
  capMb: number = run.heapCap?.mb ?? jellyHeapMb(),
): JellyFailureKind {
  if (V8_HEAP_LIMIT_RE.test(run.log)) return 'heap-cap';
  // OUR watchdog killed it for sustained memory pressure. This is observed, not
  // inferred, so it outranks everything below — including `timedOut` (the kill
  // may race the time budget) and a native-abort signature that an earlier,
  // survived approx child may have left in the log.
  if (run.memoryPressureKill) return 'heap-pressure';
  if (NATIVE_ABORT_RE.test(run.log)) return 'native-abort';
  // `timedOut` is set ONLY by our own killAfterMs timer, so it is trustworthy
  // once the two unambiguous log signatures above are ruled out. But it does not
  // say WHY the run was slow: a process thrashing GC just under its cap looks
  // identical from outside to one that is merely working through a lot of code —
  // V8 prints nothing until it gives up, and we killed it first. The peak RSS is
  // the tiebreaker, and without it (non-Linux) this falls back to the old answer.
  if (run.timedOut) {
    const peak = run.peakRssBytes;
    if (peak !== undefined && peak >= capMb * 1024 * 1024 * HEAP_PRESSURE_RATIO) {
      return 'heap-pressure';
    }
    return 'timeout';
  }
  // SIGABRT with no diagnostic text: V8's heap abort normally prints, so under
  // approx the likelier cause is a native assertion in force-executed code.
  if (run.signal === 'SIGABRT') return approx ? 'native-abort' : 'heap-cap';
  // Nobody we know of asked for this death, and the process left no message.
  if (run.signal === 'SIGKILL' || run.code === 137 || run.code === null) return 'os-oom';
  // Exited cleanly, yet the caller has no call graph — Jelly gave up without
  // saying so. Reproduced by killing the approx interpreter child mid-analysis:
  // Jelly stops at whatever module it was on and exits 0.
  if (run.code === 0) return 'silent-exit';
  return 'unknown';
}

/** One-line, human-readable cause, for the report and the scan log. */
export function jellyFailureSummary(kind: JellyFailureKind): string {
  switch (kind) {
    case 'timeout':
      return 'exceeded its time budget';
    case 'heap-pressure':
      return 'was stopped while pinned at its heap cap (thrashing GC, not merely slow)';
    case 'heap-cap':
      return 'ran out of heap (V8 hit its own --max-old-space-size)';
    case 'os-oom':
      return 'was killed by the OS out-of-memory killer';
    case 'native-abort':
      return 'aborted in native code while force-executing library code';
    case 'silent-exit':
      return 'exited cleanly without producing a call graph';
    case 'unknown':
      return 'failed for an unrecognized reason';
  }
}

/** Remedy text per cause. Mirrors the worker-side split in `fork-runner.ts`. */
function jellyFailureHint(
  kind: JellyFailureKind,
  peakRssBytes?: number,
  heapCap: { mb: number; source: 'node-options' | 'env' | 'default' } = effectiveJellyHeap(
    jellyChildEnv(false),
  ),
): string {
  const capMb = heapCap.mb;
  const totalGb = (os.totalmem() / 1024 ** 3).toFixed(1);
  const freeGb = (os.freemem() / 1024 ** 3).toFixed(1);
  const capNow =
    heapCap.source === 'node-options'
      ? `NODE_OPTIONS set --max-old-space-size=${capMb} for Jelly (it overrides ${HEAP_MB_ENV})`
      : heapCap.source === 'env'
        ? `${HEAP_MB_ENV}=${capMb} was passed to Jelly`
        : `${HEAP_MB_ENV} is not set, so Jelly got Marabou's default of ${capMb} MB`;
  const host = `Host RAM: ${totalGb} GB total, ${freeGb} GB free at the time of the failure.`;

  switch (kind) {
    case 'timeout':
      return (
        'The hard timeout was hit, and memory was not the constraint. Raise it, or pass ' +
        '--timeout <sec> to let Jelly stop cleanly. With --approx the budget that usually ' +
        'bites is --approx-timeout, not --timeout.'
      );
    case 'heap-pressure': {
      const peakMb = peakRssBytes !== undefined ? Math.round(peakRssBytes / 1024 / 1024) : undefined;
      return (
        `Jelly was at its memory ceiling` +
        `${peakMb !== undefined ? ` (peak RSS ${peakMb} MB against a ${capMb} MB cap)` : ''} — ` +
        `it was thrashing GC, not merely working slowly, so it was stopped ` +
        `(either by the memory watchdog after a sustained plateau, or by the time ` +
        `budget while it sat there). ${capNow}. ${host}\n` +
        `Raising the time budget alone mostly buys more thrashing. Prefer:\n` +
        `  • ${HEAP_PRESSURE_ENV}=off        if you want the run to continue anyway\n` +
        `  • raise ${HEAP_MB_ENV}          if the host has the RAM to spare\n` +
        '  • --analyze-packages <pkg...>   narrow what is analysed\n' +
        '  • --max-indirections 3          bound the fixpoint\n' +
        '  • --no-approx                   approx analyses far more dependency code'
      );
    }
    case 'heap-cap':
      return (
        `Jelly exceeded ITS OWN heap cap. ${capNow}. ${host}\n` +
        `Raise ${HEAP_MB_ENV} in .env (e.g. ${Math.min(capMb * 2, Math.floor((os.totalmem() / 1024 ** 2) * 0.7))}) ` +
        '— but keep it well under total RAM, or the OS killer takes over instead. ' +
        'Auto-concurrency budgets the raised cap per job, so raising it lowers parallelism. ' +
        'Narrowing the scope (--analyze-packages <pkg...>) or --max-indirections 3 costs less memory.'
      );
    case 'os-oom':
      return (
        `The OS OUT-OF-MEMORY KILLER terminated Jelly — the whole machine ran out of RAM, ` +
        `not just this process's heap. ${capNow}. ${host}\n` +
        `Do NOT raise ${HEAP_MB_ENV}: a higher cap lets Jelly climb further before the kernel ` +
        'steps in. Reduce the footprint instead —\n' +
        '  • --concurrency 1                   analyze one package at a time\n' +
        `  • lower ${HEAP_MB_ENV}              so each job stays well inside free RAM\n` +
        '  • --no-approx                       approx analyzes far more dependency code\n' +
        '  • --max-indirections 3              bound Jelly\'s fixpoint\n' +
        '  • on Linux, increase vm.max_map_count (see SETUP.md)'
      );
    case 'native-abort':
      return (
        'Jelly aborted inside native code, which no memory setting can fix. This is approx ' +
        'force-executing library code with a Proxy that reached a native assertion. Re-run with ' +
        '--no-approx to confirm; if that succeeds, the analysis is sound (approx only ADDS edges).'
      );
    case 'silent-exit':
      return (
        'Jelly reported success but wrote no call graph, so it stopped part-way without saying ' +
        'why. The --approx interpreter dying no longer causes this (the vendored Jelly now ' +
        'continues with the hints it has), so check the Jelly output above for the last module ' +
        'it reached. Re-run with --no-approx to isolate approx — if that succeeds, the result is ' +
        'sound (approx only ADDS edges) and the only loss is recall on dynamic code.'
      );
    case 'unknown':
      return (
        "See Jelly's output above for the cause. Try --timeout <sec> or --analyze-packages <pkg...> " +
        'to narrow the analysis.'
      );
  }
}

/**
 * Build a diagnostic JellyError for a run that failed to produce a call graph.
 * Surfaces Jelly's own output (the real cause) plus a hint targeted at the
 * CLASSIFIED cause — the four causes have different, partly OPPOSITE remedies,
 * so a single "probably out of memory, raise the heap" message was actively
 * misleading for three of them.
 */
function jellyFailure(run: JellyRun, approx: boolean): JellyError {
  const status = `exit code ${run.code ?? 'null'}${run.signal ? `, signal ${run.signal}` : ''}`;
  const kind = classifyJellyFailure(run, approx);

  // A memory death gets a structured record naming the process and its allowance.
  // The Error's own hint says the same thing, but it reaches the USER; this reaches
  // the FILE, which is what survives to be read when tuning the host later.
  if (kind === 'heap-cap' || kind === 'heap-pressure' || kind === 'os-oom') {
    logResourceFailure({
      role: 'jelly',
      cause: kind,
      ...(run.peakRssBytes !== undefined ? { peakRssBytes: run.peakRssBytes } : {}),
      signal: run.signal ?? null,
      exitCode: run.code,
      ...(approx ? { note: 'This attempt had --approx on, which analyses far more dependency code.' } : {}),
    });
  }

  return new JellyError(
    `Jelly did not produce a call graph — it ${jellyFailureSummary(kind)} (${status}).\n\n` +
      `--- Jelly output (tail) ---\n${logTail(run.log)}\n---------------------------`,
    jellyFailureHint(kind, run.peakRssBytes, run.heapCap),
  );
}

/** Last non-empty lines of a captured log. */
function logTail(log: string, maxLines = 40): string {
  const lines = log.split('\n').filter((l) => l.trim() !== '');
  if (lines.length === 0) return '(Jelly produced no output)';
  return lines.slice(-maxLines).join('\n');
}

async function readJsonOptional<T>(file: string): Promise<T | undefined> {
  try {
    return JSON.parse(await fs.readFile(file, 'utf8')) as T;
  } catch {
    return undefined;
  }
}

/** Best-effort detection that Jelly stopped early on its time limit. */
const TIMEOUT_LOG_RE = /time[- ]?limit|timed?\s?out|analysis aborted|reached the time/i;

/** Parse "Analysis errors: N, warnings: M" from Jelly's log. */
export function parseDiagnostics(log: string): { analysisErrors: number; analysisWarnings: number } {
  const m = /Analysis errors:\s*(\d+),\s*warnings:\s*(\d+)/.exec(log);
  return {
    analysisErrors: m ? Number(m[1]) : 0,
    analysisWarnings: m ? Number(m[2]) : 0,
  };
}

/**
 * Locations of unresolved dynamic module loads from Jelly's `--warnings-unsupported`
 * log. Jelly logs each unsupported feature as `Warning: <msg> at <file>:<line>:<col>`;
 * we keep only the `Unhandled 'require'`/`Unhandled 'import'` ones (the message may
 * carry a `(no hints found)` suffix). Benign dynamic property/method warnings — which
 * cannot load a package — are dropped here so they never gate reachability.
 */
const DYNAMIC_LOAD_WARN_RE =
  /^Warning: Unhandled '(?:require|import)'[^\n]*?\bat (\S.*?:\d+:\d+)\s*$/gm;
export function parseDynamicLoadSites(log: string): LocationJSON[] {
  const sites: LocationJSON[] = [];
  for (const m of log.matchAll(DYNAMIC_LOAD_WARN_RE)) if (m[1]) sites.push(m[1]);
  return sites;
}
