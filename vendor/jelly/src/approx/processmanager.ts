import {ChildProcess, fork} from "child_process";
import logger from "../misc/logger";
import {options} from "../options";
import {HintsJSON, RequestType, ResponseType} from "../typings/hints";
import {addPairArrayToMapSet, FilePath, mapArraySize, percent, stringify} from "../misc/util";
import {closeSync, openSync, writeSync} from "fs";
import {checkFile} from "./transform";
import {GlobalState} from "../analysis/globalstate";
import {Hints} from "./hints";
import Timer, {nanoToMs} from "../misc/timer";
import {extname, resolve} from "path";
import {isLocalRequire, isShebang, resolveModule} from "../misc/files";
import {ApproxDiagnostics} from "./diagnostics";

/**
 * Environment variable giving the approximate-interpretation child its OWN V8 heap
 * cap, in MB.
 *
 * The child needs a separate knob because a heap cap set through NODE_OPTIONS
 * applies to EVERY Node process in the tree: the caller cannot give the analysis a
 * large heap without handing the same allowance to the interpreter, so a runaway
 * child competes with its own parent for the host's RAM instead of stopping.
 * Command-line flags are processed after NODE_OPTIONS, so passing the cap in
 * execArgv overrides the inherited one for this child only.
 *
 * Unset (the default) keeps the inherited behaviour exactly as before.
 */
const APPROX_HEAP_MB_ENV = "JELLY_APPROX_MAX_OLD_SPACE_MB";

/**
 * execArgv for the approximate-interpretation child: the parent's flags with the
 * heap cap replaced, when one is configured. The parent's other flags are kept —
 * dropping a loader would break the child — and any inherited cap is removed so the
 * new one cannot be shadowed by flag order.
 */
function approxExecArgv(): Array<string> {
    const raw = process.env[APPROX_HEAP_MB_ENV]?.trim();
    const mb = raw ? Number(raw) : undefined;
    const inherited = process.execArgv.filter(a =>
        !a.startsWith("--max-old-space-size") && !a.startsWith("--max_old_space_size"));
    if (mb === undefined || !Number.isInteger(mb) || mb <= 0) {
        if (raw)
            logger.warn(`Warning: ${APPROX_HEAP_MB_ENV}="${raw}" is not a positive integer number of MB, ignoring it`);
        return process.execArgv;
    }
    return [...inherited, `--max-old-space-size=${mb}`];
}

/**
 * Manager for approximate interpretation processes.
 */
export class ProcessManager {

    private readonly p: ChildProcess;

    /**
     * Analysis hints from approximate interpretation.
     */
    readonly hints = new Hints();

    /**
     * Number of modules executed with approximate interpretation.
     */
    numExecutions = 0;

    /**
     * Number of functions that have been force-executed.
     */
    numForced = 0;

    /**
     * Number of force-executed functions that terminated with exception.
     */
    numForcedExceptions = 0;

    /**
     * Number of modules where approximate interpretation of top-level code resulted in uncaught exceptions.
     */
    numModuleExceptions = 0;

    /**
     * Total number of functions found statically in the visited files.
     */
    numStaticFunctions = 0;

    /**
     * Map from module name to set of statically resolvable requires (excluding built-ins and aliases).
     */
    staticModuleLoads = {
        "commonjs": new Map<string, Set<string>>(),
        "module": new Map<string, Set<string>>()
    };

    /**
     * Time (nanoseconds) spent on approximate interpretation.
     */
    approxTime: bigint = 0n;

    /**
     * Total code size (bytes) excluding dynamically generated code.
     */
    totalCodeSize: number = 0;

    /**
     * Resolve function for the 'execute' result promise.
     */
    private resultPromiseResolve: (() => void) | undefined;

    /**
     * Timer for measuring approximate interpretation time.
     */
    private timer: Timer | undefined;

    /**
     * Set once the child process is gone and can no longer answer.
     *
     * Approximate interpretation runs third-party code for real, so its process can
     * die on its own: a native assertion, the V8 heap cap, or the OS OOM killer.
     * When that happened there was NO handler for it — `execute()` awaited a promise
     * that only the 'message' handler ever settled, so the await never returned. The
     * analysis did not hang, which would at least have been visible: Node's event
     * loop simply had nothing left to run, so the process EXITED with status 0,
     * having written no call graph while reporting success. Reproduced by killing
     * the child mid-analysis: the log stops at whatever module was in flight (177 of
     * 2217 lines) with no error of any kind.
     */
    private childGone = false;

    /**
     * Set by `stop()`, so the child's expected exit is not reported as a failure.
     */
    private stopping = false;

    /**
     * Set once the PHASE budget (`--approx-timeout`) is spent.
     *
     * Distinct from `childGone`: nothing went wrong, we simply stopped spending time
     * on interpretation. The static analysis continues with the hints collected so
     * far, which is sound because hints only ADD call-graph edges.
     */
    private budgetSpent = false;

    /**
     * Wall clock for the whole interpretation phase, started at construction.
     */
    private readonly phaseTimer = new Timer();

    /** Modules abandoned because they exceeded the per-module budget. */
    numModuleTimeouts = 0;

    /** Modules skipped because the phase budget was already spent. */
    numModulesSkippedOutOfTime = 0;

    /** Handle of the in-flight per-module watchdog, so it can be cleared on reply. */
    private moduleWatchdog: NodeJS.Timeout | undefined;

    /**
     * Starts approximate interpretation process.
     */
    constructor(readonly a: GlobalState = new GlobalState) {
        logger.verbose("Starting approximate interpretation process");
        // When running from test, __filename is the .ts equivalent file so resolve this to the corresponding .js file.
        const resolvedDirname = __filename.endsWith(".js") ? __dirname : `${__dirname}/../../lib/approx`;
        this.p = fork(`${resolvedDirname}/approx.js`, [JSON.stringify(options)],
            {stdio: "inherit", execArgv: approxExecArgv()});
        this.p.on('message', (msg: ResponseType) => {
            if (!this.resultPromiseResolve) {
                logger.error("Unexpected message from child process");
                return;
            }
            if (logger.isDebugEnabled())
                logger.debug(`Hints received from approximate interpretation process:\n${JSON.stringify(msg, undefined, 2)}`);
            this.add(msg.hints);
            this.numForced += msg.numForced;
            this.numForcedExceptions += msg.numForcedExceptions;
            this.numModuleExceptions += msg.moduleException ? 1 : 0;
            this.numStaticFunctions += msg.numStaticFunctions;
            for (const mode of ["commonjs", "module"] as const)
                addPairArrayToMapSet(msg.staticModuleLoads[mode], this.staticModuleLoads[mode]);
            this.totalCodeSize = msg.totalCodeSize;
            this.settle();
        });
        // The child runs analyzed code for real and can die without warning. Both
        // events must settle any in-flight request: an unsettled promise is what
        // silently ended the whole analysis before.
        this.p.on('error', (err: Error) => {
            if (this.stopping)
                return;
            logger.error(`Error: Approximate interpretation process failed: ${err.message}`);
            this.markChildGone();
        });
        this.p.on('exit', (code: number | null, signal: string | null) => {
            if (this.stopping)
                return;
            // SIGABRT is the V8 heap cap or a native assertion; SIGKILL is normally
            // the OS out-of-memory killer. Name the signal: it is the only clue the
            // child leaves behind, and the remedies differ.
            logger.error(`Error: Approximate interpretation process died unexpectedly ` +
                `(${signal ? `signal ${signal}` : `exit code ${code}`}). ` +
                `Continuing without approximate interpretation for the remaining modules; ` +
                `hints collected so far are still used, so the analysis stays sound but ` +
                `recall on dynamic code is reduced.`);
            this.markChildGone();
        });
    }

    /**
     * Completes the pending `execute` request, if any, and stops the clock.
     */
    private settle() {
        if (this.moduleWatchdog) {
            clearTimeout(this.moduleWatchdog);
            this.moduleWatchdog = undefined;
        }
        if (this.timer) {
            this.approxTime += this.timer.elapsed();
            this.timer = undefined;
        }
        const resolve = this.resultPromiseResolve;
        this.resultPromiseResolve = undefined;
        resolve?.();
    }

    /**
     * Records that the child is gone and releases whoever is waiting on it.
     *
     * Deliberately DEGRADES rather than throwing. Approximate interpretation only
     * ADDS hints, and hints only ADD call-graph edges, so continuing with the ones
     * already collected is sound — it can lose recall on dynamic code, never
     * soundness. Throwing here would instead propagate out of `analyzeFiles` and
     * discard a static analysis that is otherwise complete and correct, turning a
     * partial loss into a total one.
     */
    private markChildGone() {
        this.childGone = true;
        this.settle();
    }

    /**
     * Whether the child died before the analysis was done with it.
     */
    get died(): boolean {
        return this.childGone;
    }

    /**
     * Performs approximate interpretation of the given files including files found to be reachable.
     */
    async analyzeFiles(files: Array<string>) {
        for (const file of files)
            this.a.reachedFile(resolve(options.basedir, file), true);
        for (const file of this.a.pendingFiles) {
            const m = this.a.getModuleInfo(file);
            if (this.hints.moduleIndex.has(m.toString())) {
                if (logger.isDebugEnabled())
                    logger.debug(`Skipping ${m}, module already visited`);
            } else if (!([".js", ".jsx", ".es", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"].includes(extname(file)) ||
                (extname(file) === "" && isShebang(file))))
                logger.info(`Skipping ${m}, unsupported extension`);
            else {
                if (options.printProgress)
                    logger.info(`Analyzing ${m}`);
                await this.execute(file);
            }
            // include static requires/imports found in the ASTs of the module and the modules reached dynamically
            for (const mode of ["commonjs", "module"] as const) {
                const rs = this.staticModuleLoads[mode].get(file);
                if (rs)
                    for (const r of rs)
                        try {
                            const filepath = resolveModule(mode, r, file, this.a);
                            if (filepath) {
                                if (!filepath.startsWith(options.basedir))
                                    logger.warning(`Warning: Skipping module '${r}' at ${filepath} outside basedir`);
                                else
                                    this.a.reachedFile(filepath, false, m, isLocalRequire(r));
                            }
                        } catch (e) {
                            logger.warn(`Unable to resolve module '${r}' from ${file}: ${e}`);
                        }
            }
        }
    }

    /**
     * Terminates approximate interpretation process.
     */
    stop() {
        logger.verbose("Stopping approximate interpretation process");
        // Mark first: killing the child fires 'exit', and this is a REQUESTED death,
        // not the failure the handler exists to report.
        this.stopping = true;
        this.p.kill();
    }

    /**
     * Performs approximate interpretation on the given module.
     * @param file module path
     */
    async execute(file: FilePath) {
        // Once the child is gone every further request is a no-op: `send` on a closed
        // IPC channel throws ERR_IPC_CHANNEL_CLOSED, and there is nobody left to
        // answer it. Returning immediately lets the static analysis run to completion
        // on the remaining modules.
        if (this.childGone)
            return;
        // PHASE BUDGET (--approx-timeout). Checked HERE rather than left to the
        // caller because `analyzeFiles` and the analyzer's module loop are two
        // separate call sites and both need it.
        //
        // Before this, `--timeout` did not cover interpretation AT ALL: every
        // `checkTimeout()` in the codebase sits in the solver, the analyzer or the
        // pattern matcher, so the only thing that could stop a long interpretation
        // was an external kill — which throws away the static analysis too. Measured
        // on a real app: 4015 s spent, SIGKILL, no call graph, and the caller then
        // re-ran the whole thing without --approx. Stopping here instead keeps every
        // hint collected so far and lets the static analysis proceed, which is sound:
        // hints only ADD call-graph edges.
        if (this.budgetSpent) {
            this.numModulesSkippedOutOfTime++;
            return;
        }
        if (this.phaseBudgetExceeded()) {
            this.spendBudget();
            return;
        }
        checkFile(file);
        this.timer = new Timer();
        this.numExecutions++;
        return new Promise<void>((resolve) => {
            this.resultPromiseResolve = resolve;
            // PER-MODULE WATCHDOG. The child can be ALIVE and stuck: it runs
            // third-party code for real, and a force-executed function can spin in a
            // loop the instrumented `$loop` counter never bounds. The 'exit'/'error'
            // handlers cover the child DYING; they cannot cover it livelocking, and
            // this promise is settled only by a reply — so Jelly waited forever.
            // Reproduced deterministically: silence from 78 s in, 100% CPU, until an
            // external SIGKILL 65 minutes later.
            const budgetMs = this.moduleBudgetMs();
            if (budgetMs !== undefined)
                this.moduleWatchdog = setTimeout(() => {
                    this.moduleWatchdog = undefined;
                    if (this.childGone)
                        return;
                    // The watchdog fires for EITHER reason, and they are not the same
                    // event: the per-module deadline means the interpreter livelocked,
                    // while the phase deadline means we simply stopped spending time on
                    // it. Reporting the second as the first would send a reader hunting
                    // a hang that never happened — and the per-module budget is clamped
                    // to what is left of the phase, so the phase deadline is what fires
                    // near the end of the budget.
                    if (this.phaseBudgetExceeded()) {
                        this.spendBudget();
                        return;
                    }
                    this.numModuleTimeouts++;
                    logger.error(`Error: Approximate interpretation of ${file} exceeded its ` +
                        `${Math.round(budgetMs / 1000)}s per-module budget with the interpreter ` +
                        `still alive but unresponsive (a force-executed loop the instrumented ` +
                        `counter cannot bound). Abandoning it and continuing without approximate ` +
                        `interpretation for the remaining modules; hints collected so far are ` +
                        `still used, so the analysis stays sound but recall on dynamic code is ` +
                        `reduced.`);
                    // The child is wedged, not merely slow: it cannot be asked to stop,
                    // so kill it. `stopping` is NOT set — this death IS the failure the
                    // exit handler exists to report, and markChildGone settles us.
                    try {
                        this.p.kill("SIGKILL");
                    } catch {
                        // already gone; the exit handler will settle
                    }
                    this.markChildGone();
                }, budgetMs);
            this.p.send({file} satisfies RequestType, (err: Error | null) => {
                // The channel can close between the guard above and the write.
                if (err && !this.childGone) {
                    logger.error(`Error: Unable to reach approximate interpretation process: ${err.message}`);
                    this.markChildGone();
                }
            });
        });
    }

    /**
     * Per-module budget in ms, or undefined when disabled (`--approx-module-timeout 0`).
     *
     * Never larger than what is left of the phase budget: a module allowed to run
     * past the phase deadline would make `--approx-timeout` advisory.
     */
    private moduleBudgetMs(): number | undefined {
        const secs = options.approxModuleTimeout;
        const perModule = secs !== undefined && secs > 0 ? secs * 1000 : undefined;
        const remaining = this.phaseRemainingMs();
        if (perModule === undefined)
            return remaining;
        return remaining === undefined ? perModule : Math.min(perModule, remaining);
    }

    /** Milliseconds left in the phase budget, or undefined when unbounded. */
    private phaseRemainingMs(): number | undefined {
        if (!options.approxTimeout)
            return undefined;
        const elapsed = Number(this.phaseTimer.elapsed() / 1000000n);
        return Math.max(0, options.approxTimeout * 1000 - elapsed);
    }

    /** Whether the phase budget is spent. Always false when unbounded. */
    private phaseBudgetExceeded(): boolean {
        const remaining = this.phaseRemainingMs();
        return remaining !== undefined && remaining <= 0;
    }

    /**
     * Stop interpreting because the phase budget is spent — cleanly, unlike a death.
     *
     * The child is killed (it has no more work coming) but `stopping` is set first so
     * its exit is not reported as a failure: nothing failed. Everything already
     * collected stays in `hints`.
     */
    private spendBudget() {
        if (this.budgetSpent)
            return;
        this.budgetSpent = true;
        this.numModulesSkippedOutOfTime++;
        logger.info(`Approximate interpretation budget of ${options.approxTimeout}s spent after ` +
            `${this.numExecutions} modules; continuing with the hints collected so far ` +
            `(sound — hints only add call-graph edges — with reduced recall on dynamic code).`);
        this.stopping = true;
        try {
            this.p.kill();
        } catch {
            // already gone
        }
        // MUST settle explicitly. `stopping` makes the 'exit' handler return early —
        // correctly, since this death is requested and not a failure — but that
        // handler is also what would otherwise release an in-flight `execute()`. A
        // requested kill with a pending request would hang exactly like the livelock
        // this class now exists to prevent.
        this.settle();
    }

    /** Whether interpretation stopped early, for whatever reason. */
    get stoppedEarly(): boolean {
        return this.childGone || this.budgetSpent;
    }

    /**
     * Adds the given hints.
     */
    add(newHints: HintsJSON) {
        for (const [i, s] of newHints.modules.entries())
            if (s[0] === "/") {
                // Convert file name to module name and register the file as reached.
                //
                // `entry` is false here ON PURPOSE: these modules were loaded by the
                // interpreter, not requested by the user, so they are subject to
                // --ignore-dependencies / --include-packages like any other dependency.
                // reachedFile still creates the ModuleInfo (Patching.patch resolves hint
                // locations through globalState.moduleInfos), but an out-of-scope module
                // is created with isIncluded=false and is NOT enqueued for static
                // analysis. Patching already handles that case: a module with no `loc`
                // maps to undefined in Patching.patch and its hints are dropped (it is NOT
                // counted in `modulesNotAnalyzed`, which counts hint modules with no
                // ModuleInfo at all).
                const j = s.indexOf(":eval["),
                    file = j === -1 ? s : s.substring(0, j),
                    rest = j === -1 ? "" : s.substring(j);
                const mod = this.a.reachedFile(file, false);
                newHints.modules[i] = mod.toString() + rest;
            }
        this.hints.add(newHints);
    }

    /**
     * Prints diagnostics.
     */
    printDiagnostics() {
        const staticFunctionsVisited = this.getStaticFunctionsVisited();
        logger.info(`Approximate interpretation time: ${nanoToMs(this.approxTime)}, packages visited: ${this.a.packageInfos.size}, code size: ${Math.ceil(this.totalCodeSize / 1024)}KB`);
        if (this.stoppedEarly)
            logger.info(`Approximate interpretation stopped early: ` +
                `${this.budgetSpent ? `budget of ${options.approxTimeout}s spent` : "interpreter process gone"}` +
                `${this.numModuleTimeouts > 0 ? `, ${this.numModuleTimeouts} module(s) abandoned on the per-module budget` : ""}` +
                `${this.numModulesSkippedOutOfTime > 0 ? `, ${this.numModulesSkippedOutOfTime} module(s) never interpreted` : ""}` +
                ` — hints are partial (sound, reduced recall on dynamic code)`);
        logger.info(`Modules analyzed dynamically: ${this.numExecutions}, visited: ${this.a.moduleInfos.size}, exceptions: ${this.numModuleExceptions}`); // TODO: this.a.moduleInfos currently doesn't include pseudo-modules for eval code (see also getStaticFunctionsVisited)
        logger.info(`Force-executed functions: ${this.numForced}/${this.numStaticFunctions}, ` +
            `visited: ${staticFunctionsVisited}${this.numStaticFunctions > 0 ? ` (${percent(staticFunctionsVisited / this.numStaticFunctions)})` : ""}, ` +
            `exceptions: ${this.numForcedExceptions}`);
        logger.info(`Produced hints reads: ${mapArraySize(this.hints.reads)}, writes: ${mapArraySize(this.hints.writes)}, ` +
            `requires: ${mapArraySize(this.hints.requires)}, evals: ${mapArraySize(this.hints.evals)}`);
    }

    /**
     * Returns diagnostics object.
     */
    getDiagnostics(): ApproxDiagnostics {
        return {
            died: this.childGone,
            budgetSpent: this.budgetSpent,
            moduleTimeouts: this.numModuleTimeouts,
            modulesSkippedOutOfTime: this.numModulesSkippedOutOfTime,
            time: this.approxTime,
            visitedPackages: this.a.packageInfos.size,
            codeSize: Math.ceil(this.totalCodeSize / 1024),
            modulesAnalyzed: this.numExecutions,
            modulesVisited: this.a.moduleInfos.size,
            moduleExceptions: this.numModuleExceptions,
            forceExecutedFunctions: this.numForced,
            staticFunctions: this.numStaticFunctions,
            staticFunctionsVisited: this.getStaticFunctionsVisited(),
            exceptions: this.numForcedExceptions, // fork fix: documented as force-executed function exceptions; upstream reused numModuleExceptions
            readHints: mapArraySize(this.hints.reads),
            writeHints: mapArraySize(this.hints.writes),
            requireHints: mapArraySize(this.hints.requires),
            evalHints: mapArraySize(this.hints.evals)
        };
    }

    private getStaticFunctionsVisited(): number {
        let c = 0;
        for (const f of this.hints.functions) {
            const i = parseInt(f);
            if (!this.hints.modules[i].endsWith("]")) // skips "...:eval[...]"
                c++;
        }
        return c;
    }

    /**
     * Saves diagnostics to JSON file.
     */
    saveDiagnosticsToFile(file: string) {
        const fd = openSync(file, "w");
        writeSync(fd, stringify(this.getDiagnostics()));
        closeSync(fd);
        logger.info(`Approximate interpretation diagnostics written to ${file}`);
    }
}