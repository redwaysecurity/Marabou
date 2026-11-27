"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.ProcessManager = void 0;
const child_process_1 = require("child_process");
const logger_1 = __importDefault(require("../misc/logger"));
const options_1 = require("../options");
const util_1 = require("../misc/util");
const fs_1 = require("fs");
const transform_1 = require("./transform");
const globalstate_1 = require("../analysis/globalstate");
const hints_1 = require("./hints");
const timer_1 = __importStar(require("../misc/timer"));
const path_1 = require("path");
const files_1 = require("../misc/files");
const APPROX_HEAP_MB_ENV = "JELLY_APPROX_MAX_OLD_SPACE_MB";
function approxExecArgv() {
    const raw = process.env[APPROX_HEAP_MB_ENV]?.trim();
    const mb = raw ? Number(raw) : undefined;
    const inherited = process.execArgv.filter(a => !a.startsWith("--max-old-space-size") && !a.startsWith("--max_old_space_size"));
    if (mb === undefined || !Number.isInteger(mb) || mb <= 0) {
        if (raw)
            logger_1.default.warn(`Warning: ${APPROX_HEAP_MB_ENV}="${raw}" is not a positive integer number of MB, ignoring it`);
        return process.execArgv;
    }
    return [...inherited, `--max-old-space-size=${mb}`];
}
class ProcessManager {
    a;
    p;
    hints = new hints_1.Hints();
    numExecutions = 0;
    numForced = 0;
    numForcedExceptions = 0;
    numModuleExceptions = 0;
    numStaticFunctions = 0;
    staticModuleLoads = {
        "commonjs": new Map(),
        "module": new Map()
    };
    approxTime = 0n;
    totalCodeSize = 0;
    resultPromiseResolve;
    timer;
    childGone = false;
    stopping = false;
    budgetSpent = false;
    phaseTimer = new timer_1.default();
    numModuleTimeouts = 0;
    numModulesSkippedOutOfTime = 0;
    moduleWatchdog;
    constructor(a = new globalstate_1.GlobalState) {
        this.a = a;
        logger_1.default.verbose("Starting approximate interpretation process");
        const resolvedDirname = __filename.endsWith(".js") ? __dirname : `${__dirname}/../../lib/approx`;
        this.p = (0, child_process_1.fork)(`${resolvedDirname}/approx.js`, [JSON.stringify(options_1.options)], { stdio: "inherit", execArgv: approxExecArgv() });
        this.p.on('message', (msg) => {
            if (!this.resultPromiseResolve) {
                logger_1.default.error("Unexpected message from child process");
                return;
            }
            if (logger_1.default.isDebugEnabled())
                logger_1.default.debug(`Hints received from approximate interpretation process:\n${JSON.stringify(msg, undefined, 2)}`);
            this.add(msg.hints);
            this.numForced += msg.numForced;
            this.numForcedExceptions += msg.numForcedExceptions;
            this.numModuleExceptions += msg.moduleException ? 1 : 0;
            this.numStaticFunctions += msg.numStaticFunctions;
            for (const mode of ["commonjs", "module"])
                (0, util_1.addPairArrayToMapSet)(msg.staticModuleLoads[mode], this.staticModuleLoads[mode]);
            this.totalCodeSize = msg.totalCodeSize;
            this.settle();
        });
        this.p.on('error', (err) => {
            if (this.stopping)
                return;
            logger_1.default.error(`Error: Approximate interpretation process failed: ${err.message}`);
            this.markChildGone();
        });
        this.p.on('exit', (code, signal) => {
            if (this.stopping)
                return;
            logger_1.default.error(`Error: Approximate interpretation process died unexpectedly ` +
                `(${signal ? `signal ${signal}` : `exit code ${code}`}). ` +
                `Continuing without approximate interpretation for the remaining modules; ` +
                `hints collected so far are still used, so the analysis stays sound but ` +
                `recall on dynamic code is reduced.`);
            this.markChildGone();
        });
    }
    settle() {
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
    markChildGone() {
        this.childGone = true;
        this.settle();
    }
    get died() {
        return this.childGone;
    }
    async analyzeFiles(files) {
        for (const file of files)
            this.a.reachedFile((0, path_1.resolve)(options_1.options.basedir, file), true);
        for (const file of this.a.pendingFiles) {
            const m = this.a.getModuleInfo(file);
            if (this.hints.moduleIndex.has(m.toString())) {
                if (logger_1.default.isDebugEnabled())
                    logger_1.default.debug(`Skipping ${m}, module already visited`);
            }
            else if (!([".js", ".jsx", ".es", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"].includes((0, path_1.extname)(file)) ||
                ((0, path_1.extname)(file) === "" && (0, files_1.isShebang)(file))))
                logger_1.default.info(`Skipping ${m}, unsupported extension`);
            else {
                if (options_1.options.printProgress)
                    logger_1.default.info(`Analyzing ${m}`);
                await this.execute(file);
            }
            for (const mode of ["commonjs", "module"]) {
                const rs = this.staticModuleLoads[mode].get(file);
                if (rs)
                    for (const r of rs)
                        try {
                            const filepath = (0, files_1.resolveModule)(mode, r, file, this.a);
                            if (filepath) {
                                if (!filepath.startsWith(options_1.options.basedir))
                                    logger_1.default.warning(`Warning: Skipping module '${r}' at ${filepath} outside basedir`);
                                else
                                    this.a.reachedFile(filepath, false, m, (0, files_1.isLocalRequire)(r));
                            }
                        }
                        catch (e) {
                            logger_1.default.warn(`Unable to resolve module '${r}' from ${file}: ${e}`);
                        }
            }
        }
    }
    stop() {
        logger_1.default.verbose("Stopping approximate interpretation process");
        this.stopping = true;
        this.p.kill();
    }
    async execute(file) {
        if (this.childGone)
            return;
        if (this.budgetSpent) {
            this.numModulesSkippedOutOfTime++;
            return;
        }
        if (this.phaseBudgetExceeded()) {
            this.spendBudget();
            return;
        }
        (0, transform_1.checkFile)(file);
        this.timer = new timer_1.default();
        this.numExecutions++;
        return new Promise((resolve) => {
            this.resultPromiseResolve = resolve;
            const budgetMs = this.moduleBudgetMs();
            if (budgetMs !== undefined)
                this.moduleWatchdog = setTimeout(() => {
                    this.moduleWatchdog = undefined;
                    if (this.childGone)
                        return;
                    if (this.phaseBudgetExceeded()) {
                        this.spendBudget();
                        return;
                    }
                    this.numModuleTimeouts++;
                    logger_1.default.error(`Error: Approximate interpretation of ${file} exceeded its ` +
                        `${Math.round(budgetMs / 1000)}s per-module budget with the interpreter ` +
                        `still alive but unresponsive (a force-executed loop the instrumented ` +
                        `counter cannot bound). Abandoning it and continuing without approximate ` +
                        `interpretation for the remaining modules; hints collected so far are ` +
                        `still used, so the analysis stays sound but recall on dynamic code is ` +
                        `reduced.`);
                    try {
                        this.p.kill("SIGKILL");
                    }
                    catch {
                    }
                    this.markChildGone();
                }, budgetMs);
            this.p.send({ file }, (err) => {
                if (err && !this.childGone) {
                    logger_1.default.error(`Error: Unable to reach approximate interpretation process: ${err.message}`);
                    this.markChildGone();
                }
            });
        });
    }
    moduleBudgetMs() {
        const secs = options_1.options.approxModuleTimeout;
        const perModule = secs !== undefined && secs > 0 ? secs * 1000 : undefined;
        const remaining = this.phaseRemainingMs();
        if (perModule === undefined)
            return remaining;
        return remaining === undefined ? perModule : Math.min(perModule, remaining);
    }
    phaseRemainingMs() {
        if (!options_1.options.approxTimeout)
            return undefined;
        const elapsed = Number(this.phaseTimer.elapsed() / 1000000n);
        return Math.max(0, options_1.options.approxTimeout * 1000 - elapsed);
    }
    phaseBudgetExceeded() {
        const remaining = this.phaseRemainingMs();
        return remaining !== undefined && remaining <= 0;
    }
    spendBudget() {
        if (this.budgetSpent)
            return;
        this.budgetSpent = true;
        this.numModulesSkippedOutOfTime++;
        logger_1.default.info(`Approximate interpretation budget of ${options_1.options.approxTimeout}s spent after ` +
            `${this.numExecutions} modules; continuing with the hints collected so far ` +
            `(sound — hints only add call-graph edges — with reduced recall on dynamic code).`);
        this.stopping = true;
        try {
            this.p.kill();
        }
        catch {
        }
        this.settle();
    }
    get stoppedEarly() {
        return this.childGone || this.budgetSpent;
    }
    add(newHints) {
        for (const [i, s] of newHints.modules.entries())
            if (s[0] === "/") {
                const j = s.indexOf(":eval["), file = j === -1 ? s : s.substring(0, j), rest = j === -1 ? "" : s.substring(j);
                const mod = this.a.reachedFile(file, false);
                newHints.modules[i] = mod.toString() + rest;
            }
        this.hints.add(newHints);
    }
    printDiagnostics() {
        const staticFunctionsVisited = this.getStaticFunctionsVisited();
        logger_1.default.info(`Approximate interpretation time: ${(0, timer_1.nanoToMs)(this.approxTime)}, packages visited: ${this.a.packageInfos.size}, code size: ${Math.ceil(this.totalCodeSize / 1024)}KB`);
        if (this.stoppedEarly)
            logger_1.default.info(`Approximate interpretation stopped early: ` +
                `${this.budgetSpent ? `budget of ${options_1.options.approxTimeout}s spent` : "interpreter process gone"}` +
                `${this.numModuleTimeouts > 0 ? `, ${this.numModuleTimeouts} module(s) abandoned on the per-module budget` : ""}` +
                `${this.numModulesSkippedOutOfTime > 0 ? `, ${this.numModulesSkippedOutOfTime} module(s) never interpreted` : ""}` +
                ` — hints are partial (sound, reduced recall on dynamic code)`);
        logger_1.default.info(`Modules analyzed dynamically: ${this.numExecutions}, visited: ${this.a.moduleInfos.size}, exceptions: ${this.numModuleExceptions}`);
        logger_1.default.info(`Force-executed functions: ${this.numForced}/${this.numStaticFunctions}, ` +
            `visited: ${staticFunctionsVisited}${this.numStaticFunctions > 0 ? ` (${(0, util_1.percent)(staticFunctionsVisited / this.numStaticFunctions)})` : ""}, ` +
            `exceptions: ${this.numForcedExceptions}`);
        logger_1.default.info(`Produced hints reads: ${(0, util_1.mapArraySize)(this.hints.reads)}, writes: ${(0, util_1.mapArraySize)(this.hints.writes)}, ` +
            `requires: ${(0, util_1.mapArraySize)(this.hints.requires)}, evals: ${(0, util_1.mapArraySize)(this.hints.evals)}`);
    }
    getDiagnostics() {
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
            exceptions: this.numForcedExceptions,
            readHints: (0, util_1.mapArraySize)(this.hints.reads),
            writeHints: (0, util_1.mapArraySize)(this.hints.writes),
            requireHints: (0, util_1.mapArraySize)(this.hints.requires),
            evalHints: (0, util_1.mapArraySize)(this.hints.evals)
        };
    }
    getStaticFunctionsVisited() {
        let c = 0;
        for (const f of this.hints.functions) {
            const i = parseInt(f);
            if (!this.hints.modules[i].endsWith("]"))
                c++;
        }
        return c;
    }
    saveDiagnosticsToFile(file) {
        const fd = (0, fs_1.openSync)(file, "w");
        (0, fs_1.writeSync)(fd, (0, util_1.stringify)(this.getDiagnostics()));
        (0, fs_1.closeSync)(fd);
        logger_1.default.info(`Approximate interpretation diagnostics written to ${file}`);
    }
}
exports.ProcessManager = ProcessManager;
//# sourceMappingURL=processmanager.js.map