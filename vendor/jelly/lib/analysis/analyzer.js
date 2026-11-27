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
Object.defineProperty(exports, "__esModule", { value: true });
exports.analyzeFiles = analyzeFiles;
const fs_1 = __importStar(require("fs"));
const path_1 = require("path");
const logger_1 = __importStar(require("../misc/logger"));
const solver_1 = require("./solver");
const timer_1 = __importStar(require("../misc/timer"));
const util_1 = require("../misc/util");
const astvisitor_1 = require("./astvisitor");
const infos_1 = require("./infos");
const options_1 = require("../options");
const modulefinder_1 = require("./modulefinder");
const parser_1 = require("../parsing/parser");
const escaping_1 = require("./escaping");
const nativebuilder_1 = require("../natives/nativebuilder");
const analysisstatereporter_1 = require("../output/analysisstatereporter");
const operations_1 = require("./operations");
const extras_1 = require("../parsing/extras");
const patchdynamics_1 = require("../patching/patchdynamics");
const patchmethodcalls_1 = require("../patching/patchmethodcalls");
const finalization_1 = require("./finalization");
const processmanager_1 = require("../approx/processmanager");
const patching_1 = require("../approx/patching");
const diagnostics_1 = require("../approx/diagnostics");
const patchthis_1 = require("../patching/patchthis");
async function analyzeFiles(files, solver) {
    const a = solver.globalState;
    const d = solver.diagnostics;
    const timer = new timer_1.default();
    (0, options_1.resolveBaseDir)();
    if (options_1.options.approx || options_1.options.approxLoad) {
        a.approx = new processmanager_1.ProcessManager(a);
        a.patching = new patching_1.Patching(a.approx.hints);
        d.patching = new diagnostics_1.PatchingDiagnostics();
    }
    try {
        if (files.length === 0)
            logger_1.default.info("Error: No files to analyze");
        else {
            a.globalSpecialNatives = (0, nativebuilder_1.buildGlobalNatives)(solver);
            for (const file of files)
                a.entryFiles.add((0, path_1.resolve)(options_1.options.basedir, file));
            for (const file of a.entryFiles)
                a.reachedFile(file, true);
            if (options_1.options.approxLoad) {
                if (options_1.options.printProgress)
                    logger_1.default.info(`Loading ${options_1.options.approxLoad}`);
                a.approx.add(JSON.parse((0, fs_1.readFileSync)(options_1.options.approxLoad, "utf-8")));
            }
            let prevTokens = 0;
            while (a.pendingFiles.isNonEmpty()) {
                while (a.pendingFiles.isNonEmpty()) {
                    for (const file of a.pendingFiles) {
                        const moduleInfo = a.getModuleInfo(file);
                        d.modules++;
                        if (!options_1.options.modulesOnly && options_1.options.printProgress)
                            logger_1.default.info(`Analyzing module ${moduleInfo} (${d.modules})`);
                        const str = fs_1.default.readFileSync(file, "utf8");
                        (0, logger_1.writeStdOutIfActive)(`Parsing ${file} (${Math.ceil(str.length / 1024)}KB)...`);
                        const ast = (0, parser_1.parseAndDesugar)(str, file, solver.fragmentState);
                        if (!ast) {
                            a.filesWithParseErrors.push(file);
                            continue;
                        }
                        moduleInfo.loc = ast.program.loc;
                        a.filesAnalyzed.push(file);
                        const fileSize = (0, fs_1.statSync)(file).size;
                        d.codeSize += fileSize;
                        if (moduleInfo.packageInfo.isEntry)
                            d.codeSizeMain += fileSize;
                        else
                            d.codeSizeDependencies += fileSize;
                        if (options_1.options.approx) {
                            if (a.approx.hints.moduleIndex.has(moduleInfo.toString())) {
                                if (logger_1.default.isVerboseEnabled())
                                    logger_1.default.verbose(`Skipping approximate interpretation of module ${file}, already visited`);
                            }
                            else {
                                (0, logger_1.writeStdOutIfActive)(`Approximate interpretation...`);
                                await a.approx.execute(file);
                            }
                        }
                        if (options_1.options.modulesOnly) {
                            (0, modulefinder_1.findModules)(ast, solver.fragmentState, moduleInfo);
                            if (d.modules % 16 === 0)
                                a.timeoutTimer.checkTimeout();
                        }
                        else {
                            const moduleParams = (0, extras_1.preprocessAst)(ast, moduleInfo);
                            (0, logger_1.writeStdOutIfActive)("Traversing AST...");
                            (0, astvisitor_1.visit)(ast, new operations_1.Operations(moduleInfo, solver, (0, nativebuilder_1.buildModuleNatives)(solver, moduleInfo, moduleParams)));
                            if (options_1.options.eagerPropagation) {
                                const t = new timer_1.default();
                                await solver.propagate("Analyzing");
                                solver.updateDiagnostics();
                                logger_1.default.info(`Time: +${(0, timer_1.nanoToMs)(t.elapsed())}, tokens: +${solver.fragmentState.numberOfTokens - prevTokens}${prevTokens > 0 ? ` (+${(0, util_1.percent)((solver.fragmentState.numberOfTokens - prevTokens) / prevTokens)})` : ""}`);
                                prevTokens = solver.fragmentState.numberOfTokens;
                            }
                        }
                        ast.tokens = undefined;
                    }
                    await solver.propagate("Analyzing");
                    solver.updateDiagnostics();
                }
                if (!options_1.options.modulesOnly) {
                    if (options_1.options.patchEscaping) {
                        const t = new timer_1.default();
                        (0, escaping_1.findEscapingObjects)(Array.from(a.moduleInfos.values()), solver);
                        await solver.propagate("Escape patching");
                        d.totalEscapePatchingTime += t.elapsed();
                    }
                    if (options_1.options.approx || options_1.options.approxLoad) {
                        const t = new timer_1.default();
                        a.patching.patch(solver);
                        await solver.propagate("Approximate patching");
                        d.totalApproxPatchingTime += t.elapsed();
                    }
                    if (options_1.options.patchDynamics || options_1.options.patchMethodCalls || options_1.options.patchThis) {
                        const t = new timer_1.default();
                        if (options_1.options.patchDynamics)
                            (0, patchdynamics_1.patchDynamics)(solver);
                        if (options_1.options.patchMethodCalls)
                            (0, patchmethodcalls_1.patchMethodCalls)(solver);
                        if (options_1.options.patchThis)
                            (0, patchthis_1.patchThis)(solver);
                        await solver.propagate("Extra patching");
                        d.totalOtherPatchingTime += t.elapsed();
                    }
                    solver.updateDiagnostics();
                }
            }
        }
        const f = solver.fragmentState;
        f.reportUnhandledDynamicPropertyWrites();
        f.reportUnhandledDynamicPropertyReads();
    }
    catch (ex) {
        if (ex instanceof timer_1.TimeoutException)
            d.timeout = true;
        else if (ex instanceof solver_1.AbortedException)
            d.aborted = true;
        else
            throw ex;
    }
    finally {
        if (a.approx) {
            a.approx.stop();
            if (options_1.options.approx && (options_1.options.diagnostics || options_1.options.diagnosticsJson))
                d.approx = a.approx.getDiagnostics();
        }
    }
    if (d.aborted)
        logger_1.default.warn("Received abort signal, analysis aborted");
    else if (d.timeout)
        logger_1.default.warn("Time limit reached, analysis aborted");
    else if (d.waveLimitReached > 0)
        logger_1.default.warn("Warning: Wave limit reached, analysis terminated early");
    else if (d.indirectionsLimitReached > 0)
        logger_1.default.warn("Warning: Indirection limit reached, analysis terminated early");
    (0, finalization_1.finalizeCallEdges)(solver);
    solver.updateDiagnostics();
    d.analysisTime = timer.elapsed();
    d.errors = (0, util_1.getMapHybridSetSize)(solver.fragmentState.errors) + a.filesWithParseErrors.length;
    d.warnings = (0, util_1.getMapHybridSetSize)(solver.fragmentState.warnings) + (0, util_1.getMapHybridSetSize)(solver.fragmentState.warningsUnsupported);
    if (!options_1.options.modulesOnly && files.length > 0) {
        const f = solver.fragmentState;
        const r = new analysisstatereporter_1.AnalysisStateReporter(f);
        d.callsWithUniqueCallee = r.getOneCalleeCalls();
        d.callsWithMultipleCallees = r.getMultipleCalleeCalls();
        d.totalCallSites = f.callLocations.size;
        d.callsWithNoCallee = r.getZeroCalleeCalls().size;
        d.nativeOnlyCalls = r.getZeroButNativeCalleeCalls();
        d.externalOnlyCalls = r.getZeroButExternalCalleeCalls();
        d.nativeOrExternalCalls = r.getZeroButNativeOrExternalCalleeCalls();
        d.functionsWithZeroCallers = r.getZeroCallerFunctions().size;
        d.reachableFunctions = Array.from(r.getReachableModulesAndFunctions(r.getEntryModules())).filter(r => r instanceof infos_1.FunctionInfo).length;
        d.packages = a.packageInfos.size;
        d.packagesAnalyzed = countAnalyzedPackages(a);
        if (logger_1.default.isInfoEnabled()) {
            const reachedSuffix = d.packages > d.packagesAnalyzed ? ` (reached: ${d.packages})` : "";
            logger_1.default.info(`Analyzed packages: ${d.packagesAnalyzed}${reachedSuffix}, modules: ${d.modules}, functions: ${a.functionInfos.size}, code size main: ${Math.ceil(d.codeSizeMain / 1024)}KB, dependencies: ${Math.ceil(d.codeSizeDependencies / 1024)}KB`);
            logger_1.default.info(`Call edges function->function: ${d.functionToFunctionEdges}, call->function: ${d.callToFunctionEdges}`);
            const total = d.totalCallSites, zeroOne = d.callsWithNoCallee + d.callsWithUniqueCallee, nativeExternal = d.nativeOnlyCalls + d.externalOnlyCalls + d.nativeOrExternalCalls;
            if (total > 0)
                logger_1.default.info(`Calls with zero or one callee: ${zeroOne}/${total} (${(0, util_1.percent)(zeroOne / total)}), ` +
                    `multiple: ${d.callsWithMultipleCallees}/${total} (${(0, util_1.percent)(d.callsWithMultipleCallees / total)}), ` +
                    `native or external: ${nativeExternal}/${total} (${(0, util_1.percent)(nativeExternal / total)})`);
            logger_1.default.info(`Functions with zero callers: ${d.functionsWithZeroCallers}/${a.functionInfos.size}${a.functionInfos.size > 0 ? ` (${(0, util_1.percent)(d.functionsWithZeroCallers / a.functionInfos.size)})` : ""}, ` +
                `reachable functions: ${d.reachableFunctions}/${a.functionInfos.size}${a.functionInfos.size > 0 ? ` (${(0, util_1.percent)(d.reachableFunctions / a.functionInfos.size)})` : ""}`);
            logger_1.default.info(`Analysis time: ${(0, timer_1.nanoToMs)(d.analysisTime)}, memory usage: ${d.maxMemoryUsage}MB${!options_1.options.gc ? " (without --gc)" : ""}`);
            logger_1.default.info(`Analysis errors: ${d.errors}, warnings: ${d.warnings}${(0, util_1.getMapHybridSetSize)(f.warningsUnsupported) > 0 && !options_1.options.warningsUnsupported ? " (show all with --warnings-unsupported)" : ""}`);
            if (options_1.options.diagnostics) {
                logger_1.default.info(`Propagations: ${d.propagations}, listener notification rounds: ${d.listenerNotificationRounds}`);
                if (options_1.options.maxWaves !== undefined)
                    logger_1.default.info(`Fixpoint wave limit reached: ${d.waveLimitReached} time${d.waveLimitReached !== 1 ? "s" : ""}`);
                logger_1.default.info(`Constraint vars: ${f.getNumberOfVarsWithTokens()} (${f.vars.size}), tokens: ${d.tokens}, subset edges: ${d.subsetEdges}, max tokens: ${f.getLargestTokenSetSize()}, max subset out: ${f.getLargestSubsetEdgeOutDegree()}, redirections: ${f.redirections.size}`);
                logger_1.default.info(`Listeners (notifications) token: ${f.tokenListeners.totalSize()} (${d.tokenListenerNotifications}), bounded: ${f.tokenListeners2.totalSize()} (${d.tokenListener2Notifications}), ` +
                    `array: ${f.arrayEntriesListeners.totalSize()} (${d.arrayEntriesListenerNotifications}), ` +
                    `obj: ${f.objectPropertiesListeners.totalSize()} (${d.objectPropertiesListenerNotifications})`);
                logger_1.default.info(`Canonicalize vars: ${a.canonicalConstraintVars.size} (${a.numberOfCanonicalizeVarCalls}), tokens: ${a.canonicalTokens.size} (${a.numberOfCanonicalizeTokenCalls}), access paths: ${a.canonicalAccessPaths.size} (${a.numberOfCanonicalizeAccessPathCalls})`);
                logger_1.default.info(`Propagation: ${(0, timer_1.nanoToMs)(d.totalPropagationTime)}, listeners: ${(0, timer_1.nanoToMs)(d.totalListenerCallTime)}` +
                    `, finalization: ${(0, timer_1.nanoToMs)(d.finalizationTime)}`);
                logger_1.default.info(`Patching time escape: ${(0, timer_1.nanoToMs)(d.totalEscapePatchingTime)}, approx: ${(0, timer_1.nanoToMs)(d.totalApproxPatchingTime)}, other: ${(0, timer_1.nanoToMs)(d.totalOtherPatchingTime)}`);
                if (options_1.options.cycleElimination)
                    logger_1.default.info(`Cycle elimination: ${(0, timer_1.nanoToMs)(d.totalCycleEliminationTime)}, runs: ${d.totalCycleEliminationRuns}, nodes removed: ${f.redirections.size}`);
                if (options_1.options.approx)
                    a.approx.printDiagnostics();
                if (options_1.options.approx || options_1.options.approxLoad)
                    a.patching.printDiagnostics(solver);
            }
        }
    }
}
function countAnalyzedPackages(a) {
    let n = 0;
    for (const p of a.packageInfos.values())
        for (const m of p.modules.values())
            if (m.isIncluded) {
                n++;
                break;
            }
    return n;
}
//# sourceMappingURL=analyzer.js.map