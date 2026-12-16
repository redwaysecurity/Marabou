"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.patternProperties = exports.options = exports.DEFAULT_APPROX_MODULE_TIMEOUT_SEC = exports.DEFAULT_APPROX_LOOP_LIMIT = exports.PKG = exports.COPYRIGHT = exports.VERSION = void 0;
exports.parsePositiveInt = parsePositiveInt;
exports.parseNonNegativeInt = parseNonNegativeInt;
exports.setOptions = setOptions;
exports.resolveBaseDir = resolveBaseDir;
exports.resetOptions = resetOptions;
exports.setDefaultTrackedModules = setDefaultTrackedModules;
exports.setPatternProperties = setPatternProperties;
const commander_1 = require("commander");
const path_1 = require("path");
const logger_1 = __importDefault(require("./misc/logger"));
const fs_1 = require("fs");
exports.VERSION = require("../package.json").version;
exports.COPYRIGHT = "Copyright (C) 2023-2026 Anders Møller & Oskar Haarklou Veileborg\n";
exports.PKG = "pkg" in process;
exports.DEFAULT_APPROX_LOOP_LIMIT = 2500;
exports.DEFAULT_APPROX_MODULE_TIMEOUT_SEC = 120;
exports.options = {
    callgraphHtml: undefined,
    dataflowHtml: undefined,
    callgraphGraphviz: undefined,
    graphvizElideFunctions: false,
    graphvizPackages: undefined,
    dependenciesOnly: false,
    logfile: undefined,
    loglevel: "info",
    loglevelServer: "info",
    tokens: false,
    largest: false,
    soundness: undefined,
    basedir: "",
    callgraph: false,
    callgraphJson: undefined,
    dataflowJson: undefined,
    resolutionMap: undefined,
    parseCache: undefined,
    parseCacheMaxMB: undefined,
    tokensJson: undefined,
    cycleElimination: true,
    modulesOnly: false,
    printProgress: true,
    tty: false,
    dynamic: undefined,
    approx: false,
    approxOnly: undefined,
    approxLoad: undefined,
    approxTimeout: undefined,
    approxLoopLimit: exports.DEFAULT_APPROX_LOOP_LIMIT,
    approxModuleTimeout: exports.DEFAULT_APPROX_MODULE_TIMEOUT_SEC,
    npmTest: undefined,
    graalHome: undefined,
    testGraal: false,
    ignoreDependencies: false,
    ignoreUnresolved: false,
    excludeEntries: undefined,
    patterns: undefined,
    natives: true,
    warningsUnsupported: false,
    timeout: undefined,
    gc: false,
    typescript: false,
    apiUsage: false,
    apiExported: false,
    findAccessPaths: undefined,
    trackedModules: undefined,
    compareCallgraphs: false,
    reachability: false,
    callgraphImplicit: true,
    callgraphNative: true,
    callgraphRequire: true,
    callgraphExternal: true,
    diagnosticsJson: undefined,
    matchesFile: undefined,
    reachableFile: undefined,
    maxWaves: undefined,
    maxIndirections: undefined,
    fullIndirectionBounding: false,
    diagnostics: false,
    patchEscaping: true,
    patchDynamics: false,
    patchMethodCalls: false,
    patchThis: true,
    typescriptLibraryUsage: undefined,
    higherOrderFunctions: false,
    zeros: false,
    variableKinds: false,
    vulnerabilities: undefined,
    externalMatches: false,
    includePackages: undefined,
    excludePackages: undefined,
    library: false,
    skipTests: false,
    proto: false,
    objSpread: false,
    nativeOverwrites: false,
    ignoreImpreciseNativeCalls: false,
    callstacksJson: undefined,
    vulnerabilitiesFull: false,
    eagerPropagation: false,
    interops: true,
    maxFileSize: undefined,
};
function parsePositiveInt(raw) {
    const n = Number.parseInt(raw, 10);
    if (!Number.isFinite(n) || n <= 0 || String(n) !== raw.trim()) {
        throw new commander_1.InvalidArgumentError("expected a positive integer");
    }
    return n;
}
function parseNonNegativeInt(raw) {
    const n = Number.parseInt(raw, 10);
    if (!Number.isFinite(n) || n < 0 || String(n) !== raw.trim()) {
        throw new commander_1.InvalidArgumentError("expected a non-negative integer");
    }
    return n;
}
function setOptions(opts) {
    for (const opt of Object.getOwnPropertyNames(exports.options)) {
        const v = opts[opt];
        if (v !== undefined)
            exports.options[opt] = v;
    }
    if (exports.options.apiUsage)
        exports.options.ignoreDependencies = true;
    if (exports.options.excludeEntries)
        exports.options.excludeEntries =
            exports.options.excludeEntries.length === 0 ? undefined :
                exports.options.excludeEntries.map(p => `**/${p}`);
}
function resolveBaseDir() {
    exports.options.basedir = (0, fs_1.realpathSync)((0, path_1.resolve)(process.cwd(), exports.options.basedir));
}
const original = Object.assign({}, exports.options);
function resetOptions() {
    Object.assign(exports.options, original);
}
function setDefaultTrackedModules(globs) {
    exports.options.trackedModules ??= globs !== undefined ? Array.from(globs) : exports.options.apiUsage ? ["**"] : undefined;
    if (logger_1.default.isVerboseEnabled() && exports.options.trackedModules) {
        logger_1.default.verbose(`Tracked modules:${exports.options.trackedModules.length > 0 ? "" : " (none)"}`);
        for (const g of exports.options.trackedModules)
            logger_1.default.verbose(`  ${g}`);
    }
}
exports.patternProperties = undefined;
function setPatternProperties(props) {
    exports.patternProperties = props;
}
//# sourceMappingURL=options.js.map