import {InvalidArgumentError, OptionValues} from "commander";
import {resolve} from "path";
import logger from "./misc/logger";
import {realpathSync} from "fs";

export const VERSION = require("../package.json").version;
export const COPYRIGHT = "Copyright (C) 2023-2026 Anders Møller & Oskar Haarklou Veileborg\n";
export const PKG = "pkg" in process;

/**
 * Default per-MODULE budget for approximate interpretation, in seconds.
 *
 * Not a performance knob — a liveness one. The interpreter runs third-party code
 * for real, and force-executing a function can enter a loop the instrumented
 * `$loop` counter cannot bound: a TypeScript `__generator` state machine driven by
 * the universal Proxy spins forever, and every `ApproxError` thrown inside it is
 * swallowed by the generated `catch`, which also RESETS the loop counter. Measured
 * on a real Next.js micro-frontend: the interpreter went silent 78 s in at 100% CPU
 * and never returned, and because `execute()` awaited a promise only a reply could
 * settle, Jelly hung until an external SIGKILL — losing the entire run, including
 * the static analysis it had already done.
 *
 * 120 s is far above any healthy module (the same corpus interprets ~2700 modules
 * in 78 s) and far below a budget worth burning on one wedged file.
 */
/**
 * Default budget of loop iterations for one module's approximate interpretation.
 *
 * Charged against EVERYTHING the module's top-level code drives, including loops
 * inside functions of other, already-loaded modules — so a file with no loop of its
 * own can exhaust it (measured: a 104-line styled-components file that declares ten
 * components, each of which makes the styling library iterate over its CSS).
 *
 * The value is upstream's and carried a `TODO: good value?`; it is exposed here so
 * the trade can be measured instead of guessed.
 */
export const DEFAULT_APPROX_LOOP_LIMIT = 2500;

export const DEFAULT_APPROX_MODULE_TIMEOUT_SEC = 120;

/**
 * Command line options (see usage in main.ts).
 */
export const options: {
    callgraphHtml: string | undefined,
    dataflowHtml: string | undefined,
    callgraphGraphviz: string | undefined,
    graphvizElideFunctions: boolean,
    graphvizPackages: Array<string> | undefined,
    dependenciesOnly: boolean,
    logfile: string | undefined,
    loglevel: string,
    loglevelServer: string,
    tokens: boolean,
    largest: boolean,
    soundness: string | undefined,
    basedir: string,
    callgraph: boolean,
    callgraphJson: string | undefined,
    dataflowJson: string | undefined,
    resolutionMap: string | undefined,
    parseCache: string | undefined,
    parseCacheMaxMB: number | undefined,
    tokensJson: string | undefined,
    cycleElimination: boolean,
    modulesOnly: boolean,
    printProgress: boolean,
    tty: boolean | undefined,
    dynamic: string | undefined,
    approx: boolean,
    approxOnly: string | undefined,
    approxLoad: string | undefined,
    approxTimeout: number | undefined,
    approxLoopLimit: number | undefined,
    approxModuleTimeout: number | undefined,
    npmTest: string | undefined,
    graalHome: string | undefined,
    testGraal: boolean,
    ignoreDependencies: boolean,
    ignoreUnresolved: boolean,
    excludeEntries: Array<string> | undefined,
    patterns: Array<string> | undefined,
    natives: boolean,
    warningsUnsupported: boolean,
    timeout: number | undefined,
    gc: boolean,
    typescript: boolean,
    apiUsage: boolean,
    apiExported: boolean,
    findAccessPaths: string | undefined,
    trackedModules: Array<string> | undefined,
    compareCallgraphs: boolean,
    reachability: boolean,
    callgraphImplicit: boolean,
    callgraphNative: boolean,
    callgraphRequire: boolean,
    callgraphExternal: boolean,
    diagnosticsJson: string | undefined,
    matchesFile: string | undefined,
    reachableFile: string | undefined,
    maxWaves: number | undefined,
    maxIndirections: number | undefined,
    fullIndirectionBounding: boolean,
    diagnostics: boolean,
    patchEscaping: boolean,
    patchDynamics: boolean,
    patchMethodCalls: boolean,
    patchThis: boolean,
    typescriptLibraryUsage: string | undefined,
    higherOrderFunctions: boolean,
    zeros: boolean,
    variableKinds: boolean,
    vulnerabilities: string | undefined,
    externalMatches: boolean,
    includePackages: Array<string> | undefined,
    excludePackages: Array<string> | undefined,
    library: boolean,
    skipTests: boolean,
    proto: boolean,
    objSpread: boolean,
    nativeOverwrites: boolean,
    ignoreImpreciseNativeCalls: boolean,
    callstacksJson: string | undefined,
    vulnerabilitiesFull: boolean,
    eagerPropagation: boolean,
    interops: boolean,
    maxFileSize: number | undefined,
} = {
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
    approxLoopLimit: DEFAULT_APPROX_LOOP_LIMIT,
    approxModuleTimeout: DEFAULT_APPROX_MODULE_TIMEOUT_SEC,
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

/**
 * Commander argument parser that requires a positive integer. Use as the
 * third argument to `.option(...)` declarations for flags whose value is
 * compared as a number (e.g. --timeout, --max-waves, --max-indirections).
 * Without this, commander returns the raw string and use sites rely on
 * JavaScript coercion, which silently misbehaves on bad input.
 */
export function parsePositiveInt(raw: string): number {
    const n = Number.parseInt(raw, 10);
    // The round-trip check is the strict part: rejects "+5", "05", "5.0",
    // and "5abc" even though parseInt would otherwise accept them.
    if (!Number.isFinite(n) || n <= 0 || String(n) !== raw.trim()) {
        throw new InvalidArgumentError("expected a positive integer");
    }
    return n;
}

/**
 * Like `parsePositiveInt`, but 0 is a MEANINGFUL value ("disabled"), not a typo.
 * Used by `--approx-module-timeout`, where 0 turns the watchdog off.
 */
export function parseNonNegativeInt(raw: string): number {
    const n = Number.parseInt(raw, 10);
    if (!Number.isFinite(n) || n < 0 || String(n) !== raw.trim()) {
        throw new InvalidArgumentError("expected a non-negative integer");
    }
    return n;
}

export function setOptions(opts: OptionValues & Partial<typeof options>) {
    for (const opt of Object.getOwnPropertyNames(options)) {
        const v = opts[opt];
        if (v !== undefined)
            (options as any)[opt] = v;
    }
    if (options.apiUsage)
        options.ignoreDependencies = true;
    if (options.excludeEntries)
        options.excludeEntries =
            options.excludeEntries.length === 0 ? undefined : // micromatch bug workaround
                options.excludeEntries.map(p => `**/${p}`);
}

/**
 * Ensures that options.basedir is an absolute path without symlinks.
 * Relative paths are resolved relative to the current working directory.
 */
export function resolveBaseDir() {
    options.basedir = realpathSync(resolve(process.cwd(), options.basedir));
}

const original = Object.assign({}, options);

/**
 * Reset options to defaults.
 */
export function resetOptions() {
    Object.assign(options, original);
}

/**
 * Sets default options.trackedModules according to options.patterns and options.apiUsage.
 */
export function setDefaultTrackedModules(globs: Set<string> | undefined) {
    options.trackedModules ??= globs !== undefined ? Array.from(globs) : options.apiUsage ? ["**"] : undefined;
    if (logger.isVerboseEnabled() && options.trackedModules) {
        logger.verbose(`Tracked modules:${options.trackedModules.length > 0 ? "" : " (none)"}`);
        for (const g of options.trackedModules)
            logger.verbose(`  ${g}`);
    }
}

export let patternProperties: Set<string> | undefined = undefined;

/**
 * Sets pattern properties. If defined, object properties not in this set are not tracked in access paths.
 */
export function setPatternProperties(props?: Set<string>) {
    patternProperties = props;
}
