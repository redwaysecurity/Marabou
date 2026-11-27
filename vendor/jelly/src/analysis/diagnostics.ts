import {ApproxDiagnostics, PatchingDiagnostics} from "../approx/diagnostics";
import {VulnerabilityDiagnostics} from "../patternmatching/diagnostics";

export default class AnalysisDiagnostics {

    /**
     * Packages REACHED — the size of `GlobalState.packageInfos`.
     *
     * Reached is not analyzed. `reachedFile` registers the PackageInfo before it
     * consults the scope, so a package whose every module the scope excluded is
     * still counted here. Under `--approx` that is the common case: the interpreter
     * reports every module it executed, all of which are registered and (correctly)
     * left out of the analysis. See `packagesAnalyzed` for the other number.
     *
     * Read once the analysis is done. It used to be assigned inside the module loop,
     * once per ANALYZED module — so it was a stale snapshot, blind to every package
     * first reached while traversing the last analyzed module. On a two-package
     * fixture where the dependency is resolved and then excluded by the scope, it
     * reported 1 instead of 2.
     */
    packages: number = 0;

    /**
     * Packages that contributed at least one ANALYZED module.
     *
     * This is what "Analyzed packages" in the summary means, and it used to be
     * reported as `packages` — a different quantity. Measured on react_native_vuln
     * with `--include-packages axios`: 2 analyzed, against 13 reached without
     * `--approx` and 53 with it. Two is the true figure — the 110 analyzed files come
     * from exactly two packages, the app (55) and axios (55) — so the old label
     * overstated by 6.5x without approx and by 26x with it.
     *
     * The 13-to-53 jump was the damaging part: module count, function count and both
     * code-size totals stay BYTE IDENTICAL across those two runs, so the only figure
     * that moved was this one, and a scope leak is exactly what such a jump looks
     * like. Telling a correct run from a broken one meant cross-checking
     * `codeSizeMain` by hand.
     */
    packagesAnalyzed: number = 0;

    modules: number = 0;

    functions: number = 0;

    vars: number = 0;

    listeners: number = 0;

    tokens: number = 0;

    subsetEdges: number = 0;

    functionToFunctionEdges: number = 0;

    callToFunctionEdges: number = 0;

    propagations: number = 0;

    uniqueTokens: number = 0;

    aborted: boolean = false;

    timeout: boolean = false;

    analysisTime: bigint = 0n; // set when analysis is completed

    codeSize: number = 0;

    codeSizeMain: number = 0;

    codeSizeDependencies: number = 0;

    maxMemoryUsage: number = 0;

    errors: number = 0; // set when analysis is completed

    warnings: number = 0; // set when analysis is completed

    totalCallSites: number = 0; // set when analysis is completed

    callsWithUniqueCallee: number = 0; // set when analysis is completed

    callsWithMultipleCallees: number = 0; //set when analysis is completed

    callsWithNoCallee: number = 0; // set when analysis is completed

    nativeOnlyCalls: number = 0; // set when analysis is completed

    externalOnlyCalls: number = 0; // set when analysis is completed

    nativeOrExternalCalls: number = 0; // set when analysis is completed

    functionsWithZeroCallers: number = 0; // set when analysis is completed

    reachableFunctions: number = 0; // set when analysis is completed

    unprocessedTokensSize: number = 0;

    wave: number = 0;

    round: number = 0;

    listenerNotificationRounds: number = 0;

    lastPrintDiagnosticsTime: number = 0;

    tokenListenerNotifications: number = 0;

    tokenListener2Notifications: number = 0;

    arrayEntriesListenerNotifications: number = 0;

    objectPropertiesListenerNotifications: number = 0;

    waveLimitReached: number = 0;

    indirectionsLimitReached: number = 0;

    totalCycleEliminationTime: bigint = 0n;

    totalCycleEliminationRuns: number = 0;

    totalPropagationTime: bigint = 0n;

    totalListenerCallTime: bigint = 0n;

    totalEscapePatchingTime: bigint = 0n;

    totalApproxPatchingTime: bigint = 0n;

    totalOtherPatchingTime: bigint = 0n;

    finalizationTime: bigint = 0n;

    patternMatchingTime: bigint = 0n;

    unhandledDynamicPropertyWrites: number = 0;

    unhandledDynamicPropertyReads: number = 0;

    vulnerabilities?: VulnerabilityDiagnostics; // set if --vulnerabilities enabled

    approx?: ApproxDiagnostics; // set when analysis is completed if --approx enabled

    patching?: PatchingDiagnostics; // set if --approx or --approx-load enabled
}
