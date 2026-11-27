export type ApproxDiagnostics = {
    died: boolean;
    budgetSpent: boolean;
    moduleTimeouts: number;
    modulesSkippedOutOfTime: number;
    time: bigint;
    visitedPackages: number;
    codeSize: number;
    modulesAnalyzed: number;
    modulesVisited: number;
    moduleExceptions: number;
    forceExecutedFunctions: number;
    staticFunctions: number;
    staticFunctionsVisited: number;
    exceptions: number;
    readHints: number;
    writeHints: number;
    requireHints: number;
    evalHints: number;
};
export declare class PatchingDiagnostics {
    patchedReads: number;
    patchedWrites: number;
    writeTokensAdded: number;
    readTokensAdded: number;
    tokensNotFound: number;
    ambiguousTokenResolutions: number;
    ambiguousTokenKeys: number;
    unusedHints: number;
    totalHints: number;
    modulesNotAnalyzed: number;
    modulesNotInHints: number;
    functionsNotVisited: number;
}
