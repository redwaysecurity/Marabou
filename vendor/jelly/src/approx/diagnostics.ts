/**
 * Diagnostics from approximate interpretation.
 */
export type ApproxDiagnostics = {

    /**
     * True if the interpreter process died before the analysis was finished with it.
     *
     * Its hints are then PARTIAL: everything received before the death is still
     * applied (sound — hints only add call-graph edges), but the modules after it
     * were never interpreted, so recall on dynamic code is lower than a clean run.
     * Recorded because the difference is otherwise invisible in the output.
     */
    died: boolean;

    /**
     * True if interpretation stopped on its own budget (`--approx-timeout`) rather
     * than running out of modules.
     *
     * NOT a failure, and deliberately separate from `died`: nothing broke, the phase
     * simply stopped spending time. The hints are partial in the same way and for the
     * same soundness reason, but the remedy is different — raise the budget, or accept
     * the reduced recall on dynamic code.
     */
    budgetSpent: boolean;

    /**
     * Number of modules abandoned because ONE module exceeded its own budget
     * (`--approx-module-timeout`) with the interpreter alive but unresponsive.
     *
     * Non-zero means the interpreter livelocked on force-executed code — the state
     * that used to hang Jelly until an external kill.
     */
    moduleTimeouts: number;

    /**
     * Number of modules never interpreted because the phase budget was already spent.
     * The size of the recall gap, in modules.
     */
    modulesSkippedOutOfTime: number;

    /**
     * Time (nanoseconds) spent on approximate interpretation.
     */
    time: bigint;

    /**
     * Number of visited packages.
     */
    visitedPackages: number;

    /**
     * Total code size (bytes) excluding dynamically generated code.
     */
    codeSize: number;

    /**
     * Number of modules executed with approximate interpretation.
     */
    modulesAnalyzed: number;

    /**
     * Number of visited modules.
     */
    modulesVisited: number;

    /**
     * Number of modules where approximate interpretation of top-level code resulted in uncaught exceptions.
     */
    moduleExceptions: number;

    /**
     * Number of functions that have been force-executed.
     */
    forceExecutedFunctions: number;

    /**
     * Total number of functions found statically in the visited files.
     */
    staticFunctions: number;

    /**
     * Number of function visited (excluding dynamically generated functions).
     */
    staticFunctionsVisited: number;

    /**
     * Number of force-executed functions that terminated with exception.
     */
    exceptions: number;

    /**
     * Number of property read hints.
     */
    readHints: number;

    /**
     * Number of property write hints.
     */
    writeHints: number;

    /**
     * Number of require/import hints
     */
    requireHints: number;

    /**
     * Number of eval/Function hints.
     */
    evalHints: number;
}

/**
 * Diagnostics from patching during static analysis using hints from approximate interpretation.
 */
export class PatchingDiagnostics {

    /**
     * Number of dynamic property reads (unsupported by static only) that have been patched.
     */
    patchedReads: number = 0;

    /**
     * Number of dynamic property writes (unsupported by static only) that have been patched.
     */
    patchedWrites: number = 0;

    /**
     * Number of tokens added at dynamic property writes.
     */
    writeTokensAdded: number = 0;

    /**
     * Number of tokens added at dynamic property reads.
     */
    readTokensAdded: number = 0;

    /**
     * Number of tokens not found at expected locations.
     */
    tokensNotFound: number = 0;

    /**
     * Number of hint resolutions that matched MORE THAN ONE token at the same
     * allocation site and type bucket.
     *
     * Expected, not an error: the five type buckets the hints protocol shares with
     * the interpreter ("Object", "Array", "Function", "Class", "Prototype") are
     * coarser than the analysis's `ObjectKind`, so Promise, Map, Set, RegExp, Date
     * and friends all resolve under "Object". The interpreter cannot separate them
     * either — `typeof aPromise === "object"` — so the collapse belongs to the
     * protocol rather than to either side.
     *
     * Counted because this is the one place patching trades precision for
     * order-independence: every candidate is patched, where the map used to keep
     * only the last one registered and thus depended on traversal order.
     */
    ambiguousTokenResolutions: number = 0;

    /**
     * Number of allocation-site keys that hold more than one token at all.
     *
     * Distinct from `ambiguousTokenResolutions`, which counts only the keys a hint
     * actually looked up: a site can hold two tokens that no hint ever resolves, in
     * which case the ambiguity costs nothing. Measured on a 2774-file Next.js app:
     * 1 such key, resolved 0 times — so the "token conflict" this replaces was
     * reported for a site that never affected the analysis.
     */
    ambiguousTokenKeys: number = 0;

    /**
     * Number of hints that have not been used.
     * A hint is "unused" if one of its locations could not be found in the static analysis information.
     */
    unusedHints: number = 0;

    /**
     * Total number of hints.
     */
    totalHints: number = 0;

    /**
     * Files that appear in patch file but have not been analyzed statically.
     */
    modulesNotAnalyzed: number = 0;

    /**
     * Files that have been analyzed statically but do not appear in patch file.
     */
    modulesNotInHints: number = 0;

    /**
     * Functions that have been analyzed statically but not visited dynamically according to patch file.
     */
    functionsNotVisited: number = 0;
}
