"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.PatchingDiagnostics = void 0;
class PatchingDiagnostics {
    patchedReads = 0;
    patchedWrites = 0;
    writeTokensAdded = 0;
    readTokensAdded = 0;
    tokensNotFound = 0;
    ambiguousTokenResolutions = 0;
    ambiguousTokenKeys = 0;
    unusedHints = 0;
    totalHints = 0;
    modulesNotAnalyzed = 0;
    modulesNotInHints = 0;
    functionsNotVisited = 0;
}
exports.PatchingDiagnostics = PatchingDiagnostics;
//# sourceMappingURL=diagnostics.js.map