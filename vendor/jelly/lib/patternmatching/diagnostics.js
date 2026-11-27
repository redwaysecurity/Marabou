"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.VulnerabilityDiagnostics = void 0;
class VulnerabilityDiagnostics {
    vulnerabilityCollectionTime = 0n;
    distinctVulnerabilities = 0;
    packagesWithVulnerabilityLocationMatches = 0;
    modulesWithVulnerabilityLocationMatches = 0;
    functionsWithVulnerabilityLocationMatches = 0;
    nodesWithVulnerabilityPatternMatches = 0;
    packagesThatMayDependOnVulnerablePackages = 0;
    modulesThatMayDependOnVulnerableModules = 0;
    functionsThatMayReachVulnerableFunctions = 0;
    callsThatMayReachVulnerableFunctions = 0;
    entryPackagesWithVulnerabilityLocationMatches = 0;
    entryPackageModulesWithVulnerabilityLocationMatches = 0;
    entryPackageFunctionsWithVulnerabilityLocationMatches = 0;
    entryPackageNodesWithVulnerabilityPatternMatches = 0;
    entryPackagesThatMayDependOnVulnerablePackages = 0;
    entryPackageModulesThatMayDependOnVulnerableModules = 0;
    entryPackageFunctionsThatMayReachVulnerableFunctions = 0;
    entryPackageCallsThatMayReachVulnerableFunctions = 0;
    vulnerabilityPaths = 0;
}
exports.VulnerabilityDiagnostics = VulnerabilityDiagnostics;
//# sourceMappingURL=diagnostics.js.map