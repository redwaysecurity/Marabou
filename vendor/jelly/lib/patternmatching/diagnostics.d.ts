export declare class VulnerabilityDiagnostics {
    vulnerabilityCollectionTime: bigint;
    distinctVulnerabilities: number;
    packagesWithVulnerabilityLocationMatches: number;
    modulesWithVulnerabilityLocationMatches: number;
    functionsWithVulnerabilityLocationMatches: number;
    nodesWithVulnerabilityPatternMatches: number;
    packagesThatMayDependOnVulnerablePackages: number;
    modulesThatMayDependOnVulnerableModules: number;
    functionsThatMayReachVulnerableFunctions: number;
    callsThatMayReachVulnerableFunctions: number;
    entryPackagesWithVulnerabilityLocationMatches: number;
    entryPackageModulesWithVulnerabilityLocationMatches: number;
    entryPackageFunctionsWithVulnerabilityLocationMatches: number;
    entryPackageNodesWithVulnerabilityPatternMatches: number;
    entryPackagesThatMayDependOnVulnerablePackages: number;
    entryPackageModulesThatMayDependOnVulnerableModules: number;
    entryPackageFunctionsThatMayReachVulnerableFunctions: number;
    entryPackageCallsThatMayReachVulnerableFunctions: number;
    vulnerabilityPaths: number;
}
