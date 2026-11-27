import Solver from "../analysis/solver";
export interface ReachablePackage {
    name: string;
    version?: string;
}
export interface ReachableModule {
    moduleName: string;
    package?: ReachablePackage;
}
export interface ReachableOutput {
    packages: ReachablePackage[];
    modules: ReachableModule[];
}
export declare function serializeReachable(packages: readonly ReachablePackage[], modules: readonly ReachableModule[]): ReachableOutput;
export declare function saveReachable(solver: Solver, path: string): void;
