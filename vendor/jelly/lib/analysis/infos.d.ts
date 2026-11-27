import { FilePath, Location } from "../misc/util";
export declare class PackageInfo {
    readonly name: string;
    readonly version: string | undefined;
    readonly main: string | undefined;
    readonly dir: FilePath;
    exports: RegExp | undefined;
    readonly isEntry: boolean;
    readonly modules: Map<string, ModuleInfo>;
    readonly directDependencies: Set<PackageInfo>;
    constructor(name: string, version: string | undefined, main: string | undefined, dir: FilePath, exports: RegExp | undefined, isEntry: boolean);
    toString(): string;
}
export declare function normalizeModuleName(s: string): string;
export declare class ModuleInfo {
    readonly relativePath: string;
    readonly packageInfo: PackageInfo;
    readonly isEntry: boolean;
    readonly isIncluded: boolean;
    readonly functions: Set<FunctionInfo>;
    loc: Location | undefined;
    readonly hash: number;
    readonly directDependents: Set<ModuleInfo>;
    constructor(relativePath: string, packageInfo: PackageInfo, isEntry: boolean, isIncluded: boolean);
    toString(): string;
    getPath(): FilePath;
    getOfficialName(): string;
}
export declare class DummyModuleInfo {
    readonly requireName: string;
    readonly normalizedRequireName: string;
    constructor(requireName: string);
    toString(): string;
    getOfficialName(): string;
}
export declare class FunctionInfo {
    readonly name: string | undefined;
    readonly loc: Location;
    readonly moduleInfo: ModuleInfo;
    readonly isDummyConstructor: boolean;
    readonly functions: Set<FunctionInfo>;
    get packageInfo(): PackageInfo;
    constructor(name: string | undefined, loc: Location, moduleInfo: ModuleInfo, isDummyConstructor: boolean);
    toString(): string;
}
