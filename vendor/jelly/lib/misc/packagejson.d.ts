import { FilePath } from "./util";
export interface PackageJsonInfo {
    packagekey: string;
    name: string;
    version: string | undefined;
    main: string | undefined;
    dir: string;
    exports: RegExp | undefined;
}
export declare function findPackageJson(file: FilePath): {
    packageJson: FilePath;
    dir: FilePath;
} | undefined;
export declare function getPackageJsonInfo(tofile: FilePath): PackageJsonInfo;
