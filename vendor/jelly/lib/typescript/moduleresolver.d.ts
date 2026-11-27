import { FilePath } from "../misc/util";
export declare class TSModuleResolver {
    private projects;
    private fileToConfig;
    private results;
    private canonical;
    resolveModuleName(spec: string, file: FilePath): FilePath;
    private getProject;
    private getConfigPath;
    private loadTsConfig;
}
