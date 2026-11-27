import { File } from "@babel/types";
export declare class AstCacheStats {
    hits: number;
    misses: number;
    writes: number;
    errors: number;
    bytesWritten: number;
    loadMs: number;
    writeMs: number;
}
export declare const astCacheStats: AstCacheStats;
export declare function loadCachedAst(str: string, file: string, withFragmentState: boolean): File | undefined;
export declare function storeCachedAst(str: string, file: string, withFragmentState: boolean, ast: File): void;
export declare function reportAstCache(): void;
export declare function evictAstCache(maxMB: number): void;
