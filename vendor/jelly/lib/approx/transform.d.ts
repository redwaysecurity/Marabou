export declare const PREFIX = "_J$";
export declare const SPECIALS: Set<string>;
export declare function checkFile(file: string): void;
export declare function approxTransform(code: string, name: string, mode: "commonjs" | "module", log: (level: string, msg: string) => void): {
    transformed: string;
    staticRequires: Set<string>;
    numStaticFunctions: number;
} | undefined;
