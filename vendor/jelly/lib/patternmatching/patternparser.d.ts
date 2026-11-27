import { AccessPathPattern, DetectionPattern } from "./patterns";
export declare class AccessPathPatternCanonicalizer {
    private canonical;
    canonicalize<T extends AccessPathPattern>(p: T): T;
}
export declare function parseDetectionPattern(pattern: string, c: AccessPathPatternCanonicalizer): DetectionPattern;
