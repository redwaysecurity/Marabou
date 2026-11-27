import { VulnerabilityResults } from "../patternmatching/vulnerabilitydetector";
import { Vulnerability } from "../typings/vulnerabilities";
export interface SourceLocation {
    filename: string;
    start: {
        line: number;
        column: number;
    };
    end: {
        line: number;
        column: number;
    };
}
export interface NodeWithLoc {
    loc: SourceLocation | null | undefined;
}
export type VulnToCallSites = Map<NodeWithLoc, Set<Vulnerability>>;
export declare function serializeMatches(functionMap: VulnToCallSites, callMap: VulnToCallSites, submittedIds?: string[]): Record<string, string[]>;
export declare function saveMatches(vr: VulnerabilityResults, vulns: Array<Vulnerability> | undefined, path: string): void;
