export type Vulnerability = ({
    osv: OpenSourceVulnerability;
} | {
    npm: NpmAuditVulnerability;
}) & ({
    loc: {
        filename: string;
    } & ({
        start: {
            line: number;
            column: number;
        };
        end: {
            line: number;
            column: number;
        };
    } | {});
} | {
    patterns: Array<string>;
} | {});
export type OpenSourceVulnerability = {
    id: string;
    affected?: Array<{
        package?: {
            name: string;
        };
        ranges?: Array<{
            events: Array<{
                introduced?: string;
                fixed?: string;
                limit?: string;
                last_affected?: string;
            }>;
        }>;
        versions?: Array<string>;
    }>;
};
export type NpmAuditVulnerability = {
    name: string;
    url: string;
    range: string;
};
export declare function getVulnerabilityId(v: Vulnerability): string;
export declare const UNKNOWN_VULNERABILITY_ID = "<unknown-vulnerability>";
export declare function validateVulnerabilities(loaded: unknown, file: string): {
    errors: Array<string>;
    warnings: Array<string>;
};
