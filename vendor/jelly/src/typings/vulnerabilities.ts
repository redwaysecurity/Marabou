/**
 * Vulnerability description, optionally augmented by a module, a function code location, or access paths.
 */
export type Vulnerability = ({
    osv: OpenSourceVulnerability
} | {
    npm: NpmAuditVulnerability
}) & ({
    loc: {
        filename: string;
    } & ({
        start: {
            line: number;
            column: number;
        },
        end: {
            line: number;
            column: number;
        }
    } | {});
} | {
    patterns: Array<string>;
} | {})

/**
 * Open Source Vulnerability format.
 * From https://github.com/renovatebot/osv-offline/blob/main/packages/osv-offline-db/src/lib/osv.ts.
 * Fixed camelcase to underscores, added last_affected. Unused fields are omitted.
 */
export type OpenSourceVulnerability = {
    id: string;
    affected?: Array<{
        package?: {
            name: string
        };
        ranges?: Array<{
            events: Array<{
                introduced?: string;
                fixed?: string;
                limit?: string;
                last_affected?: string;
            }>
        }>;
        versions?: Array<string>;
    }>;
}

/**
 * npm audit vulnerability format.
 * From https://github.com/npm/cli/blob/latest/workspaces/arborist/lib/vuln.js.
 * Unused fields are omitted.
 */
export type NpmAuditVulnerability = {
    name: string; // package name
    url: string; // typically "https://github.com/advisories/GHSA-xxxx-xxxx-xxxx"
    range: string; // semver range
}

export function getVulnerabilityId(v: Vulnerability): string {
    // Written defensively: this is called while SERIALIZING results, i.e. after the
    // analysis has already been paid for. A descriptor that is neither OSV- nor
    // npm-audit-shaped must not take the process down there and discard the whole
    // run — validateVulnerabilities below rejects such input at LOAD time, and this
    // is the second line of defense for programmatic callers that bypass it.
    if ("osv" in v)
        return v.osv?.id ?? UNKNOWN_VULNERABILITY_ID;
    if ("npm" in v)
        return v.npm?.url ?? UNKNOWN_VULNERABILITY_ID;
    return UNKNOWN_VULNERABILITY_ID;
}

/** Id reported for a descriptor that carries neither an OSV id nor an npm-audit URL. */
export const UNKNOWN_VULNERABILITY_ID = "<unknown-vulnerability>";

/**
 * Validate the parsed contents of a `--vulnerabilities` file, returning a list of
 * human-readable problems (empty when the input is well-formed).
 *
 * Why this exists: the file is loaded with a bare `JSON.parse(...) as Array<Vulnerability>`,
 * which is a compile-time cast and checks nothing at runtime. A descriptor with
 * neither `osv` nor `npm` is silently accepted, registers no package and no pattern
 * (see VulnerabilityDetector's constructor), so the analysis runs to completion and
 * matches nothing — and only then does the serializer fail. On a large application
 * that is minutes of work thrown away with a TypeError for a diagnostic.
 *
 * The most common cause is passing a TAPIR *pattern* file (`{semanticPatch: {detectionPattern}}`
 * or `{pattern, id}`) to `-v/--vulnerabilities`, which expects vulnerability
 * descriptors; those files belong to `-p/--patterns`. That case is detected and
 * named explicitly rather than being reported as a generic shape error.
 */
export function validateVulnerabilities(loaded: unknown, file: string): {errors: Array<string>, warnings: Array<string>} {
    const errors: Array<string> = [], warnings: Array<string> = [];
    const packageLevel: Array<string> = []; // ids of descriptors with no patterns and no loc
    if (!Array.isArray(loaded)) {
        errors.push(`${file}: expected a JSON array of vulnerability descriptors, got ${loaded === null ? "null" : typeof loaded}`);
        return {errors, warnings};
    }
    if (loaded.length === 0)
        warnings.push(`${file}: contains no vulnerability descriptors`);
    for (const [i, v] of loaded.entries()) {
        const at = `${file}: entry ${i}`;
        const errorsBefore = errors.length;
        if (typeof v !== "object" || v === null || Array.isArray(v)) {
            errors.push(`${at} is not an object`);
            continue;
        }
        const e = v as Record<string, unknown>;
        if ("osv" in e) {
            const osv = e.osv as Record<string, unknown> | undefined;
            if (typeof osv !== "object" || osv === null)
                errors.push(`${at} has an "osv" field that is not an object`);
            else if (typeof osv.id !== "string" || osv.id === "")
                errors.push(`${at} is missing "osv.id" (the identifier matches are keyed by)`);
        } else if ("npm" in e) {
            const npm = e.npm as Record<string, unknown> | undefined;
            if (typeof npm !== "object" || npm === null)
                errors.push(`${at} has an "npm" field that is not an object`);
            else if (typeof npm.url !== "string" || npm.url === "")
                errors.push(`${at} is missing "npm.url" (the identifier matches are keyed by)`);
        } else if ("semanticPatch" in e || "detectionPattern" in e || ("pattern" in e && "id" in e))
            errors.push(
                `${at} is a TAPIR detection-pattern descriptor, not a vulnerability descriptor. ` +
                `Pattern files belong to -p/--patterns; -v/--vulnerabilities expects ` +
                `[{"osv": {"id": ..., "affected": [...]}, "patterns": [...]}]. ` +
                `To keep using --matches-file (which is keyed by vulnerability id), move the ` +
                `detection pattern into the "patterns" array of an OSV descriptor`);
        else
            errors.push(
                `${at} has neither an "osv" nor an "npm" field, so it identifies no vulnerability ` +
                `(it would register no package and no pattern, and match nothing)`);
        // Not an error: a descriptor without patterns/loc is matched at PACKAGE level
        // (reachedPackage/reachedModule). It is worth ONE aggregated warning because it
        // is also what a half-converted pattern file looks like, and the difference is
        // better stated before the analysis than read off an empty matches file after
        // it. Aggregated, since a real OSV dump legitimately holds hundreds of these.
        // (fork fix: only for a well-formed descriptor — a malformed one already has its
        // own error and would otherwise also be listed here as `<unknown-vulnerability>`.)
        if (errors.length === errorsBefore && ("osv" in e || "npm" in e) && !("patterns" in e) && !("loc" in e))
            packageLevel.push(getVulnerabilityId(e as Vulnerability));
    }
    if (packageLevel.length > 0)
        warnings.push(
            `${file}: ${packageLevel.length} descriptor(s) have no "patterns" and no "loc" ` +
            `(e.g. ${packageLevel[0]}), so they can only match at PACKAGE level. Add ` +
            `"patterns": ["call <pkg>.method"] to match a specific API`);
    return {errors, warnings};
}
