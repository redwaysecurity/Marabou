"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.UNKNOWN_VULNERABILITY_ID = void 0;
exports.getVulnerabilityId = getVulnerabilityId;
exports.validateVulnerabilities = validateVulnerabilities;
function getVulnerabilityId(v) {
    if ("osv" in v)
        return v.osv?.id ?? exports.UNKNOWN_VULNERABILITY_ID;
    if ("npm" in v)
        return v.npm?.url ?? exports.UNKNOWN_VULNERABILITY_ID;
    return exports.UNKNOWN_VULNERABILITY_ID;
}
exports.UNKNOWN_VULNERABILITY_ID = "<unknown-vulnerability>";
function validateVulnerabilities(loaded, file) {
    const errors = [], warnings = [];
    const packageLevel = [];
    if (!Array.isArray(loaded)) {
        errors.push(`${file}: expected a JSON array of vulnerability descriptors, got ${loaded === null ? "null" : typeof loaded}`);
        return { errors, warnings };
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
        const e = v;
        if ("osv" in e) {
            const osv = e.osv;
            if (typeof osv !== "object" || osv === null)
                errors.push(`${at} has an "osv" field that is not an object`);
            else if (typeof osv.id !== "string" || osv.id === "")
                errors.push(`${at} is missing "osv.id" (the identifier matches are keyed by)`);
        }
        else if ("npm" in e) {
            const npm = e.npm;
            if (typeof npm !== "object" || npm === null)
                errors.push(`${at} has an "npm" field that is not an object`);
            else if (typeof npm.url !== "string" || npm.url === "")
                errors.push(`${at} is missing "npm.url" (the identifier matches are keyed by)`);
        }
        else if ("semanticPatch" in e || "detectionPattern" in e || ("pattern" in e && "id" in e))
            errors.push(`${at} is a TAPIR detection-pattern descriptor, not a vulnerability descriptor. ` +
                `Pattern files belong to -p/--patterns; -v/--vulnerabilities expects ` +
                `[{"osv": {"id": ..., "affected": [...]}, "patterns": [...]}]. ` +
                `To keep using --matches-file (which is keyed by vulnerability id), move the ` +
                `detection pattern into the "patterns" array of an OSV descriptor`);
        else
            errors.push(`${at} has neither an "osv" nor an "npm" field, so it identifies no vulnerability ` +
                `(it would register no package and no pattern, and match nothing)`);
        if (errors.length === errorsBefore && ("osv" in e || "npm" in e) && !("patterns" in e) && !("loc" in e))
            packageLevel.push(getVulnerabilityId(e));
    }
    if (packageLevel.length > 0)
        warnings.push(`${file}: ${packageLevel.length} descriptor(s) have no "patterns" and no "loc" ` +
            `(e.g. ${packageLevel[0]}), so they can only match at PACKAGE level. Add ` +
            `"patterns": ["call <pkg>.method"] to match a specific API`);
    return { errors, warnings };
}
//# sourceMappingURL=vulnerabilities.js.map