"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.serializeMatches = serializeMatches;
exports.saveMatches = saveMatches;
const fs_1 = require("fs");
const infos_1 = require("../analysis/infos");
const logger_1 = __importDefault(require("../misc/logger"));
const vulnerabilities_1 = require("../typings/vulnerabilities");
function serializeMatches(functionMap, callMap, submittedIds = []) {
    const out = {};
    for (const id of submittedIds) {
        out[id] = [];
    }
    mergeMatches(functionMap, out);
    mergeMatches(callMap, out);
    return out;
}
function mergeMatches(m, out) {
    for (const [node, vulns] of m) {
        if (!node.loc)
            continue;
        const sl = formatLocation(node.loc);
        for (const v of vulns) {
            (out[(0, vulnerabilities_1.getVulnerabilityId)(v)] ??= []).push(sl);
        }
    }
}
function saveMatches(vr, vulns, path) {
    const submittedIds = (vulns ?? []).map(vulnerabilities_1.getVulnerabilityId);
    const callMap = (vr.call ?? new Map());
    const funcMap = new Map();
    for (const [info, matchedVulns] of (vr.function ?? new Map())) {
        const loc = normalizeInfoLoc(info);
        if (!loc)
            continue;
        funcMap.set({ loc }, matchedVulns);
    }
    const json = JSON.stringify(serializeMatches(funcMap, callMap, submittedIds), null, 2);
    (0, fs_1.writeFileSync)(path, json);
    logger_1.default.info(`Vulnerability matches written to ${path}`);
}
function normalizeInfoLoc(info) {
    const moduleInfo = info instanceof infos_1.ModuleInfo ? info : info.moduleInfo;
    const filename = moduleInfo.getPath();
    if (!filename)
        return null;
    const loc = info.loc;
    if (!loc)
        return null;
    return {
        filename,
        start: { line: loc.start.line, column: loc.start.column },
        end: { line: loc.end.line, column: loc.end.column },
    };
}
function formatLocation(loc) {
    const sc = loc.start.column + 1;
    const ec = loc.end.column + 1;
    return `${loc.filename}:${loc.start.line}:${sc}:${loc.end.line}:${ec}`;
}
//# sourceMappingURL=matchesfile.js.map