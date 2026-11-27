"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.astCacheStats = exports.AstCacheStats = void 0;
exports.loadCachedAst = loadCachedAst;
exports.storeCachedAst = storeCachedAst;
exports.reportAstCache = reportAstCache;
exports.evictAstCache = evictAstCache;
const crypto_1 = require("crypto");
const fs_1 = require("fs");
const path_1 = require("path");
const options_1 = require("../options");
const logger_1 = __importDefault(require("../misc/logger"));
const AST_CACHE_FORMAT = 1;
let jellyVersion;
function getJellyVersion() {
    if (jellyVersion === undefined) {
        try {
            jellyVersion = JSON.parse((0, fs_1.readFileSync)((0, path_1.join)(__dirname, "..", "..", "package.json"), "utf-8")).version ?? "unknown";
        }
        catch {
            jellyVersion = "unknown";
        }
    }
    return jellyVersion;
}
const BIGINT_TAG = "__jellyBigInt";
const replacer = (_k, v) => typeof v === "bigint" ? { [BIGINT_TAG]: v.toString() } : v;
const reviver = (_k, v) => v !== null && typeof v === "object" && typeof v[BIGINT_TAG] === "string" ? BigInt(v[BIGINT_TAG]) : v;
class AstCacheStats {
    hits = 0;
    misses = 0;
    writes = 0;
    errors = 0;
    bytesWritten = 0;
    loadMs = 0;
    writeMs = 0;
}
exports.AstCacheStats = AstCacheStats;
exports.astCacheStats = new AstCacheStats();
function keyOf(str, file, withFragmentState) {
    return (0, crypto_1.createHash)("sha256")
        .update(getJellyVersion()).update("\0")
        .update(String(AST_CACHE_FORMAT)).update("\0")
        .update(withFragmentState ? "1" : "0").update("\0")
        .update(file).update("\0")
        .update(str)
        .digest("hex");
}
function pathOf(dir, key, big) {
    return (0, path_1.join)(dir, key.substring(0, 2), `${key}${big ? ".big" : ""}.json`);
}
function loadCachedAst(str, file, withFragmentState) {
    const dir = options_1.options.parseCache;
    if (!dir)
        return undefined;
    const key = keyOf(str, file, withFragmentState);
    const t = process.hrtime.bigint();
    try {
        const big = pathOf(dir, key, true);
        const plain = pathOf(dir, key, false);
        const isBig = (0, fs_1.existsSync)(big);
        if (!isBig && !(0, fs_1.existsSync)(plain))
            return undefined;
        const raw = (0, fs_1.readFileSync)(isBig ? big : plain, "utf-8");
        const ast = (isBig ? JSON.parse(raw, reviver) : JSON.parse(raw));
        if (!ast || ast.type !== "File" || !ast.program) {
            exports.astCacheStats.errors++;
            return undefined;
        }
        exports.astCacheStats.hits++;
        exports.astCacheStats.loadMs += Number(process.hrtime.bigint() - t) / 1e6;
        return ast;
    }
    catch (e) {
        exports.astCacheStats.errors++;
        if (logger_1.default.isVerboseEnabled())
            logger_1.default.verbose(`AST cache read failed for ${file}: ${e instanceof Error ? e.message : e}`);
        return undefined;
    }
}
function storeCachedAst(str, file, withFragmentState, ast) {
    const dir = options_1.options.parseCache;
    if (!dir)
        return;
    const t = process.hrtime.bigint();
    try {
        const key = keyOf(str, file, withFragmentState);
        const json = JSON.stringify(ast, replacer);
        const target = pathOf(dir, key, json.includes(`"${BIGINT_TAG}"`));
        (0, fs_1.mkdirSync)((0, path_1.join)(dir, key.substring(0, 2)), { recursive: true });
        const tmp = `${target}.${process.pid}.${exports.astCacheStats.writes}.tmp`;
        (0, fs_1.writeFileSync)(tmp, json);
        (0, fs_1.renameSync)(tmp, target);
        exports.astCacheStats.writes++;
        exports.astCacheStats.bytesWritten += json.length;
    }
    catch (e) {
        exports.astCacheStats.errors++;
        if (logger_1.default.isVerboseEnabled())
            logger_1.default.verbose(`AST cache write failed for ${file}: ${e instanceof Error ? e.message : e}`);
    }
    finally {
        exports.astCacheStats.writeMs += Number(process.hrtime.bigint() - t) / 1e6;
    }
}
function reportAstCache() {
    if (!options_1.options.parseCache)
        return;
    const s = exports.astCacheStats;
    const total = s.hits + s.misses;
    logger_1.default.info(`AST cache: ${s.hits}/${total} hits` +
        `${total > 0 ? ` (${Math.round((100 * s.hits) / total)}%)` : ""}, ` +
        `${s.writes} written (${Math.round(s.bytesWritten / 1048576)}MB), ` +
        `load ${Math.round(s.loadMs)}ms, write ${Math.round(s.writeMs)}ms` +
        `${s.errors > 0 ? `, ${s.errors} errors (fell back to parsing)` : ""}`);
}
function evictAstCache(maxMB) {
    const dir = options_1.options.parseCache;
    if (!dir || maxMB <= 0)
        return;
    try {
        const entries = [];
        let total = 0;
        for (const shard of (0, fs_1.readdirSync)(dir)) {
            const sd = (0, path_1.join)(dir, shard);
            let names;
            try {
                names = (0, fs_1.readdirSync)(sd);
            }
            catch {
                continue;
            }
            for (const n of names) {
                const p = (0, path_1.join)(sd, n);
                try {
                    const st = (0, fs_1.statSync)(p);
                    entries.push({ path: p, size: st.size, atime: st.atimeMs });
                    total += st.size;
                }
                catch { }
            }
        }
        const limit = maxMB * 1048576;
        if (total <= limit)
            return;
        entries.sort((a, b) => a.atime - b.atime);
        for (const e of entries) {
            if (total <= limit)
                break;
            try {
                (0, fs_1.unlinkSync)(e.path);
                total -= e.size;
            }
            catch { }
        }
        logger_1.default.info(`AST cache evicted down to ${maxMB}MB`);
    }
    catch (e) {
        if (logger_1.default.isVerboseEnabled())
            logger_1.default.verbose(`AST cache eviction failed: ${e instanceof Error ? e.message : e}`);
    }
}
//# sourceMappingURL=astcache.js.map