/**
 * Persistent cache for parse+desugar output.
 *
 * WHY THIS BOUNDARY, AND ONLY THIS BOUNDARY
 *
 * `parseAndDesugar(str, file, f)` is a pure function of the source bytes, the
 * file name and the transform variant selected by `f`. It runs before any
 * constraint generation and knows nothing about the analysis scope, so its
 * output is identical whether the analysis includes ten packages or a thousand.
 *
 * Everything after it is scope-dependent and must NOT be cached:
 * `preprocessAst` stamps per-module state onto the tree (JELLY_NODE_ID,
 * module-parameter declarations, `loc.module`), the AST visitor writes
 * constraints straight into the solver, and propagation discovers further
 * modules — so which modules are even analyzed is a result of the fixpoint, not
 * an input to it. Caching anything below this line would let one analysis
 * inherit semantic facts derived from packages another analysis excludes.
 *
 * Consequences for what is stored:
 *  - `JELLY_NODE_ID` is a Symbol assigned by `preprocessAst`, i.e. AFTER this
 *    boundary. It is deliberately not in a cache entry; every solve re-stamps
 *    it deterministically by traversal order. (JSON drops Symbols anyway.)
 *  - `ast.tokens` IS kept: the AST visitor needs it (via
 *    `registerArtificialClassPropertyInitializer`) for the locations of
 *    artificial initializers of static computed class properties. The analyzer
 *    clears it afterwards, which is one of the mutations that makes sharing a
 *    single AST object between solves unsafe.
 *
 * Every hit is deserialized independently, so two solves never share a mutable
 * AST object.
 */

import {File} from "@babel/types";
import {createHash} from "crypto";
import {existsSync, mkdirSync, readFileSync, readdirSync, renameSync, statSync, unlinkSync, writeFileSync} from "fs";
import {join} from "path";
import {options} from "../options";
import logger from "../misc/logger";

/**
 * Bumped when a change to parsing/desugaring would alter the cached tree
 * without changing the Jelly package version (e.g. an edit to the transform
 * list in parser.ts). Part of the cache key.
 */
const AST_CACHE_FORMAT = 1;

/** Jelly's own version, resolved once; part of the key so an upgrade invalidates. */
let jellyVersion: string | undefined;
function getJellyVersion(): string {
    if (jellyVersion === undefined) {
        try {
            jellyVersion = JSON.parse(readFileSync(join(__dirname, "..", "..", "package.json"), "utf-8")).version ?? "unknown";
        } catch {
            jellyVersion = "unknown";
        }
    }
    return jellyVersion!;
}

/**
 * BigInt occurs in BigIntLiteral nodes and has no JSON representation. Reviving
 * it needs a per-property callback, which measured SLOWER than simply
 * re-parsing the file, so entries that need it are stored separately and only
 * those pay the cost; the common path parses with no reviver at all.
 */
const BIGINT_TAG = "__jellyBigInt";
const replacer = (_k: string, v: unknown) => typeof v === "bigint" ? {[BIGINT_TAG]: v.toString()} : v;
const reviver = (_k: string, v: any) =>
    v !== null && typeof v === "object" && typeof v[BIGINT_TAG] === "string" ? BigInt(v[BIGINT_TAG]) : v;

export class AstCacheStats {
    hits = 0;
    misses = 0;
    writes = 0;
    errors = 0;
    bytesWritten = 0;
    loadMs = 0;
    writeMs = 0;
}

export const astCacheStats = new AstCacheStats();

function keyOf(str: string, file: string, withFragmentState: boolean): string {
    return createHash("sha256")
        .update(getJellyVersion()).update("\0")
        .update(String(AST_CACHE_FORMAT)).update("\0")
        // The transform variant: parser.ts selects different
        // plugin-transform-typescript options depending on whether a
        // FragmentState was supplied, which changes the resulting tree.
        .update(withFragmentState ? "1" : "0").update("\0")
        // The file name reaches the parser as `sourceFilename` and also decides
        // the jsx/flow retry path, so it is part of the function's input.
        .update(file).update("\0")
        .update(str)
        .digest("hex");
}

/** Sharded path, so a large project does not put 100k entries in one directory. */
function pathOf(dir: string, key: string, big: boolean): string {
    return join(dir, key.substring(0, 2), `${key}${big ? ".big" : ""}.json`);
}

/**
 * Looks up a cached tree. Returns undefined on a miss or on ANY error — a
 * broken cache must degrade to a normal parse, never to a wrong analysis.
 */
export function loadCachedAst(str: string, file: string, withFragmentState: boolean): File | undefined {
    const dir = options.parseCache;
    if (!dir)
        return undefined;
    const key = keyOf(str, file, withFragmentState);
    const t = process.hrtime.bigint();
    try {
        const big = pathOf(dir, key, true);
        const plain = pathOf(dir, key, false);
        const isBig = existsSync(big);
        if (!isBig && !existsSync(plain))
            return undefined;
        const raw = readFileSync(isBig ? big : plain, "utf-8");
        const ast = (isBig ? JSON.parse(raw, reviver) : JSON.parse(raw)) as File;
        // Guard against a truncated or partially written entry.
        if (!ast || ast.type !== "File" || !ast.program) {
            astCacheStats.errors++;
            return undefined;
        }
        astCacheStats.hits++;
        astCacheStats.loadMs += Number(process.hrtime.bigint() - t) / 1e6;
        return ast;
    } catch (e) {
        astCacheStats.errors++;
        if (logger.isVerboseEnabled())
            logger.verbose(`AST cache read failed for ${file}: ${e instanceof Error ? e.message : e}`);
        return undefined;
    }
}

/**
 * Stores a tree. Written to a unique temporary name and renamed into place, so
 * a concurrent reader either sees the previous entry or the complete new one,
 * never a half-written file.
 */
export function storeCachedAst(str: string, file: string, withFragmentState: boolean, ast: File): void {
    const dir = options.parseCache;
    if (!dir)
        return;
    const t = process.hrtime.bigint();
    try {
        const key = keyOf(str, file, withFragmentState);
        const json = JSON.stringify(ast, replacer);
        const target = pathOf(dir, key, json.includes(`"${BIGINT_TAG}"`));
        mkdirSync(join(dir, key.substring(0, 2)), {recursive: true});
        const tmp = `${target}.${process.pid}.${astCacheStats.writes}.tmp`;
        writeFileSync(tmp, json);
        renameSync(tmp, target);
        astCacheStats.writes++;
        astCacheStats.bytesWritten += json.length;
    } catch (e) {
        astCacheStats.errors++;
        if (logger.isVerboseEnabled())
            logger.verbose(`AST cache write failed for ${file}: ${e instanceof Error ? e.message : e}`);
    } finally {
        astCacheStats.writeMs += Number(process.hrtime.bigint() - t) / 1e6;
    }
}

export function reportAstCache(): void {
    if (!options.parseCache)
        return;
    const s = astCacheStats;
    const total = s.hits + s.misses;
    logger.info(`AST cache: ${s.hits}/${total} hits` +
        `${total > 0 ? ` (${Math.round((100 * s.hits) / total)}%)` : ""}, ` +
        `${s.writes} written (${Math.round(s.bytesWritten / 1048576)}MB), ` +
        `load ${Math.round(s.loadMs)}ms, write ${Math.round(s.writeMs)}ms` +
        `${s.errors > 0 ? `, ${s.errors} errors (fell back to parsing)` : ""}`);
}

/**
 * Trims the cache to at most `maxMB` by deleting the least recently used
 * entries. Called after an analysis; best-effort, never fatal.
 */
export function evictAstCache(maxMB: number): void {
    const dir = options.parseCache;
    if (!dir || maxMB <= 0)
        return;
    try {
        const entries: Array<{path: string, size: number, atime: number}> = [];
        let total = 0;
        for (const shard of readdirSync(dir)) {
            const sd = join(dir, shard);
            let names: Array<string>;
            try {
                names = readdirSync(sd);
            } catch {
                continue; // not a directory
            }
            for (const n of names) {
                const p = join(sd, n);
                try {
                    const st = statSync(p);
                    entries.push({path: p, size: st.size, atime: st.atimeMs});
                    total += st.size;
                } catch { /* vanished */ }
            }
        }
        const limit = maxMB * 1048576;
        if (total <= limit)
            return;
        entries.sort((a, b) => a.atime - b.atime); // oldest first
        for (const e of entries) {
            if (total <= limit)
                break;
            try {
                unlinkSync(e.path);
                total -= e.size;
            } catch { /* concurrent delete */ }
        }
        logger.info(`AST cache evicted down to ${maxMB}MB`);
    } catch (e) {
        if (logger.isVerboseEnabled())
            logger.verbose(`AST cache eviction failed: ${e instanceof Error ? e.message : e}`);
    }
}
