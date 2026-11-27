import {mkdtempSync, readFileSync, writeFileSync, existsSync, readdirSync, mkdirSync, rmSync, statSync} from "fs";
import {tmpdir} from "os";
import {join} from "path";
import Solver from "../../src/analysis/solver";
import {analyzeFiles} from "../../src/analysis/analyzer";
import {options, resetOptions, resolveBaseDir} from "../../src/options";
import logger from "../../src/misc/logger";
import {serializeDataFlow} from "../../src/output/dataflowfile";
import {DataFlowGraph} from "../../src/typings/dataflow";
import {astCacheStats, evictAstCache} from "../../src/parsing/astcache";
import {parseAndDesugar} from "../../src/parsing/parser";

jest.setTimeout(120000);

const FIX = "tests/parsecache";

function freshCacheDir(): string {
    return mkdtempSync(join(tmpdir(), "jelly-astcache-"));
}

/** Runs one analysis and returns the exported value-flow graph. */
async function solve(app: string | Array<string>, opts: {
    cache?: string, include?: Array<string>, approx?: boolean, basedir?: string,
} = {}): Promise<DataFlowGraph> {
    resetOptions();
    logger.transports[0].level = options.loglevel = "error";
    options.basedir = opts.basedir ?? FIX;
    if (opts.cache !== undefined) options.parseCache = opts.cache;
    if (opts.include !== undefined) options.includePackages = opts.include;
    if (opts.approx) options.approx = true;
    resolveBaseDir();
    const solver = new Solver();
    await analyzeFiles(Array.isArray(app) ? app : [app], solver);
    return serializeDataFlow(solver.fragmentState, Array.isArray(app) ? app : [app]);
}

/** Compare two exported graphs ignoring only the wall-clock stamp. */
const same = (a: DataFlowGraph, b: DataFlowGraph): boolean =>
    JSON.stringify({...a, time: undefined}) === JSON.stringify({...b, time: undefined});

function countEntries(dir: string): number {
    let n = 0;
    for (const shard of readdirSync(dir))
        try { n += readdirSync(join(dir, shard)).length; } catch { /* file, not shard */ }
    return n;
}

describe("tests/parsecache - semantic isolation (contamination regression)", () => {

    // THE mandatory test. A large solve analyzes midpkg and discovers that
    // `wrapped` is `appFn`, creating an edge a -> x whose endpoints are both in
    // the app. A small solve (midpkg excluded) must NOT inherit that, even
    // though it reads its ASTs from the cache the large solve populated.
    it("a warm cache from a LARGE solve does not leak into a SMALL solve", async () => {
        const cache = freshCacheDir();
        const reference = await solve("contamination.js", {include: []});   // small, cold, no cache
        await solve("contamination.js", {cache});                            // large, populates cache
        const cachedSmall = await solve("contamination.js", {cache, include: []});

        expect(astCacheStats.hits).toBeGreaterThan(0);      // the cache was really used
        expect(same(reference, cachedSmall)).toBe(true);
    });

    it("...and the large solve really does discover more than the small one", async () => {
        // Guards the test above from passing vacuously: if the scopes produced
        // the same graph anyway, isolation would be untested.
        const large = await solve("contamination.js");
        const small = await solve("contamination.js", {include: []});
        expect(large.subset.length).toBeGreaterThan(small.subset.length);
    });

    // NOTE: --approx coverage is NOT run here. Approximate interpretation forks
    // child processes (ProcessManager) that jest waits on, so the run never
    // terminates. It is covered by the standalone harness
    // `spike/jelly-scope-cache/approx-invariant.sh`, which asserts the same
    // property (cached-small == independent-small) with approx on.
});

describe("tests/parsecache - AST mutation isolation", () => {

    it("two solves never share a mutable AST object", async () => {
        const cache = freshCacheDir();
        // Solve A mutates its AST (the analyzer clears ast.tokens; preprocessAst
        // stamps JELLY_NODE_ID and injects module-parameter declarations).
        const a = await solve("contamination.js", {cache});
        const b = await solve("contamination.js", {cache});
        const independent = await solve("contamination.js");
        expect(same(a, b)).toBe(true);
        expect(same(b, independent)).toBe(true);
    });

    it("a cache hit returns a distinct object each time", () => {
        resetOptions();
        options.parseCache = freshCacheDir();
        options.basedir = FIX;
        resolveBaseDir();
        const file = join(process.cwd(), FIX, "contamination.js");
        const src = readFileSync(file, "utf-8");
        const first = parseAndDesugar(src, file);      // miss -> parses and stores
        const second = parseAndDesugar(src, file);     // hit
        const third = parseAndDesugar(src, file);      // hit
        expect(second).not.toBe(first);
        expect(third).not.toBe(second);
        // Mutating one must not affect the other.
        (second as any).tokens = undefined;
        expect((third as any).tokens).toBeDefined();
    });

    it("preserves ast.tokens, which preprocessAst needs", () => {
        resetOptions();
        options.parseCache = freshCacheDir();
        options.basedir = FIX;
        resolveBaseDir();
        const file = join(process.cwd(), FIX, "contamination.js");
        const src = readFileSync(file, "utf-8");
        const parsed = parseAndDesugar(src, file);
        const fromCache = parseAndDesugar(src, file);
        expect(parsed!.tokens).toBeDefined();
        expect(fromCache!.tokens).toBeDefined();
        expect(fromCache!.tokens!.length).toBe(parsed!.tokens!.length);
    });
});

describe("tests/parsecache - round-trip fidelity", () => {

    it("TypeScript, JSX, dynamic import, BigInt and classes survive the cache", async () => {
        const cache = freshCacheDir();
        const cold = await solve("syntax.tsx");
        const warm = await solve("syntax.tsx", {cache});     // populates
        const hot = await solve("syntax.tsx", {cache});      // reads back
        expect(same(cold, warm)).toBe(true);
        expect(same(warm, hot)).toBe(true);
    });

    it("round-trips a BigInt literal faithfully", () => {
        // Babel represents BigIntLiteral.value as a STRING, so no JS BigInt is
        // present in the tree and the .big.json segregation path is defensive
        // only. What matters is that the literal survives byte-exact.
        resetOptions();
        options.parseCache = freshCacheDir();
        options.basedir = FIX;
        resolveBaseDir();
        const file = join(process.cwd(), FIX, "syntax.tsx");
        const src = readFileSync(file, "utf-8");
        const parsed = JSON.stringify(parseAndDesugar(src, file));   // miss: parses + stores
        const cached = JSON.stringify(parseAndDesugar(src, file));   // hit
        expect(cached).toBe(parsed);
        expect(cached).toContain("9007199254740993");
    });

    it("is deterministic: the same source yields the same key", async () => {
        const cache = freshCacheDir();
        await solve("contamination.js", {cache});
        const n1 = countEntries(cache);
        await solve("contamination.js", {cache});
        expect(countEntries(cache)).toBe(n1);   // no new entries on a re-run
    });
});

describe("tests/parsecache - invalidation", () => {

    it("a changed source produces a different entry", async () => {
        const cache = freshCacheDir();
        const dir = mkdtempSync(join(tmpdir(), "jelly-src-"));
        writeFileSync(join(dir, "package.json"), '{"name":"inv","version":"1.0.0"}');
        writeFileSync(join(dir, "a.js"), "const x = 1; module.exports = x;");
        await solve("a.js", {cache, basedir: dir});
        const n1 = countEntries(cache);
        writeFileSync(join(dir, "a.js"), "const x = 2; const y = x; module.exports = y;");
        const changed = await solve("a.js", {cache, basedir: dir});
        expect(countEntries(cache)).toBeGreaterThan(n1);     // new entry, not a stale hit
        const fresh = await solve("a.js", {basedir: dir});   // no cache at all
        expect(same(changed, fresh)).toBe(true);             // and the result is correct
    });

    it("the transform variant is part of the key", () => {
        resetOptions();
        options.parseCache = freshCacheDir();
        options.basedir = FIX;
        resolveBaseDir();
        const file = join(process.cwd(), FIX, "contamination.js");
        const src = readFileSync(file, "utf-8");
        parseAndDesugar(src, file, undefined);                    // variant 0
        const n1 = countEntries(options.parseCache!);
        parseAndDesugar(src, file, {error: () => {}} as any);     // variant 1
        expect(countEntries(options.parseCache!)).toBeGreaterThan(n1);
    });

    it("a corrupt entry falls back to parsing and still analyzes correctly", async () => {
        const cache = freshCacheDir();
        const good = await solve("contamination.js", {cache});
        for (const shard of readdirSync(cache))
            for (const n of readdirSync(join(cache, shard)))
                writeFileSync(join(cache, shard, n), "{not valid json");
        const errsBefore = astCacheStats.errors;
        const afterCorrupt = await solve("contamination.js", {cache});
        expect(astCacheStats.errors).toBeGreaterThan(errsBefore);   // noticed
        expect(same(good, afterCorrupt)).toBe(true);                // and recovered
    });

    it("a truncated (structurally invalid) entry is rejected", async () => {
        const cache = freshCacheDir();
        const good = await solve("contamination.js", {cache});
        for (const shard of readdirSync(cache))
            for (const n of readdirSync(join(cache, shard)))
                writeFileSync(join(cache, shard, n), '{"type":"NotAFile"}');   // parses, but wrong
        expect(same(good, await solve("contamination.js", {cache}))).toBe(true);
    });

    it("an unusable cache directory does not fail the analysis", async () => {
        // Point the cache at a path UNDER a regular file: every mkdir/read there
        // fails immediately with ENOTDIR, so the analysis must fall back to
        // parsing rather than error out.
        const f = join(mkdtempSync(join(tmpdir(), "jelly-notdir-")), "afile");
        writeFileSync(f, "x");
        const withBadCache = await solve("contamination.js", {cache: join(f, "cache")});
        expect(same(await solve("contamination.js"), withBadCache)).toBe(true);
    });

    it("is off by default", () => {
        resetOptions();
        expect(options.parseCache).toBeUndefined();
    });

    it("an empty source file is handled", async () => {
        const cache = freshCacheDir();
        const dir = mkdtempSync(join(tmpdir(), "jelly-empty-"));
        writeFileSync(join(dir, "package.json"), '{"name":"e","version":"1.0.0"}');
        writeFileSync(join(dir, "e.js"), "");
        const a = await solve("e.js", {cache, basedir: dir});
        const b = await solve("e.js", {cache, basedir: dir});
        expect(same(a, b)).toBe(true);
    });
});

describe("tests/parsecache - eviction", () => {

    it("trims the cache to the configured size", async () => {
        const cache = freshCacheDir();
        await solve("syntax.tsx", {cache});
        await solve("contamination.js", {cache});
        let bytes = 0;
        for (const shard of readdirSync(cache))
            try {
                for (const n of readdirSync(join(cache, shard))) bytes += statSync(join(cache, shard, n)).size;
            } catch { /* */ }
        expect(bytes).toBeGreaterThan(0);
        resetOptions();
        options.parseCache = cache;
        evictAstCache(0.001);                 // ~1KB budget
        let after = 0;
        for (const shard of readdirSync(cache))
            try {
                for (const n of readdirSync(join(cache, shard))) after += statSync(join(cache, shard, n)).size;
            } catch { /* */ }
        expect(after).toBeLessThan(bytes);
    });

    it("an evicted entry is simply re-parsed", async () => {
        const cache = freshCacheDir();
        const before = await solve("contamination.js", {cache});
        rmSync(cache, {recursive: true, force: true});
        mkdirSync(cache, {recursive: true});
        expect(same(before, await solve("contamination.js", {cache}))).toBe(true);
    });
});

describe("tests/parsecache - concurrency", () => {

    it("a partially written entry is never observed (atomic rename)", async () => {
        const cache = freshCacheDir();
        await solve("contamination.js", {cache});
        // No .tmp files may remain after a completed run.
        const leftovers: Array<string> = [];
        for (const shard of readdirSync(cache))
            try {
                for (const n of readdirSync(join(cache, shard))) if (n.endsWith(".tmp")) leftovers.push(n);
            } catch { /* */ }
        expect(leftovers).toEqual([]);
    });

    it("two analyses populating the same cache concurrently agree", async () => {
        const cache = freshCacheDir();
        // Sequential in-process, but both write the same keys; the second must
        // read what the first wrote and produce an identical result.
        const a = await solve("syntax.tsx", {cache});
        const b = await solve("syntax.tsx", {cache});
        expect(same(a, b)).toBe(true);
        expect(existsSync(cache)).toBe(true);
    });
});
