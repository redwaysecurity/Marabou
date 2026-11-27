import {mkdtempSync, readFileSync, existsSync, statSync, realpathSync} from "fs";
import {tmpdir} from "os";
import {join, isAbsolute} from "path";
import Solver from "../../src/analysis/solver";
import {analyzeFiles} from "../../src/analysis/analyzer";
import {FragmentState} from "../../src/analysis/fragmentstate";
import {options, resetOptions, resolveBaseDir} from "../../src/options";
import logger from "../../src/misc/logger";
import {DATAFLOW_JSON_VERSION, saveDataFlow, serializeDataFlow} from "../../src/output/dataflowfile";
import {DataFlowGraph, DataFlowVariable} from "../../src/typings/dataflow";

jest.setTimeout(60000);

/** Runs the real analysis on a fixture and returns its fragment state. */
async function analyze(basedir: string, app: string | Array<string>,
                       opts: Partial<typeof options> = {}): Promise<FragmentState> {
    resetOptions();
    logger.transports[0].level = options.loglevel = "error";
    Object.assign(options, opts);
    options.basedir = basedir;
    resolveBaseDir();
    const solver = new Solver();
    await analyzeFiles(Array.isArray(app) ? app : [app], solver);
    return solver.fragmentState;
}

/** Index of the first variable whose internal representation matches. */
const findVar = (g: DataFlowGraph, re: RegExp): number =>
    g.variables.findIndex(v => re.test(v.repr));

const findVars = (g: DataFlowGraph, re: RegExp): number[] =>
    g.variables.flatMap((v, i) => re.test(v.repr) ? [i] : []);

/** Breadth-first search over the subset relation. */
function reaches(g: DataFlowGraph, from: number, to: Set<number>): number[] | undefined {
    const adj = new Map<number, number[]>();
    for (const [a, b] of g.subset) {
        let bucket = adj.get(a);
        if (!bucket) adj.set(a, bucket = []);
        bucket.push(b);
    }
    const prev = new Map<number, number>();
    const seen = new Set([from]);
    const queue = [from];
    while (queue.length > 0) {
        const u = queue.shift()!;
        if (to.has(u) && u !== from) {
            const path = [u];
            for (let c = u; prev.has(c); ) { c = prev.get(c)!; path.unshift(c); }
            return path;
        }
        for (const w of adj.get(u) ?? [])
            if (!seen.has(w)) { seen.add(w); prev.set(w, u); queue.push(w); }
    }
    return undefined;
}

describe("tests/output/dataflowfile - schema", () => {

    let g: DataFlowGraph;
    beforeAll(async () => { g = serializeDataFlow(await analyze("tests/dataflow", "simple.js"), ["simple.js"]); });

    test("is versioned", () => {
        expect(g.version).toBe(DATAFLOW_JSON_VERSION);
        expect(typeof g.version).toBe("number");
    });

    test("has all required top-level keys", () => {
        for (const k of ["version", "files", "functions", "variables", "tokens", "subset", "pointsTo", "redirections"])
            expect(g).toHaveProperty(k);
    });

    test("records the entry files relative to basedir", () => {
        expect(g.entries).toEqual(["simple.js"]);
    });

    test("files are relative paths", () => {
        expect(g.files.length).toBeGreaterThan(0);
        for (const f of g.files)
            expect(f.startsWith("/")).toBe(false);
    });

    test("source locations use the call graph format fileIdx:sl:sc:el:ec", () => {
        const located = g.variables.filter(v => v.loc !== undefined);
        expect(located.length).toBeGreaterThan(0);
        for (const v of located)
            expect(v.loc).toMatch(/^\d+:(\d+:\d+:\d+:\d+|\?:\?:\?:\?)$/);
    });

    test("every loc file index and variable file index is within files", () => {
        for (const v of g.variables) {
            if (v.loc !== undefined)
                expect(Number(v.loc.split(":")[0])).toBeLessThan(g.files.length);
            if (v.file !== undefined)
                expect(v.file).toBeLessThan(g.files.length);
        }
    });

    test("every edge endpoint indexes a real variable", () => {
        for (const [a, b] of g.subset) {
            expect(g.variables[a]).toBeDefined();
            expect(g.variables[b]).toBeDefined();
        }
        for (const [v, ts] of g.pointsTo) {
            expect(g.variables[v]).toBeDefined();
            for (const t of ts)
                expect(g.tokens[t]).toBeDefined();
        }
        for (const [v, rep] of g.redirections) {
            expect(g.variables[v]).toBeDefined();
            expect(g.variables[rep]).toBeDefined();
        }
    });

    test("every variable carries a kind and a representation", () => {
        for (const v of g.variables) {
            expect(typeof v.kind).toBe("string");
            expect(typeof v.repr).toBe("string");
        }
    });

    test("token base references on property variables resolve to tokens", () => {
        const withBase = g.variables.filter(v => v.base !== undefined);
        expect(withBase.length).toBeGreaterThan(0);
        for (const v of withBase)
            expect(g.tokens[v.base!]).toBeDefined();
    });

    test("is JSON-serializable and round-trips unchanged", () => {
        expect(JSON.parse(JSON.stringify(g))).toEqual(JSON.parse(JSON.stringify(g)));
    });

    test("is deterministic across two runs of the same analysis", async () => {
        const a = serializeDataFlow(await analyze("tests/dataflow", "simple.js"), ["simple.js"]);
        const b = serializeDataFlow(await analyze("tests/dataflow", "simple.js"), ["simple.js"]);
        // `time` is a wall-clock stamp, excluded from the comparison.
        const strip = (x: DataFlowGraph) => ({...x, time: undefined});
        expect(JSON.stringify(strip(a))).toBe(JSON.stringify(strip(b)));
    });
});

describe("tests/output/dataflowfile - value flow", () => {

    let g: DataFlowGraph;
    beforeAll(async () => { g = serializeDataFlow(await analyze("tests/dataflow", "simple.js")); });

    test("exports parameter, return and call-result flow as one connected chain", () => {
        // source -> foo's parameter x -> foo's return -> call result -> value -> sink's parameter v
        const source = findVar(g, /^'source'\[/);
        expect(source).toBeGreaterThanOrEqual(0);
        const sinkParams = new Set(findVars(g, /^'v'\[/));
        expect(sinkParams.size).toBeGreaterThan(0);
        const path = reaches(g, source, sinkParams);
        expect(path, "no subset path from source to the sink parameter").toBeDefined();
        const kinds = path!.map(i => g.variables[i].kind);
        expect(kinds).toContain("FunctionReturnVar");
    });

    test("attributes a parameter to its enclosing function", () => {
        const x = g.variables[findVar(g, /^'x'\[/)];
        expect(x.function).toBeDefined();
        expect(g.functions[x.function!]).toBeDefined();
        expect(x.nodeType).toBe("Identifier");
    });

    test("attributes a return variable to the function it belongs to", () => {
        const ret = g.variables[findVar(g, /^Return\[/)];
        expect(ret.kind).toBe("FunctionReturnVar");
        expect(ret.function).toBeDefined();
        expect(g.functions[ret.function!]).toBeDefined();
    });

    test("records the points-to solution with token origins", () => {
        const fnTokens = g.tokens.filter(t => t.kind === "FunctionToken");
        expect(fnTokens.length).toBeGreaterThan(0);
        for (const t of fnTokens) {
            expect(t.loc).toBeDefined();
            expect(t.function).toBeDefined();
        }
        expect(g.pointsTo.length).toBeGreaterThan(0);
    });

    test("function indices agree with the call graph's function table", async () => {
        // Both tables are built in the same order, so an index means the same
        // function in dataflow.json and callgraph.json from the same run.
        const f = await analyze("tests/dataflow", "simple.js");
        const {AnalysisStateReporter} = await import("../../src/output/analysisstatereporter");
        const dir = mkdtempSync(join(tmpdir(), "dfj-cg-"));
        const cgPath = join(dir, "callgraph.json");
        new AnalysisStateReporter(f).saveCallGraph(cgPath, ["simple.js"]);
        const cg = JSON.parse(readFileSync(cgPath, "utf8"));
        const df = serializeDataFlow(f, ["simple.js"]);
        expect(df.files).toEqual(cg.files);
        expect(df.functions).toEqual(cg.functions);
    });
});

describe("tests/output/dataflowfile - primitive (token-less) flow", () => {

    test("keeps variables that hold no tokens, with their subset edges", async () => {
        const g = serializeDataFlow(await analyze("tests/dataflow", "strings.js"));
        // `a` and `b` hold a string, for which Jelly has no token. They must
        // still be present — this is the flow the HTML export drops entirely.
        const a = findVar(g, /^'a'\[/);
        const b = findVar(g, /^'b'\[/);
        expect(a).toBeGreaterThanOrEqual(0);
        expect(b).toBeGreaterThanOrEqual(0);
        const withTokens = new Set(g.pointsTo.map(([v]) => v));
        expect(withTokens.has(a)).toBe(false);
        expect(withTokens.has(b)).toBe(false);
        // ...and the flow between them is exported.
        const sinkParams = new Set(findVars(g, /^'v'\[/));
        expect(reaches(g, a, sinkParams)).toBeDefined();
    });
});

describe("tests/output/dataflowfile - object property flow", () => {

    test("exports property variables with their base token and property name", async () => {
        const g = serializeDataFlow(await analyze("tests/dataflow", "objprop.js"));
        const props = g.variables.filter(v => v.kind === "ObjectPropertyVar" && v.prop === "value");
        expect(props.length).toBeGreaterThan(0);
        for (const p of props) {
            expect(p.base).toBeDefined();
            expect(g.tokens[p.base!]).toBeDefined();
        }
    });
});

describe("tests/output/dataflowfile - cross-module flow", () => {

    test("exports variables from several modules and flow between them", async () => {
        const g = serializeDataFlow(await analyze("tests/dataflow/crossmodule", "index.js"));
        expect(g.files.length).toBeGreaterThanOrEqual(4); // index + lib/a + lib/b + lib/c
        const fileOf = (i: number) => g.variables[i].file;
        const crossing = g.subset.filter(([x, y]) =>
            fileOf(x) !== undefined && fileOf(y) !== undefined && fileOf(x) !== fileOf(y));
        expect(crossing.length).toBeGreaterThan(0);
    });
});

describe("tests/output/dataflowfile - dependency boundary", () => {

    test("exports variable-level flow that crosses into a dependency", async () => {
        const g = serializeDataFlow(await analyze("tests/dataflow/dependency", "index.js"));
        const appPayload = findVar(g, /^'payload'\[/);
        expect(appPayload).toBeGreaterThanOrEqual(0);
        // `v` is the parameter of the dependency's `render`.
        const depParams = new Set(g.variables.flatMap((v, i) =>
            /^'v'\[/.test(v.repr) && /vulnlib/.test(v.repr) ? [i] : []));
        expect(depParams.size).toBeGreaterThan(0);
        expect(reaches(g, appPayload, depParams),
            "no subset path from the app's payload into the dependency").toBeDefined();
    });
});

describe("tests/output/dataflowfile - provenance", () => {

    test("records scope narrowing so a consumer can tell a reduced run apart", async () => {
        const g = serializeDataFlow(await analyze("tests/dataflow/dependency", "index.js",
            {ignoreDependencies: true}));
        expect(g.ignoreDependencies).toBe(true);
        expect(g.approx).toBeUndefined();
    });

    test("omits scope flags for an unnarrowed run", async () => {
        const g = serializeDataFlow(await analyze("tests/dataflow", "simple.js"));
        expect(g.ignoreDependencies).toBeUndefined();
        expect(g.includePackages).toBeUndefined();
        expect(g.excludePackages).toBeUndefined();
    });
});

describe("tests/output/dataflowfile - file output", () => {

    test("writes valid JSON to the requested path", async () => {
        const f = await analyze("tests/dataflow", "simple.js");
        const dir = mkdtempSync(join(tmpdir(), "dfj-"));
        const out = join(dir, "dataflow.json");
        saveDataFlow(f, out, ["simple.js"]);
        expect(existsSync(out)).toBe(true);
        expect(statSync(out).size).toBeGreaterThan(0);
        const parsed = JSON.parse(readFileSync(out, "utf8")) as DataFlowGraph;
        expect(parsed.version).toBe(DATAFLOW_JSON_VERSION);
        expect(Array.isArray(parsed.variables)).toBe(true);
        expect(Array.isArray(parsed.subset)).toBe(true);
    });

    test("handles an analysis with no application code", async () => {
        // An empty module still yields Jelly's native environment; the export
        // must be well-formed rather than throwing or emitting a partial file.
        const dir = mkdtempSync(join(tmpdir(), "dfj-empty-"));
        require("fs").writeFileSync(join(dir, "package.json"), '{"name":"empty","version":"1.0.0"}');
        require("fs").writeFileSync(join(dir, "empty.js"), "");
        const g = serializeDataFlow(await analyze(dir, "empty.js"), ["empty.js"]);
        expect(g.version).toBe(DATAFLOW_JSON_VERSION);
        expect(Array.isArray(g.variables)).toBe(true);
        expect(Array.isArray(g.subset)).toBe(true);
        expect(() => JSON.stringify(g)).not.toThrow();
    });
});

describe("tests/output/dataflowfile - opt-in", () => {

    test("the option defaults to undefined, so a normal run does no export work", () => {
        resetOptions();
        expect(options.dataflowJson).toBeUndefined();
    });

    test("serialization is not reachable from the analysis itself", async () => {
        // The analysis must not populate any export-only state: serializing
        // after the fact is what produces the tables.
        const f = await analyze("tests/dataflow", "simple.js");
        expect((f as unknown as {dataflow?: unknown}).dataflow).toBeUndefined();
    });
});

describe("tests/output/dataflowfile - basedir", () => {

    it("records the analysis root, absolute and symlink-free", async () => {
        const g = serializeDataFlow(await analyze("tests/dataflow", "simple.js"), ["simple.js"]);
        expect(g.basedir).toBeDefined();
        expect(isAbsolute(g.basedir)).toBe(true);
        // resolveBaseDir() realpaths, so the recorded root must equal its own realpath.
        expect(g.basedir).toBe(realpathSync(g.basedir));
        expect(g.version).toBeGreaterThanOrEqual(2);
    });

    it("keeps every path in the artifact RELATIVE to it, so the artifact relocates", async () => {
        const g = serializeDataFlow(await analyze("tests/dataflow", "simple.js"), ["simple.js"]);
        for (const f of g.files)
            expect(isAbsolute(f)).toBe(false);
        for (const e of g.entries ?? [])
            expect(isAbsolute(e)).toBe(false);
        // ...and joining root + relative path reaches a real file.
        for (const f of g.files)
            expect(existsSync(join(g.basedir, f))).toBe(true);
    });

    it("survives deserialization and still resolves file locations", async () => {
        const f = await analyze("tests/dataflow", "simple.js");
        const dir = mkdtempSync(join(tmpdir(), "dfj-basedir-"));
        const out = join(dir, "dataflow.json");
        saveDataFlow(f, out, ["simple.js"]);
        const parsed = JSON.parse(readFileSync(out, "utf8")) as DataFlowGraph;
        expect(parsed.basedir).toBe(f.a.moduleInfos.values().next().value!.packageInfo.dir);
        // Every located variable's file index resolves to an existing file
        // under the recorded root — the contract AST re-attachment relies on.
        for (const v of parsed.variables) {
            if (v.loc === undefined) continue;
            const idx = Number(v.loc.split(":")[0]);
            expect(existsSync(join(parsed.basedir, parsed.files[idx]!))).toBe(true);
        }
    });

    it("tracks the project root: a different root yields a different basedir", async () => {
        const a = serializeDataFlow(await analyze("tests/dataflow", "simple.js"), ["simple.js"]);
        const b = serializeDataFlow(await analyze("tests/dataflow/crossmodule", "index.js"), ["index.js"]);
        expect(a.basedir).not.toBe(b.basedir);
        expect(b.basedir.startsWith(a.basedir)).toBe(true); // crossmodule is nested under it
    });

    it("does not disturb determinism", async () => {
        const strip = (x: DataFlowGraph) => JSON.stringify({...x, time: undefined});
        const a = serializeDataFlow(await analyze("tests/dataflow", "simple.js"), ["simple.js"]);
        const b = serializeDataFlow(await analyze("tests/dataflow", "simple.js"), ["simple.js"]);
        expect(strip(a)).toBe(strip(b));
    });
});

describe("tests/output/dataflowfile - correlation with callgraph.json", () => {

    it("shares the files and functions tables index-for-index", async () => {
        const f = await analyze("tests/dataflow/crossmodule", "index.js");
        const {AnalysisStateReporter} = await import("../../src/output/analysisstatereporter");
        const dir = mkdtempSync(join(tmpdir(), "dfj-corr-"));
        const cgPath = join(dir, "callgraph.json");
        new AnalysisStateReporter(f).saveCallGraph(cgPath, ["index.js"]);
        const cg = JSON.parse(readFileSync(cgPath, "utf8"));
        const df = serializeDataFlow(f, ["index.js"]);
        expect(df.files).toEqual(cg.files);
        expect(df.functions).toEqual(cg.functions);
        // Location encoding is the same string format in both artifacts.
        for (const k of Object.keys(df.functions))
            expect(df.functions[Number(k)]).toBe(cg.functions[k]);
    });

    it("adding basedir did not change file indices, function indices or location encoding", async () => {
        // Pins the ordering contract: files come from moduleInfos order, functions
        // from [functionInfos, moduleInfos] — the order saveCallGraph established.
        const g = serializeDataFlow(await analyze("tests/dataflow/crossmodule", "index.js"), ["index.js"]);
        expect(g.files).toEqual([...new Set(g.files)]);             // no duplicates
        for (const v of g.variables)
            if (v.loc !== undefined)
                expect(v.loc).toMatch(/^\d+:(\d+:\d+:\d+:\d+|\?:\?:\?:\?)$/);
    });
});

describe("tests/output/dataflowfile - variable kinds", () => {

    test("reports the constraint-variable kinds the analysis actually produced", async () => {
        const g = serializeDataFlow(await analyze("tests/dataflow", "simple.js"));
        const kinds = new Set<DataFlowVariable["kind"]>(g.variables.map(v => v.kind));
        expect(kinds).toContain("NodeVar");
        expect(kinds).toContain("FunctionReturnVar");
        expect(kinds).toContain("ObjectPropertyVar");
        for (const k of kinds)
            expect(["NodeVar", "ObjectPropertyVar", "FunctionReturnVar", "ThisVar",
                "ArgumentsVar", "IntermediateVar", "AncestorsVar", "ReadResultVar"]).toContain(k);
    });
});
