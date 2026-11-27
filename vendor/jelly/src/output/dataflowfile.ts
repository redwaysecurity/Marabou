/**
 * dataflow-json serializer.
 *
 * Serializes the *solution* of the constraint system — the value-flow graph —
 * so that it survives the analysis process, in the same spirit as the call
 * graph, matches and reachable-package artifacts. Until now the points-to and
 * subset relations were only reachable from a live `FragmentState`; the HTML
 * data-flow export is a visualization that deliberately discards most of it
 * (it prunes every constraint variable holding fewer than one token, and drops
 * cross-package edges), so it cannot serve as an interchange format.
 *
 * What is exported, in terms of the constraint forms:
 *
 *     t ∈ v      ->  `pointsTo`   (FragmentState.getAllVarsAndTokens)
 *     v1 ⊆ v2    ->  `subset`     (FragmentState.subsetEdges)
 *     ∀t ∈ v: …  ->  not exported directly: these are solver listeners whose
 *                    effects are already materialized in the two relations
 *                    above once the fixpoint is reached.
 *
 * Variables merged by cycle elimination are exported too, with a `redirections`
 * entry pointing at the representative that carries the tokens.
 *
 * Nothing is filtered: a variable holding no tokens is still a node, because a
 * variable that holds no *object* token is exactly where primitive (e.g.
 * string) flow shows up, and that is the flow a consumer most often needs.
 *
 * This is an exporter only — it does not affect solver semantics, and it does
 * no work at all unless --dataflow-json is given.
 */

import {openSync, closeSync, writeSync} from "fs";
import {Function as Func, Node} from "@babel/types";
import {
    AccessPathToken,
    AllocationSiteToken,
    FunctionToken,
    NativeObjectToken,
    PackageObjectToken,
    Token,
} from "../analysis/tokens";
import {
    AncestorsVar,
    ArgumentsVar,
    ConstraintVar,
    FunctionReturnVar,
    IntermediateVar,
    NodeVar,
    ObjectPropertyVar,
    ReadResultVar,
    ThisVar,
} from "../analysis/constraintvars";
import {FragmentState} from "../analysis/fragmentstate";
import {FunctionInfo, ModuleInfo} from "../analysis/infos";
import {Location, LocationJSON, SimpleLocation} from "../misc/util";
import stringify from "stringify2stream";
import logger from "../misc/logger";
import {options} from "../options";
import {relative, resolve} from "path";
import {
    DataFlowGraph,
    DataFlowToken,
    DataFlowTokenKind,
    DataFlowVariable,
    DataFlowVariableKind,
} from "../typings/dataflow";

/** Flush threshold for the streamed writer (characters). */
const WRITE_BUFFER_CHARS = 4 << 20;

/** Schema version. Bump on incompatible changes. */
export const DATAFLOW_JSON_VERSION = 2;

/**
 * Index tables shared by variables and tokens: file indices and function
 * indices are built in the same order as AnalysisStateReporter.saveCallGraph so
 * that indices line up between callgraph.json and dataflow.json from one run.
 */
class IndexTables {

    readonly files: Array<string> = [];
    readonly fileIndices = new Map<ModuleInfo, number>();
    readonly functions: {[index: number]: LocationJSON} = {};
    readonly functionIndices = new Map<FunctionInfo | ModuleInfo, number>();

    /** Functions per module, sorted by start position, for enclosing-function lookup. */
    private readonly byModule = new Map<ModuleInfo, Array<FunctionInfo>>();

    /** AST function node -> FunctionInfo, for O(1) lookup from tokens/variables. */
    private readonly infoByNode: Map<Func, FunctionInfo>;

    constructor(f: FragmentState) {
        const a = f.a;
        this.infoByNode = a.functionInfos;
        for (const m of a.moduleInfos.values())
            if (m.loc) {
                this.fileIndices.set(m, this.files.length);
                this.files.push(relative(options.basedir, m.getPath()));
            }
        for (const fun of [...a.functionInfos.values(), ...a.moduleInfos.values()])
            if (fun instanceof FunctionInfo || fun.loc) {
                const m = fun instanceof ModuleInfo ? fun : fun.moduleInfo;
                const fileIndex = this.fileIndices.get(m);
                if (fileIndex === undefined)
                    continue; // module without a location: not represented in files
                const index = this.functionIndices.size;
                this.functionIndices.set(fun, index);
                this.functions[index] = makeLocStr(fileIndex, fun.loc);
                if (fun instanceof FunctionInfo) {
                    let fs = this.byModule.get(m);
                    if (!fs)
                        this.byModule.set(m, fs = []);
                    fs.push(fun);
                }
            }
        // Sort by start position so the innermost enclosing function can be
        // found by scanning backwards from the last function that starts at or
        // before the target.
        for (const fs of this.byModule.values())
            fs.sort((x, y) => cmpPos(x.loc.start, y.loc.start));
    }

    fileIndexOf(m: ModuleInfo | undefined | null): number | undefined {
        return m ? this.fileIndices.get(m) : undefined;
    }

    /**
     * Index of the function declared by the given AST node — the function a
     * FunctionToken denotes, or the one a return/this/arguments variable
     * belongs to (as opposed to the one that merely encloses it).
     */
    functionIndexOfNode(fun: Func | undefined | null): number | undefined {
        if (!fun)
            return undefined;
        const info = this.infoByNode.get(fun);
        return info === undefined ? undefined : this.functionIndices.get(info);
    }

    locOf(loc: Location | SimpleLocation | undefined | null): LocationJSON | undefined {
        const m = loc && "module" in loc ? loc.module : undefined;
        const fileIndex = this.fileIndexOf(m);
        return fileIndex === undefined ? undefined : makeLocStr(fileIndex, loc as SimpleLocation);
    }

    /**
     * Index of the innermost function whose source range contains the given
     * location, or undefined if the location is at module top level.
     */
    enclosingFunction(loc: Location | undefined | null): number | undefined {
        const m = loc && "module" in loc ? loc.module : undefined;
        if (!m || !loc)
            return undefined;
        const fs = this.byModule.get(m);
        if (!fs)
            return undefined;
        // Binary search for the last function starting at or before loc.start.
        let lo = 0, hi = fs.length - 1, cand = -1;
        while (lo <= hi) {
            const mid = (lo + hi) >> 1;
            if (cmpPos(fs[mid].loc.start, loc.start) <= 0) {
                cand = mid;
                lo = mid + 1;
            } else
                hi = mid - 1;
        }
        // Walk backwards; the first one that also contains the end is the
        // innermost enclosing function (functions with a later start cannot
        // contain the target).
        for (let i = cand; i >= 0; i--)
            if (cmpPos(fs[i].loc.end, loc.end) >= 0)
                return this.functionIndices.get(fs[i]);
        return undefined;
    }
}

function cmpPos(a: {line: number, column: number}, b: {line: number, column: number}): number {
    return a.line !== b.line ? a.line - b.line : a.column - b.column;
}

/**
 * "<file index>:<start line>:<start column>:<end line>:<end column>", with
 * 1-indexed columns — the same format as the call graph JSON.
 */
function makeLocStr(fileIndex: number, loc: SimpleLocation | undefined | null): LocationJSON {
    return `${fileIndex}:${loc ? `${loc.start.line}:${loc.start.column + 1}:${loc.end.line}:${loc.end.column + 1}` : "?:?:?:?"}`;
}

function variableKind(v: ConstraintVar): DataFlowVariableKind {
    if (v instanceof NodeVar) return "NodeVar";
    if (v instanceof ObjectPropertyVar) return "ObjectPropertyVar";
    if (v instanceof FunctionReturnVar) return "FunctionReturnVar";
    if (v instanceof ThisVar) return "ThisVar";
    if (v instanceof ArgumentsVar) return "ArgumentsVar";
    if (v instanceof IntermediateVar) return "IntermediateVar";
    if (v instanceof AncestorsVar) return "AncestorsVar";
    if (v instanceof ReadResultVar) return "ReadResultVar";
    return v.constructor.name as DataFlowVariableKind;
}

function tokenKind(t: Token): DataFlowTokenKind {
    if (t instanceof FunctionToken) return "FunctionToken";
    if (t instanceof AllocationSiteToken) return "AllocationSiteToken";
    if (t instanceof NativeObjectToken) return "NativeObjectToken";
    if (t instanceof PackageObjectToken) return "PackageObjectToken";
    if (t instanceof AccessPathToken) return "AccessPathToken";
    return t.constructor.name as DataFlowTokenKind;
}

/**
 * Builds the exported record for a token. `tokenIndexOf` is used to resolve the
 * base object of nested structures; it never recurses (tokens have no token
 * children), so it is safe to call during table construction.
 */
function serializeToken(t: Token, tables: IndexTables): DataFlowToken {
    const res: DataFlowToken = {kind: tokenKind(t), repr: t.toString()};
    if (t instanceof FunctionToken) {
        const loc = t.fun.loc as Location | null;
        const l = tables.locOf(loc);
        if (l !== undefined) res.loc = l;
        const m = loc && "module" in loc ? loc.module : undefined;
        const fi = tables.fileIndexOf(m);
        if (fi !== undefined) res.file = fi;
        // The FunctionInfo index, so a function-valued token can be correlated
        // with the call graph's function table.
        const fn = tables.functionIndexOfNode(t.fun);
        if (fn !== undefined) res.function = fn;
    } else if (t instanceof AllocationSiteToken) {
        res.objectKind = t.kind;
        const site = t.allocSite;
        if (site instanceof ModuleInfo) {
            const fi = tables.fileIndexOf(site);
            if (fi !== undefined) {
                res.file = fi;
                const l = tables.locOf(site.loc);
                if (l !== undefined) res.loc = l;
            }
        } else {
            const loc = (site as Node).loc as Location | null;
            const l = tables.locOf(loc);
            if (l !== undefined) res.loc = l;
            const fi = tables.fileIndexOf(loc && "module" in loc ? loc.module : undefined);
            if (fi !== undefined) res.file = fi;
            const ef = tables.enclosingFunction(loc);
            if (ef !== undefined) res.function = ef;
        }
    } else if (t instanceof NativeObjectToken) {
        res.name = t.name;
        const fi = tables.fileIndexOf(t.moduleInfo);
        if (fi !== undefined) res.file = fi;
    } else if (t instanceof PackageObjectToken) {
        res.objectKind = t.kind;
        res.package = t.packageInfo.toString();
    } else if (t instanceof AccessPathToken) {
        res.accessPath = t.ap.toString();
        res.accessPathKind = t.ap.constructor.name;
    }
    return res;
}

function serializeVariable(
    v: ConstraintVar,
    tables: IndexTables,
    tokenIndexOf: (t: Token) => number,
): DataFlowVariable {
    const res: DataFlowVariable = {kind: variableKind(v), repr: v.toString()};

    /** Attach loc/file/function from an AST node. */
    const fromNode = (node: Node) => {
        const loc = node.loc as Location | null;
        const l = tables.locOf(loc);
        if (l !== undefined) res.loc = l;
        const fi = tables.fileIndexOf(loc && "module" in loc ? loc.module : undefined);
        if (fi !== undefined) res.file = fi;
        const ef = tables.enclosingFunction(loc);
        if (ef !== undefined) res.function = ef;
        res.nodeType = node.type;
        if (node.type === "Identifier")
            res.name = node.name;
    };

    if (v instanceof NodeVar)
        fromNode(v.node);
    else if (v instanceof IntermediateVar) {
        fromNode(v.node);
        res.label = v.label;
    } else if (v instanceof FunctionReturnVar || v instanceof ThisVar || v instanceof ArgumentsVar) {
        // ArgumentsVar may belong to a module rather than a function
        // (module-level `arguments`), in which case there is no function index.
        const owner = v.fun;
        const loc = owner.loc as Location | null;
        const l = tables.locOf(loc);
        if (l !== undefined) res.loc = l;
        if (owner instanceof ModuleInfo) {
            const fi = tables.fileIndexOf(owner);
            if (fi !== undefined) res.file = fi;
        } else {
            const fi = tables.fileIndexOf(loc && "module" in loc ? loc.module : undefined);
            if (fi !== undefined) res.file = fi;
            // The function this variable belongs to (not merely encloses it).
            const fn = tables.functionIndexOfNode(owner);
            if (fn !== undefined)
                res.function = fn;
            else {
                const ef = tables.enclosingFunction(loc);
                if (ef !== undefined) res.function = ef;
            }
        }
    } else if (v instanceof ObjectPropertyVar) {
        res.prop = v.prop;
        if (v.accessor === "get" || v.accessor === "set")
            res.accessor = v.accessor;
        res.base = tokenIndexOf(v.obj);
    } else if (v instanceof ReadResultVar) {
        res.prop = v.prop;
        res.base = tokenIndexOf(v.t);
    } else if (v instanceof AncestorsVar)
        res.base = tokenIndexOf(v.t);

    return res;
}

/**
 * Builds the data-flow graph object from a fragment state.
 *
 * `entries` is the list of entry files, used only for provenance in the output.
 * The returned object is a plain JSON-serializable structure; callers stream it
 * to disk with writeStreamedStringify rather than building one huge string.
 */
export function serializeDataFlow(f: FragmentState, entries: Array<string> = []): DataFlowGraph {
    const tables = new IndexTables(f);

    // ---- tokens ----------------------------------------------------------
    // Assigned lazily and in encounter order so the table contains exactly the
    // tokens actually referenced by the exported relations.
    const tokenIndices = new Map<Token, number>();
    const tokens: Array<DataFlowToken> = [];
    const tokenIndexOf = (t: Token): number => {
        let i = tokenIndices.get(t);
        if (i === undefined) {
            i = tokens.length;
            tokenIndices.set(t, i);
            tokens.push(serializeToken(t, tables));
        }
        return i;
    };

    // ---- variables -------------------------------------------------------
    const varIndices = new Map<ConstraintVar, number>();
    const variables: Array<DataFlowVariable> = [];
    const varIndexOf = (v: ConstraintVar): number => {
        let i = varIndices.get(v);
        if (i === undefined) {
            i = variables.length;
            varIndices.set(v, i);
            // Push a placeholder first: serializeVariable may allocate token
            // indices, which must not disturb this variable's own index.
            variables.push(undefined as unknown as DataFlowVariable);
            variables[i] = serializeVariable(v, tables, tokenIndexOf);
        }
        return i;
    };

    // ---- v1 ⊆ v2 ---------------------------------------------------------
    const subset: Array<[number, number]> = [];
    for (const [src, dsts] of f.subsetEdges) {
        const s = varIndexOf(src);
        for (const dst of dsts)
            subset.push([s, varIndexOf(dst)]);
    }

    // ---- t ∈ v -----------------------------------------------------------
    const pointsTo: Array<[number, Array<number>]> = [];
    for (const [v, ts] of f.getAllVarsAndTokens()) {
        const ids: Array<number> = [];
        for (const t of ts)
            ids.push(tokenIndexOf(t));
        if (ids.length > 0)
            pointsTo.push([varIndexOf(v), ids]);
    }

    // ---- merged variables ------------------------------------------------
    const redirections: Array<[number, number]> = [];
    for (const v of f.redirections.keys())
        redirections.push([varIndexOf(v), varIndexOf(f.getRepresentative(v))]);

    const res: DataFlowGraph = {
        version: DATAFLOW_JSON_VERSION,
        time: new Date().toUTCString(),
        // Absolute and symlink-free (resolveBaseDir). `files`/`entries` stay
        // relative to it so the artifact remains relocatable.
        basedir: options.basedir,
        entries: entries.map(file => relative(options.basedir, resolve(options.basedir, file))),
        files: tables.files,
        functions: tables.functions,
        variables,
        tokens,
        subset,
        pointsTo,
        redirections,
    };
    // Scope/approximation provenance, mirroring the call graph JSON. Recorded
    // so a consumer can tell a narrowed run from a complete one — "no edge"
    // means very different things under --ignore-dependencies.
    if (options.ignoreDependencies)
        res.ignoreDependencies = true;
    if (options.includePackages)
        res.includePackages = options.includePackages;
    if (options.excludePackages)
        res.excludePackages = options.excludePackages;
    if (options.approx)
        res.approx = true;
    return res;
}

/**
 * Builds the data-flow graph and writes it to `path`.
 *
 * Must be called while the solver's fragment state is still alive, i.e. in the
 * same place as the other artifact writers in main.ts. In-process callers
 * (fused mode) can call this directly with the same FragmentState to obtain a
 * byte-identical artifact.
 */
export function saveDataFlow(f: FragmentState, path: string, entries: Array<string> = []): void {
    const g = serializeDataFlow(f, entries);
    const fd = openSync(path, "w");
    try {
        // Streamed like the other JSON artifacts, so the whole document is
        // never held as one string, but with the chunks batched: this graph
        // runs to tens of megabytes and stringify2stream emits very small
        // pieces, so writing each one directly costs a syscall per piece
        // (measured: 16.9s of a 17.7s export on a 1384-file app, versus 0.8s
        // to build the graph itself).
        let buf = "";
        stringify(g, (chunk: string | undefined) => {
            if (chunk === undefined)
                return;
            buf += chunk;
            if (buf.length >= WRITE_BUFFER_CHARS) {
                writeSync(fd, buf);
                buf = "";
            }
        });
        if (buf.length > 0)
            writeSync(fd, buf);
    } finally {
        closeSync(fd);
    }
    logger.info(`Data-flow graph written to ${path} (${g.variables.length} variables, ${g.tokens.length} tokens, ${g.subset.length} subset edges)`);
}
