"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.DATAFLOW_JSON_VERSION = void 0;
exports.serializeDataFlow = serializeDataFlow;
exports.saveDataFlow = saveDataFlow;
const fs_1 = require("fs");
const tokens_1 = require("../analysis/tokens");
const constraintvars_1 = require("../analysis/constraintvars");
const infos_1 = require("../analysis/infos");
const stringify2stream_1 = __importDefault(require("stringify2stream"));
const logger_1 = __importDefault(require("../misc/logger"));
const options_1 = require("../options");
const path_1 = require("path");
const WRITE_BUFFER_CHARS = 4 << 20;
exports.DATAFLOW_JSON_VERSION = 2;
class IndexTables {
    files = [];
    fileIndices = new Map();
    functions = {};
    functionIndices = new Map();
    byModule = new Map();
    infoByNode;
    constructor(f) {
        const a = f.a;
        this.infoByNode = a.functionInfos;
        for (const m of a.moduleInfos.values())
            if (m.loc) {
                this.fileIndices.set(m, this.files.length);
                this.files.push((0, path_1.relative)(options_1.options.basedir, m.getPath()));
            }
        for (const fun of [...a.functionInfos.values(), ...a.moduleInfos.values()])
            if (fun instanceof infos_1.FunctionInfo || fun.loc) {
                const m = fun instanceof infos_1.ModuleInfo ? fun : fun.moduleInfo;
                const fileIndex = this.fileIndices.get(m);
                if (fileIndex === undefined)
                    continue;
                const index = this.functionIndices.size;
                this.functionIndices.set(fun, index);
                this.functions[index] = makeLocStr(fileIndex, fun.loc);
                if (fun instanceof infos_1.FunctionInfo) {
                    let fs = this.byModule.get(m);
                    if (!fs)
                        this.byModule.set(m, fs = []);
                    fs.push(fun);
                }
            }
        for (const fs of this.byModule.values())
            fs.sort((x, y) => cmpPos(x.loc.start, y.loc.start));
    }
    fileIndexOf(m) {
        return m ? this.fileIndices.get(m) : undefined;
    }
    functionIndexOfNode(fun) {
        if (!fun)
            return undefined;
        const info = this.infoByNode.get(fun);
        return info === undefined ? undefined : this.functionIndices.get(info);
    }
    locOf(loc) {
        const m = loc && "module" in loc ? loc.module : undefined;
        const fileIndex = this.fileIndexOf(m);
        return fileIndex === undefined ? undefined : makeLocStr(fileIndex, loc);
    }
    enclosingFunction(loc) {
        const m = loc && "module" in loc ? loc.module : undefined;
        if (!m || !loc)
            return undefined;
        const fs = this.byModule.get(m);
        if (!fs)
            return undefined;
        let lo = 0, hi = fs.length - 1, cand = -1;
        while (lo <= hi) {
            const mid = (lo + hi) >> 1;
            if (cmpPos(fs[mid].loc.start, loc.start) <= 0) {
                cand = mid;
                lo = mid + 1;
            }
            else
                hi = mid - 1;
        }
        for (let i = cand; i >= 0; i--)
            if (cmpPos(fs[i].loc.end, loc.end) >= 0)
                return this.functionIndices.get(fs[i]);
        return undefined;
    }
}
function cmpPos(a, b) {
    return a.line !== b.line ? a.line - b.line : a.column - b.column;
}
function makeLocStr(fileIndex, loc) {
    return `${fileIndex}:${loc ? `${loc.start.line}:${loc.start.column + 1}:${loc.end.line}:${loc.end.column + 1}` : "?:?:?:?"}`;
}
function variableKind(v) {
    if (v instanceof constraintvars_1.NodeVar)
        return "NodeVar";
    if (v instanceof constraintvars_1.ObjectPropertyVar)
        return "ObjectPropertyVar";
    if (v instanceof constraintvars_1.FunctionReturnVar)
        return "FunctionReturnVar";
    if (v instanceof constraintvars_1.ThisVar)
        return "ThisVar";
    if (v instanceof constraintvars_1.ArgumentsVar)
        return "ArgumentsVar";
    if (v instanceof constraintvars_1.IntermediateVar)
        return "IntermediateVar";
    if (v instanceof constraintvars_1.AncestorsVar)
        return "AncestorsVar";
    if (v instanceof constraintvars_1.ReadResultVar)
        return "ReadResultVar";
    return v.constructor.name;
}
function tokenKind(t) {
    if (t instanceof tokens_1.FunctionToken)
        return "FunctionToken";
    if (t instanceof tokens_1.AllocationSiteToken)
        return "AllocationSiteToken";
    if (t instanceof tokens_1.NativeObjectToken)
        return "NativeObjectToken";
    if (t instanceof tokens_1.PackageObjectToken)
        return "PackageObjectToken";
    if (t instanceof tokens_1.AccessPathToken)
        return "AccessPathToken";
    return t.constructor.name;
}
function serializeToken(t, tables) {
    const res = { kind: tokenKind(t), repr: t.toString() };
    if (t instanceof tokens_1.FunctionToken) {
        const loc = t.fun.loc;
        const l = tables.locOf(loc);
        if (l !== undefined)
            res.loc = l;
        const m = loc && "module" in loc ? loc.module : undefined;
        const fi = tables.fileIndexOf(m);
        if (fi !== undefined)
            res.file = fi;
        const fn = tables.functionIndexOfNode(t.fun);
        if (fn !== undefined)
            res.function = fn;
    }
    else if (t instanceof tokens_1.AllocationSiteToken) {
        res.objectKind = t.kind;
        const site = t.allocSite;
        if (site instanceof infos_1.ModuleInfo) {
            const fi = tables.fileIndexOf(site);
            if (fi !== undefined) {
                res.file = fi;
                const l = tables.locOf(site.loc);
                if (l !== undefined)
                    res.loc = l;
            }
        }
        else {
            const loc = site.loc;
            const l = tables.locOf(loc);
            if (l !== undefined)
                res.loc = l;
            const fi = tables.fileIndexOf(loc && "module" in loc ? loc.module : undefined);
            if (fi !== undefined)
                res.file = fi;
            const ef = tables.enclosingFunction(loc);
            if (ef !== undefined)
                res.function = ef;
        }
    }
    else if (t instanceof tokens_1.NativeObjectToken) {
        res.name = t.name;
        const fi = tables.fileIndexOf(t.moduleInfo);
        if (fi !== undefined)
            res.file = fi;
    }
    else if (t instanceof tokens_1.PackageObjectToken) {
        res.objectKind = t.kind;
        res.package = t.packageInfo.toString();
    }
    else if (t instanceof tokens_1.AccessPathToken) {
        res.accessPath = t.ap.toString();
        res.accessPathKind = t.ap.constructor.name;
    }
    return res;
}
function serializeVariable(v, tables, tokenIndexOf) {
    const res = { kind: variableKind(v), repr: v.toString() };
    const fromNode = (node) => {
        const loc = node.loc;
        const l = tables.locOf(loc);
        if (l !== undefined)
            res.loc = l;
        const fi = tables.fileIndexOf(loc && "module" in loc ? loc.module : undefined);
        if (fi !== undefined)
            res.file = fi;
        const ef = tables.enclosingFunction(loc);
        if (ef !== undefined)
            res.function = ef;
        res.nodeType = node.type;
        if (node.type === "Identifier")
            res.name = node.name;
    };
    if (v instanceof constraintvars_1.NodeVar)
        fromNode(v.node);
    else if (v instanceof constraintvars_1.IntermediateVar) {
        fromNode(v.node);
        res.label = v.label;
    }
    else if (v instanceof constraintvars_1.FunctionReturnVar || v instanceof constraintvars_1.ThisVar || v instanceof constraintvars_1.ArgumentsVar) {
        const owner = v.fun;
        const loc = owner.loc;
        const l = tables.locOf(loc);
        if (l !== undefined)
            res.loc = l;
        if (owner instanceof infos_1.ModuleInfo) {
            const fi = tables.fileIndexOf(owner);
            if (fi !== undefined)
                res.file = fi;
        }
        else {
            const fi = tables.fileIndexOf(loc && "module" in loc ? loc.module : undefined);
            if (fi !== undefined)
                res.file = fi;
            const fn = tables.functionIndexOfNode(owner);
            if (fn !== undefined)
                res.function = fn;
            else {
                const ef = tables.enclosingFunction(loc);
                if (ef !== undefined)
                    res.function = ef;
            }
        }
    }
    else if (v instanceof constraintvars_1.ObjectPropertyVar) {
        res.prop = v.prop;
        if (v.accessor === "get" || v.accessor === "set")
            res.accessor = v.accessor;
        res.base = tokenIndexOf(v.obj);
    }
    else if (v instanceof constraintvars_1.ReadResultVar) {
        res.prop = v.prop;
        res.base = tokenIndexOf(v.t);
    }
    else if (v instanceof constraintvars_1.AncestorsVar)
        res.base = tokenIndexOf(v.t);
    return res;
}
function serializeDataFlow(f, entries = []) {
    const tables = new IndexTables(f);
    const tokenIndices = new Map();
    const tokens = [];
    const tokenIndexOf = (t) => {
        let i = tokenIndices.get(t);
        if (i === undefined) {
            i = tokens.length;
            tokenIndices.set(t, i);
            tokens.push(serializeToken(t, tables));
        }
        return i;
    };
    const varIndices = new Map();
    const variables = [];
    const varIndexOf = (v) => {
        let i = varIndices.get(v);
        if (i === undefined) {
            i = variables.length;
            varIndices.set(v, i);
            variables.push(undefined);
            variables[i] = serializeVariable(v, tables, tokenIndexOf);
        }
        return i;
    };
    const subset = [];
    for (const [src, dsts] of f.subsetEdges) {
        const s = varIndexOf(src);
        for (const dst of dsts)
            subset.push([s, varIndexOf(dst)]);
    }
    const pointsTo = [];
    for (const [v, ts] of f.getAllVarsAndTokens()) {
        const ids = [];
        for (const t of ts)
            ids.push(tokenIndexOf(t));
        if (ids.length > 0)
            pointsTo.push([varIndexOf(v), ids]);
    }
    const redirections = [];
    for (const v of f.redirections.keys())
        redirections.push([varIndexOf(v), varIndexOf(f.getRepresentative(v))]);
    const res = {
        version: exports.DATAFLOW_JSON_VERSION,
        time: new Date().toUTCString(),
        basedir: options_1.options.basedir,
        entries: entries.map(file => (0, path_1.relative)(options_1.options.basedir, (0, path_1.resolve)(options_1.options.basedir, file))),
        files: tables.files,
        functions: tables.functions,
        variables,
        tokens,
        subset,
        pointsTo,
        redirections,
    };
    if (options_1.options.ignoreDependencies)
        res.ignoreDependencies = true;
    if (options_1.options.includePackages)
        res.includePackages = options_1.options.includePackages;
    if (options_1.options.excludePackages)
        res.excludePackages = options_1.options.excludePackages;
    if (options_1.options.approx)
        res.approx = true;
    return res;
}
function saveDataFlow(f, path, entries = []) {
    const g = serializeDataFlow(f, entries);
    const fd = (0, fs_1.openSync)(path, "w");
    try {
        let buf = "";
        (0, stringify2stream_1.default)(g, (chunk) => {
            if (chunk === undefined)
                return;
            buf += chunk;
            if (buf.length >= WRITE_BUFFER_CHARS) {
                (0, fs_1.writeSync)(fd, buf);
                buf = "";
            }
        });
        if (buf.length > 0)
            (0, fs_1.writeSync)(fd, buf);
    }
    finally {
        (0, fs_1.closeSync)(fd);
    }
    logger_1.default.info(`Data-flow graph written to ${path} (${g.variables.length} variables, ${g.tokens.length} tokens, ${g.subset.length} subset edges)`);
}
//# sourceMappingURL=dataflowfile.js.map