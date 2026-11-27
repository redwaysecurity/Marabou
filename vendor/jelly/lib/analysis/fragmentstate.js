"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.FragmentState = void 0;
const constraintvars_1 = require("./constraintvars");
const tokens_1 = require("./tokens");
const infos_1 = require("./infos");
const types_1 = require("@babel/types");
const assert_1 = __importDefault(require("assert"));
const util_1 = require("../misc/util");
const options_1 = require("../options");
const logger_1 = __importDefault(require("../misc/logger"));
const constraintvarproducer_1 = require("./constraintvarproducer");
const asthelpers_1 = require("../misc/asthelpers");
const files_1 = require("../misc/files");
const arraymap_1 = require("../misc/arraymap");
class FragmentState {
    a;
    varProducer;
    tokens;
    vars = new Set;
    redirections = new Map;
    numberOfTokens = 0;
    numberOfSubsetEdges = 0;
    subsetEdges;
    reverseSubsetEdges;
    arrayEntries;
    objectProperties;
    tokenListeners;
    tokenListeners2;
    listenersProcessed = new Map;
    externalCallbacksProcessed = new Set;
    arrayEntriesListeners;
    objectPropertiesListeners;
    postponedListenerCalls = [];
    postponedListenerCalls2 = [];
    nodesWithNewEdges = new Set;
    prevNumEdges = 0;
    requireGraph = new Map;
    functionToFunction = new Map;
    callToFunction = new Map;
    callToFunctionOrModule = new Map;
    callToContainingFunction = new Map;
    callToCalleeVars = new Map;
    callToModule = new Map;
    numberOfFunctionToFunctionEdges = 0;
    numberOfCallToFunctionEdges = 0;
    functionsWithArguments = new Set;
    artificialFunctions = [];
    callLocations = new Set;
    nativeCallLocations = new Set;
    externalCallLocations = new Set;
    callsWithUnusedResult = new Set;
    callsWithResultMaybeUsedAsPromise = new Set;
    functionParameters = new Map;
    invokedExpressions = new Set;
    maybeEscaping = new Set;
    maybeEscapingToExternal = new Map;
    unhandledDynamicPropertyWrites = new Map;
    unhandledDynamicPropertyReads = new Set;
    errors = new Map;
    warnings = new Map;
    warningsUnsupported = new Map;
    moduleAccessPaths = new Map;
    propertyReadAccessPaths = new Map;
    propertyWriteAccessPaths = new Map;
    callResultAccessPaths = new Map;
    componentAccessPaths = new Map;
    importDeclRefs = new Map;
    propertyReads = [];
    maybeEmptyPropertyReads = [];
    dynamicPropertyWrites = new Set;
    maybeEmptyMethodCalls = new Map;
    functionTokens = new Set;
    processedReadResultVars = new Set;
    constructor(s) {
        this.a = s.globalState;
        this.varProducer = new constraintvarproducer_1.ConstraintVarProducer(s, s.globalState);
        this.tokens = new arraymap_1.ArrayMap(this.a.vars);
        this.subsetEdges = new arraymap_1.ArrayMapSet(this.a.vars);
        this.reverseSubsetEdges = new arraymap_1.ArrayMapSet(this.a.vars);
        this.tokenListeners = new arraymap_1.ArrayMapMap(this.a.vars);
        this.tokenListeners2 = new arraymap_1.ArrayMapMap(this.a.vars);
        this.arrayEntries = new arraymap_1.ArrayMapSet(this.a.tokens);
        this.objectProperties = new arraymap_1.ArrayMapSet(this.a.tokens);
        this.arrayEntriesListeners = new arraymap_1.ArrayMapMap(this.a.tokens);
        this.objectPropertiesListeners = new arraymap_1.ArrayMapMap(this.a.tokens);
    }
    registerCallEdge(call, from, to, { native, accessor, external } = {}) {
        if ((!accessor || options_1.options.callgraphImplicit) &&
            (!native || options_1.options.callgraphNative) &&
            (!external || options_1.options.callgraphExternal)) {
            const fs = (0, util_1.mapGetSet)(this.functionToFunction, from);
            if (!fs.has(to))
                this.numberOfFunctionToFunctionEdges++;
            fs.add(to);
            const cs = (0, util_1.mapGetSet)(this.callToFunction, call);
            if (!cs.has(to)) {
                this.numberOfCallToFunctionEdges++;
                if (logger_1.default.isVerboseEnabled())
                    logger_1.default.verbose(`Adding call edge from call ${(0, util_1.locationToStringWithFileAndEnd)(call.loc)}, function ${from} -> ${to}`);
            }
            cs.add(to);
        }
        (0, util_1.mapGetSet)(this.callToFunctionOrModule, call).add(to);
        this.callToContainingFunction.set(call, from);
    }
    registerCall(n, enclosing, calleeVar, { native, external, accessor } = {}) {
        if (accessor && !options_1.options.callgraphImplicit)
            return;
        if (!this.callLocations.has(n) ||
            (native && !this.nativeCallLocations.has(n)) ||
            (external && !this.externalCallLocations.has(n))) {
            if (logger_1.default.isDebugEnabled())
                logger_1.default.debug(`Adding ${native ? "native " : external ? "external " : accessor ? "accessor " : ""}call ${(0, util_1.locationToStringWithFileAndEnd)(n.loc)}`);
            this.callLocations.add(n);
            if (native)
                this.nativeCallLocations.add(n);
            else if (external)
                this.externalCallLocations.add(n);
        }
        this.callToContainingFunction.set(n, enclosing);
        if (calleeVar)
            (0, util_1.mapGetSet)(this.callToCalleeVars, n).add(calleeVar);
    }
    registerMethodCall(node, baseVar, prop, calleeVar, argVars, caller) {
        if (baseVar && prop !== undefined && calleeVar && options_1.options.patchMethodCalls)
            this.maybeEmptyMethodCalls.set(node, { baseVar, prop, calleeVar, argVars, caller });
    }
    registerRequireCall(node, from, m) {
        if (options_1.options.callgraphRequire) {
            (0, util_1.mapGetSet)(this.callToModule, node).add(m);
            this.callLocations.add(node);
        }
        (0, util_1.mapGetSet)(this.callToFunctionOrModule, node).add(m);
        this.callToContainingFunction.set(node, from);
    }
    registerRequireEdge(from, to) {
        (0, util_1.mapGetSet)(this.requireGraph, from).add(to);
    }
    registerCallWithUnusedResult(n) {
        this.callsWithUnusedResult.add(n);
    }
    registerCallWithResultMaybeUsedAsPromise(n) {
        this.callsWithResultMaybeUsedAsPromise.add(n);
    }
    registerFunctionParameter(v, fun) {
        (0, util_1.mapGetSet)(this.functionParameters, fun).add(v);
    }
    registerEscaping(v) {
        if (v)
            this.maybeEscaping.add(v);
    }
    registerEscapingToExternal(v, n, encl) {
        if (v && options_1.options.externalMatches) {
            if (logger_1.default.isDebugEnabled())
                logger_1.default.debug(`Values of ${v} escape to non-analyzed code at ${(0, util_1.locationToStringWithFileAndEnd)(n.loc)}`);
            (0, util_1.mapGetMap)(this.maybeEscapingToExternal, v).set(n, encl);
        }
    }
    registerInvokedExpression(n) {
        this.invokedExpressions.add(n);
    }
    registerArtificialFunction(m, sl) {
        if (sl)
            this.artificialFunctions.push([m, sl]);
    }
    registerUnhandledDynamicPropertyWrite(node, src, source) {
        this.unhandledDynamicPropertyWrites.set(node, { src, source });
    }
    registerUnhandledDynamicPropertyRead(node) {
        this.unhandledDynamicPropertyReads.add(node);
    }
    registerPropertyRead(typ, result, base, pck, prop, node, encl) {
        if (typ === "read" && result && base && pck)
            this.maybeEmptyPropertyReads.push({ typ, result, base, pck, prop });
        else if (typ === "call" && base && prop)
            this.maybeEmptyPropertyReads.push({ typ, base, prop });
        if (base && prop)
            this.propertyReads.push({ base, prop, node, encl });
    }
    registerDynamicPropertyWrite(base) {
        if (base)
            this.dynamicPropertyWrites.add(base);
    }
    makeMsg(msg, node) {
        return `${msg}${node ? ` at ${(0, util_1.locationToStringWithFile)(node.loc)}` : ""}`;
    }
    error(msg, node) {
        if ((0, util_1.addMapHybridSet)(node, msg, this.errors))
            logger_1.default.error(`Error: ${this.makeMsg(msg, node)}`);
    }
    warn(msg, node) {
        if ((0, util_1.addMapHybridSet)(node, msg, this.warnings))
            logger_1.default.warn(`Warning: ${this.makeMsg(msg, node)}`);
    }
    warnUnsupported(node, msg = node.type) {
        if ((0, util_1.addMapHybridSet)(node, msg, this.warningsUnsupported) && options_1.options.warningsUnsupported)
            logger_1.default.warn(`Warning: ${this.makeMsg(msg, node)}`);
    }
    reportUnhandledDynamicPropertyWrites() {
        for (const [node, { src, source }] of this.unhandledDynamicPropertyWrites.entries()) {
            const ts = this.getTokens(this.getRepresentative(src));
            let funs = 0, others = 0;
            for (const t of ts)
                if (t instanceof tokens_1.FunctionToken)
                    funs++;
                else if (!(t instanceof tokens_1.AccessPathToken))
                    others++;
            if (funs > 0 || others > 0) {
                this.warnUnsupported(node, `Dynamic property write (${funs} function${funs === 1 ? "" : "s"}, ${others} other object${others === 1 ? "" : "s"})`);
                if (logger_1.default.isVerboseEnabled() && source !== undefined) {
                    logger_1.default.warn(source);
                    for (const t of ts)
                        logger_1.default.warn(`  ${t}`);
                }
            }
        }
    }
    reportUnhandledDynamicPropertyReads() {
        for (const node of this.unhandledDynamicPropertyReads)
            this.warnUnsupported(node, "Dynamic property read");
    }
    registerArguments(path) {
        const f = (0, asthelpers_1.getEnclosingNonArrowFunction)(path);
        if (f) {
            this.functionsWithArguments.add(f);
            if (logger_1.default.isDebugEnabled())
                logger_1.default.debug(`Function uses 'arguments': ${(0, util_1.locationToStringWithFile)(f.loc)}`);
        }
        return f;
    }
    getRepresentative(v) {
        let w = v;
        const ws = [];
        while (true) {
            const w2 = this.redirections.get(w);
            if (!w2)
                break;
            (0, assert_1.default)(ws.length < 100);
            ws.push(w);
            w = w2;
        }
        for (let i = 0; i + 1 < ws.length; i++) {
            (0, assert_1.default)(ws[i] !== w);
            this.redirections.set(ws[i], w);
        }
        return w;
    }
    isRepresentative(v) {
        return !this.redirections.has(v);
    }
    getTokens(v) {
        if (v) {
            const ts = this.tokens.get(v);
            if (ts) {
                if (ts instanceof tokens_1.Token)
                    return [ts];
                return ts;
            }
        }
        return [];
    }
    static emptyTokensSize = [0, []];
    getTokensSize(v) {
        if (v) {
            const ts = this.tokens.get(v);
            if (ts) {
                if (ts instanceof tokens_1.Token)
                    return [1, [ts]];
                return [ts.size, ts];
            }
        }
        return FragmentState.emptyTokensSize;
    }
    *getAllVarsAndTokens() {
        for (const [v, ts] of this.tokens)
            if (ts instanceof tokens_1.Token)
                yield [v, [ts], 1];
            else
                yield [v, ts, ts.size];
    }
    static emptySizeAndHas = [0, (_t) => false];
    getSizeAndHas(v) {
        if (v) {
            const ts = this.tokens.get(v);
            if (ts) {
                if (ts instanceof tokens_1.Token)
                    return [1, (t) => ts === t];
                return [ts.size, (t) => ts.has(t)];
            }
        }
        return FragmentState.emptySizeAndHas;
    }
    isEmpty(v) {
        return !this.tokens.has(v);
    }
    getNumberOfVarsWithTokens() {
        return this.tokens.size;
    }
    getLargestTokenSetSize() {
        let c = 0;
        for (const v of this.tokens.values()) {
            const s = v instanceof tokens_1.Token ? 1 : v.size;
            if (s > c)
                c = s;
        }
        return c;
    }
    getLargestSubsetEdgeOutDegree() {
        let c = 0;
        for (const vs of this.subsetEdges.values())
            if (vs.size > c)
                c = vs.size;
        return c;
    }
    deleteVar(v) {
        this.tokens.delete(v);
    }
    hasToken(v, t) {
        const ts = this.tokens.get(v);
        if (!ts)
            return false;
        else if (ts instanceof tokens_1.Token)
            return ts === t;
        else
            return ts.has(t);
    }
    addToken(t, v) {
        if (v instanceof constraintvars_1.AncestorsVar && v.t === t)
            return false;
        const ts = this.tokens.get(v);
        if (!ts)
            this.tokens.set(v, t);
        else if (ts instanceof tokens_1.Token) {
            if (ts === t)
                return false;
            this.tokens.set(v, new Set([ts, t]));
        }
        else {
            if (ts.has(t))
                return false;
            ts.add(t);
        }
        this.numberOfTokens++;
        return true;
    }
    addTokens(ts, v) {
        const added = [];
        let vs = this.tokens.get(v);
        for (const t of ts) {
            let add = false;
            if (!vs) {
                vs = t;
                this.tokens.set(v, vs);
                add = true;
            }
            else if (vs instanceof tokens_1.Token) {
                if (vs !== t) {
                    vs = new Set([vs, t]);
                    this.tokens.set(v, vs);
                    add = true;
                }
            }
            else if (!vs.has(t)) {
                vs.add(t);
                add = true;
            }
            if (add)
                added.push(t);
        }
        this.numberOfTokens += added.length;
        return added;
    }
    loadModule(mode, str, path, moduleInfo) {
        let m;
        let filepath;
        try {
            filepath = (0, files_1.resolveModule)(mode, str, moduleInfo.getPath(), this.a);
            if (filepath !== undefined && !filepath.startsWith(options_1.options.basedir)) {
                this.warn(`Skipping module '${str}' at ${filepath} outside basedir`, path.node);
                filepath = undefined;
            }
        }
        catch (e) {
            if (options_1.options.ignoreUnresolved || options_1.options.ignoreDependencies ||
                ((0, files_1.isAbsoluteModuleName)(str) && (options_1.options.includePackages && !options_1.options.includePackages.includes((0, files_1.packageNameOfSpecifier)(str)) || options_1.options.excludePackages?.includes((0, files_1.packageNameOfSpecifier)(str))))) {
                if (logger_1.default.isVerboseEnabled())
                    logger_1.default.verbose(`Ignoring unresolved module '${str}' at ${(0, util_1.locationToStringWithFile)(path.node.loc)}`);
            }
            else if ((0, asthelpers_1.isInTryBlockOrBranch)(path))
                this.warn(`Unable to resolve conditionally loaded module '${str}' (${e.message})`, path.node);
            else if (path.isCallExpression() && !((0, types_1.isIdentifier)(path.node.callee) && path.node.callee.name === "require"))
                this.warn(`Unable to resolve module '${str}' at indirect require call (${e.message})`, path.node);
            else
                this.error(`Unable to resolve module '${str}' (${e.message})`, path.node);
        }
        if (filepath)
            m = this.a.reachedFile(filepath, false, moduleInfo, (0, files_1.isLocalRequire)(str));
        else if ((0, files_1.isAbsoluteModuleName)(str))
            m = (0, util_1.getOrSet)(this.a.dummyModuleInfos, str, () => new infos_1.DummyModuleInfo(str));
        return m;
    }
}
exports.FragmentState = FragmentState;
//# sourceMappingURL=fragmentstate.js.map