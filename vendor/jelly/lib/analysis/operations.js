"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.Operations = void 0;
exports.isGlobalNative = isGlobalNative;
const types_1 = require("@babel/types");
const asthelpers_1 = require("../misc/asthelpers");
const tokens_1 = require("./tokens");
const constraintvars_1 = require("./constraintvars");
const accesspaths_1 = require("./accesspaths");
const infos_1 = require("./infos");
const logger_1 = __importDefault(require("../misc/logger"));
const options_1 = require("../options");
const resolutionmap_1 = require("../misc/resolutionmap");
const fs_1 = require("fs");
const path_1 = require("path");
const util_1 = require("../misc/util");
const assert_1 = __importDefault(require("assert"));
const ecmascript_1 = require("../natives/ecmascript");
const listeners_1 = require("./listeners");
const micromatch_1 = __importDefault(require("micromatch"));
const nativehelpers_1 = require("../natives/nativehelpers");
const module_1 = __importDefault(require("module"));
class Operations {
    moduleInfo;
    solver;
    moduleSpecialNatives;
    globalSpecialNatives;
    a;
    packageObjectToken;
    exportsObjectToken;
    constructor(moduleInfo, solver, moduleSpecialNatives) {
        this.moduleInfo = moduleInfo;
        this.solver = solver;
        this.moduleSpecialNatives = moduleSpecialNatives;
        this.globalSpecialNatives = this.solver.globalState.globalSpecialNatives;
        this.a = this.solver.globalState;
        this.packageObjectToken = this.a.canonicalizeToken(new tokens_1.PackageObjectToken(this.moduleInfo.packageInfo));
        this.exportsObjectToken = this.a.canonicalizeToken(new tokens_1.NativeObjectToken("exports", this.moduleInfo));
        this.a.patching?.registerAllocationSite(this.exportsObjectToken);
    }
    expVar(exp, path) {
        const { v, unbound } = this.solver.varProducer.expVar2(exp, path);
        if (unbound && !this.a.globalSpecialNatives[exp.name]) {
            this.solver.addAccessPath(accesspaths_1.UnknownAccessPath.instance, v);
        }
        return v;
    }
    mappedModules(key) {
        const map = (0, resolutionmap_1.getResolutionMap)();
        if (!map)
            return [];
        const file = this.moduleInfo.getPath();
        let targets;
        if ("spec" in key)
            targets = map.imports?.[file]?.[key.spec];
        else {
            const start = key.site.loc?.start;
            targets = start ? map.sites?.[file]?.[`${start.line}:${start.column}`] : undefined;
        }
        if (!targets)
            return [];
        const res = [];
        for (const t of targets) {
            if (!t.startsWith(options_1.options.basedir) || t.endsWith(".d.ts") ||
                ![".js", ".jsx", ".es", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"].includes((0, path_1.extname)(t)) || !(0, fs_1.existsSync)(t))
                continue;
            const m = this.a.reachedFile(t, false, this.moduleInfo, false);
            if (!res.includes(m))
                res.push(m);
        }
        return res;
    }
    loadMapped(key, resultVar, path, except) {
        const f = this.solver.fragmentState;
        const reexport = (0, types_1.isExportDeclaration)(path.node);
        for (const m of this.mappedModules(key)) {
            if (m === except)
                continue;
            if (m.isIncluded) {
                const fp = (0, asthelpers_1.getEnclosingFunction)(path)?.node;
                const from = fp ? this.a.functionInfos.get(fp) : this.moduleInfo;
                f.registerRequireEdge(from, m);
                if (!reexport)
                    this.solver.addSubsetConstraint(this.solver.varProducer.objPropVar(this.a.canonicalizeToken(new tokens_1.NativeObjectToken("module", m)), "exports"), resultVar);
            }
            else
                this.solver.addAccessPath(accesspaths_1.IgnoredAccessPath.instance, resultVar, path.node, this.a.getEnclosingFunctionOrModule(path));
            f.registerRequireCall(path.node, this.a.getEnclosingFunctionOrModule(path), m);
        }
    }
    getRequireHints(pars) {
        return this.a.patching?.getRequireHints(pars.node.loc.module?.toString(), (0, util_1.locationToString)(pars.node.loc, false, true));
    }
    callComponent(path) {
        const componentVar = this.expVar(path.node.openingElement.name, path);
        if (componentVar) {
            const caller = this.a.getEnclosingFunctionOrModule(path);
            const f = this.solver.fragmentState;
            f.registerCall(path.node, caller, componentVar);
            this.solver.addForAllTokensConstraint(componentVar, listeners_1.TokenListener.JSX_ELEMENT, path.node, (t) => {
                if (t instanceof tokens_1.AccessPathToken)
                    this.solver.addAccessPath(new accesspaths_1.ComponentAccessPath(componentVar), this.solver.varProducer.nodeVar(path.node), path.node, caller, t.ap);
                else if (t instanceof tokens_1.FunctionToken) {
                    const f = this.solver.fragmentState;
                    f.registerCallEdge(path.node, caller, this.a.functionInfos.get(t.fun));
                }
            });
        }
    }
    callFunction(path) {
        const f = this.solver.fragmentState;
        const vp = this.solver.varProducer;
        const caller = this.a.getEnclosingFunctionOrModule(path);
        const args = path.node.arguments;
        let p = path.get("callee");
        while (p.isParenthesizedExpression())
            p = p.get("expression");
        const calleeVar = (0, types_1.isExpression)(p.node) ? this.expVar(p.node, p) : undefined;
        const pars = (0, asthelpers_1.getAdjustedCallNodePath)(path);
        f.registerCall(pars.node, caller, calleeVar);
        if ((0, asthelpers_1.isParentExpressionStatement)(pars))
            f.registerCallWithUnusedResult(path.node);
        if ((0, asthelpers_1.isMaybeUsedAsPromise)(path))
            f.registerCallWithResultMaybeUsedAsPromise(path.node);
        f.registerInvokedExpression(path.node.callee);
        let strs;
        const strings = () => {
            if (!strs) {
                let res;
                if (args.length >= 1) {
                    const s = (0, asthelpers_1.getConstantString)(path.get("arguments.0"));
                    if (s !== undefined)
                        res = [s];
                    else
                        res = this.getRequireHints(pars);
                }
                if (!res)
                    res = [];
                strs = res;
            }
            return strs;
        };
        if ((0, types_1.isImport)(p.node)) {
            f.registerCall(pars.node, caller, undefined, { native: true });
            const v = this.a.canonicalizeVar(new constraintvars_1.IntermediateVar(path.node, "import"));
            const ss = strings();
            if (ss.length === 0)
                f.warnUnsupported(path.node, `Unhandled 'import'${this.a.patching ? " (no hints found)" : ""}`);
            for (const str of ss)
                this.loadModule("module", str, v, path);
            this.loadMapped({ site: path.node }, v, path);
            const promise = this.newPromiseToken(path.node);
            this.solver.addTokenConstraint(promise, this.expVar(path.node, path));
            this.solver.addSubsetConstraint(v, this.solver.varProducer.objPropVar(promise, ecmascript_1.PROMISE_FULFILLED_VALUES));
            return;
        }
        const resultVar = vp.nodeVar(path.node);
        if ((0, types_1.isIdentifier)(p.node) && p.node.name === "require" &&
            path.scope.getBinding(p.node.name)?.identifier.loc?.native === "%nodejs") {
            f.registerCall(pars.node, caller, undefined, { native: true });
            const ss = strings();
            if (ss.length === 0)
                f.warnUnsupported(path.node, `Unhandled 'require'${this.a.patching ? " (no hints found)" : ""}`);
            for (const str of ss)
                this.loadModule("commonjs", str, resultVar, path);
            this.loadMapped({ site: path.node }, resultVar, path);
            return;
        }
        const argVars = args.map(arg => {
            if ((0, types_1.isExpression)(arg))
                return this.expVar(arg, path);
            else if ((0, types_1.isSpreadElement)(arg))
                f.warnUnsupported(arg, "SpreadElement in arguments");
            return undefined;
        });
        if (options_1.options.interops && (0, types_1.isIdentifier)(p.node) && [
            "__importDefault", "__importStar",
            "_interopRequireDefault", "_interopRequireWildcard",
            "_interop_require_default", "_interop_require_wildcard",
            "getDefaultExportFromCjs", "_interopDefault", "_interopNamespace",
            "__toESM"
        ].includes(p.node.name)) {
            if (logger_1.default.isDebugEnabled())
                logger_1.default.debug(`Interop call: ${p.node.name} at ${(0, util_1.locationToStringWithFile)(path.node.loc)}`);
            this.solver.addSubsetConstraint(argVars[0], resultVar);
            f.registerCall(pars.node, caller, undefined);
            return;
        }
        const handleCall = (base, t) => {
            this.callFunctionBound(base, t, calleeVar, argVars, resultVar, strings, path);
        };
        const key = p.isMemberExpression() || p.isOptionalMemberExpression() ? listeners_1.TokenListener.CALL_METHOD
            : ((0, types_1.isIdentifier)(path.node.callee) && path.node.callee.name === "require") ? listeners_1.TokenListener.CALL_REQUIRE
                : listeners_1.TokenListener.CALL_FUNCTION;
        this.solver.addForAllTokensConstraint(calleeVar, key, path.node, (t) => handleCall(undefined, t));
        if (p.isMemberExpression() || p.isOptionalMemberExpression()) {
            const baseVar = this.expVar(p.node.object, p);
            const prop = (0, asthelpers_1.getProperty)(p.node);
            f.registerPropertyRead("call", undefined, baseVar, this.packageObjectToken, prop, p.node, caller);
            f.registerMethodCall(path.node, baseVar, prop, calleeVar, argVars, caller);
            if (prop === undefined) {
                this.solver.fragmentState.registerEscaping(baseVar);
                this.solver.addAccessPath(accesspaths_1.UnknownAccessPath.instance, calleeVar);
            }
            this.solver.addForAllTokensConstraint(baseVar, listeners_1.TokenListener.CALL_BASE, path.node, (t) => {
                let callees;
                if (prop !== undefined) {
                    if ((0, constraintvars_1.isObjectPropertyVarObj)(t))
                        callees = this.readPropertyFromChain(t, prop);
                    else {
                        (0, assert_1.default)(t instanceof tokens_1.AccessPathToken);
                        this.solver.addAccessPath(new accesspaths_1.PropertyAccessPath(baseVar, prop), calleeVar, p.node, caller, t.ap);
                    }
                }
                else if (t instanceof tokens_1.ArrayToken)
                    callees = this.solver.varProducer.arrayAllVar(t);
                else if (!(t instanceof tokens_1.AccessPathToken)) {
                }
                if (callees) {
                    (0, assert_1.default)((0, constraintvars_1.isObjectPropertyVarObj)(t));
                    this.solver.fragmentState.registerCall(pars.node, caller, callees);
                    this.solver.addForAllTokensConstraint(callees, key, { n: path.node, t }, (ft) => handleCall(t, ft));
                }
                if (t instanceof tokens_1.AccessPathToken)
                    if (prop === "call" || prop === "apply")
                        this.solver.addAccessPath(new accesspaths_1.CallResultAccessPath(baseVar), resultVar, path.node, caller, t.ap);
                    else if (prop === "bind")
                        this.solver.addTokenConstraint(t, resultVar);
            });
        }
    }
    callFunctionBound(base, t, calleeVar, argVars, resultVar, strings, path) {
        const f = this.solver.fragmentState;
        const caller = this.a.getEnclosingFunctionOrModule(path);
        const pars = (0, asthelpers_1.getAdjustedCallNodePath)(path);
        const args = path.node.arguments;
        const isNew = path.isNewExpression();
        if (t instanceof tokens_1.FunctionToken)
            this.callFunctionTokenBound(t, base, caller, argVars, resultVar, isNew, path);
        else if (t instanceof tokens_1.NativeObjectToken) {
            f.registerCall(pars.node, caller, undefined, { native: true });
            if (options_1.options.ignoreImpreciseNativeCalls && calleeVar && f.getTokensSize(f.getRepresentative(calleeVar))[0] > 2)
                f.warnUnsupported(path.node, `Ignoring imprecise call to ${t}`);
            else if (t.invoke && (!isNew || t.constr))
                t.invoke({
                    base,
                    path,
                    callArgs: path.node.arguments,
                    solver: this.solver,
                    op: this,
                    moduleInfo: this.moduleInfo,
                    moduleSpecialNatives: this.moduleSpecialNatives,
                    globalSpecialNatives: this.globalSpecialNatives,
                });
            if (t.name === "require") {
                const ss = strings();
                if (ss.length === 0)
                    f.warnUnsupported(path.node, `Unhandled 'require'${this.a.patching ? " (no hints found)" : ""}`);
                for (const str of ss)
                    this.loadModule("commonjs", str, resultVar, path);
            }
        }
        else if (t instanceof tokens_1.AllocationSiteToken && (t.kind === "PromiseResolve" || t.kind === "PromiseReject") && !isNew) {
            (0, nativehelpers_1.callPromiseResolve)(t, path.node.arguments, path, this);
        }
        else if (t instanceof tokens_1.AccessPathToken) {
            f.registerCall(pars.node, caller, undefined, { external: true });
            for (const arg of args)
                if ((0, types_1.isExpression)(arg))
                    f.registerEscaping(f.varProducer.expVar(arg, path));
            (0, assert_1.default)(calleeVar);
            this.solver.addAccessPath(new accesspaths_1.CallResultAccessPath(calleeVar), resultVar, path.node, caller, t.ap);
            for (let i = 0; i < argVars.length; i++) {
                const argVar = argVars[i];
                if (argVar) {
                    this.solver.addForAllTokensConstraint(argVar, listeners_1.TokenListener.CALL_EXTERNAL, pars.node, (at) => this.invokeExternalCallback(at, pars.node, caller));
                    f.registerEscapingToExternal(argVar, args[i], caller);
                }
                else if ((0, types_1.isSpreadElement)(args[i]))
                    f.warnUnsupported(args[i], "SpreadElement in arguments to external function");
            }
        }
        if (isNew && t instanceof tokens_1.FunctionToken) {
            const q = this.newObjectToken(t.fun);
            this.solver.addTokenConstraint(q, resultVar);
            this.solver.addTokenConstraint(q, this.solver.varProducer.thisVar(t.fun));
            this.solver.addInherits(q, this.solver.varProducer.objPropVar(t, "prototype"));
        }
    }
    callFunctionTokenBound(t, base, caller, args, resultVar, isNew, path, kind = {}) {
        const addInclusionConstraint = (from, to) => {
            if (from instanceof tokens_1.Token)
                this.solver.addTokenConstraint(from, to);
            else
                this.solver.addSubsetConstraint(from, to);
        };
        const f = this.solver.fragmentState;
        const vp = f.varProducer;
        const pars = (0, asthelpers_1.getAdjustedCallNodePath)(path);
        f.registerCallEdge(pars.node, caller, this.a.functionInfos.get(t.fun), kind);
        const argumentsToken = f.functionsWithArguments.has(t.fun) ? this.a.canonicalizeToken(new tokens_1.ArrayToken(t.fun.body)) : undefined;
        for (const [i, arg] of args.entries()) {
            if (i < t.fun.params.length) {
                const param = t.fun.params[i];
                if ((0, types_1.isRestElement)(param)) {
                    const rest = args.slice(i);
                    const t = this.newArrayToken(param);
                    for (const [i, rarg] of rest.entries())
                        if (rarg)
                            addInclusionConstraint(rarg, vp.objPropVar(t, String(i)));
                    this.solver.addTokenConstraint(t, vp.nodeVar(param));
                }
                else if (arg)
                    addInclusionConstraint(arg, vp.nodeVar(param));
            }
            if (argumentsToken && arg)
                addInclusionConstraint(arg, vp.objPropVar(argumentsToken, String(i)));
        }
        if (argumentsToken)
            this.solver.addTokenConstraint(argumentsToken, vp.argumentsVar(t.fun));
        if (!isNew) {
            const sup = (0, types_1.isSuper)(path.node.callee);
            if (sup || ((0, types_1.isMemberExpression)(path.node.callee) && (0, types_1.isSuper)(path.node.callee.object))) {
                const fun = (0, asthelpers_1.getEnclosingNonArrowFunction)(path);
                if (fun) {
                    addInclusionConstraint(vp.thisVar(fun), vp.thisVar(t.fun));
                    if (sup) {
                        this.solver.addSubsetConstraint(vp.returnVar(t.fun), vp.returnVar(fun));
                    }
                }
            }
            else if (base)
                addInclusionConstraint(base, vp.thisVar(t.fun));
        }
        if (!(0, asthelpers_1.isParentExpressionStatement)(pars))
            this.solver.addSubsetConstraint(vp.returnVar(t.fun), resultVar);
    }
    invokeExternalCallback(at, node, caller) {
        if (at instanceof tokens_1.FunctionToken) {
            const f = this.solver.fragmentState;
            f.registerCall(node, caller, undefined, { external: true });
            f.registerCallEdge(node, caller, this.a.functionInfos.get(at.fun), { external: true });
            if (!f.externalCallbacksProcessed.has(at)) {
                f.externalCallbacksProcessed.add(at);
                for (const param of at.fun.params)
                    if ((0, types_1.isIdentifier)(param))
                        this.solver.addAccessPath(accesspaths_1.UnknownAccessPath.instance, f.varProducer.nodeVar(param));
                this.solver.addAccessPath(accesspaths_1.UnknownAccessPath.instance, f.varProducer.thisVar(at.fun));
            }
        }
    }
    readProperty(base, prop, dst, node, enclosing, extrakey = "") {
        this.solver.fragmentState.registerPropertyRead("read", dst, base, this.packageObjectToken, prop, node, enclosing);
        const lopts = { n: node, s: extrakey };
        if (prop !== undefined) {
            this.solver.addForAllTokensConstraint(base, listeners_1.TokenListener.READ_BASE, lopts, (t) => {
                if ((0, constraintvars_1.isObjectPropertyVarObj)(t)) {
                    this.solver.addSubsetConstraint(this.readPropertyFromChain(t, prop), dst);
                }
                else if (t instanceof tokens_1.AccessPathToken) {
                    this.solver.addAccessPath(new accesspaths_1.PropertyAccessPath(base, prop), this.solver.varProducer.nodeVar(node), node, enclosing, t.ap);
                }
            });
        }
        else {
            this.solver.fragmentState.registerEscaping(base);
            this.solver.addAccessPath(accesspaths_1.UnknownAccessPath.instance, dst);
            if (dst)
                this.solver.addForAllTokensConstraint(base, listeners_1.TokenListener.READ_BASE_DYNAMIC, lopts, (t) => {
                    if (t instanceof tokens_1.ArrayToken) {
                        this.solver.addSubsetConstraint(this.solver.varProducer.arrayAllVar(t), dst);
                    }
                    else if (!(t instanceof tokens_1.AccessPathToken)) {
                        if (logger_1.default.isInfoEnabled() || options_1.options.approx || options_1.options.approxLoad)
                            this.solver.fragmentState.registerUnhandledDynamicPropertyRead(node);
                    }
                });
        }
    }
    readPropertyFromChain(base, prop) {
        if (base instanceof tokens_1.ArrayToken && prop === "length")
            return undefined;
        const dst = this.solver.varProducer.readResultVar(base, prop);
        if (this.solver.fragmentState.processedReadResultVars.has(dst))
            return dst;
        this.solver.fragmentState.processedReadResultVars.add(dst);
        if (prop === "prototype" && (0, ecmascript_1.getNativeType)(base) === "Function")
            this.readPropertyBound(base, prop, dst, { t: base, s: prop }, base);
        else if (options_1.options.proto && prop === (0, ecmascript_1.INTERNAL_PROTOTYPE)())
            this.readProto(base, dst);
        else {
            const nativeProperty = (0, ecmascript_1.isNativeMethod)(base, prop, true);
            const objProto = this.globalSpecialNatives?.[ecmascript_1.OBJECT_PROTOTYPE];
            this.solver.addForAllAncestorsConstraint(base, listeners_1.TokenListener.READ_ANCESTORS, { s: prop }, (t2) => {
                if (nativeProperty && t2 !== base && t2 === objProto)
                    return;
                if ((0, constraintvars_1.isObjectPropertyVarObj)(t2))
                    this.readPropertyBound(t2, prop, dst, { t: base, s: prop }, base);
            });
        }
        return dst;
    }
    readProto(t, dst) {
        this.solver.addSubsetConstraint(this.solver.varProducer.objPropVar(t, (0, ecmascript_1.INTERNAL_PROTOTYPE)()), dst);
        if (t instanceof tokens_1.ObjectToken)
            this.solver.addTokenConstraint(this.globalSpecialNatives[ecmascript_1.OBJECT_PROTOTYPE], dst);
        else if (t instanceof tokens_1.ArrayToken)
            this.solver.addTokenConstraint(this.globalSpecialNatives[ecmascript_1.ARRAY_PROTOTYPE], dst);
        else if (t instanceof tokens_1.FunctionToken || t instanceof tokens_1.PrototypeToken)
            this.solver.addTokenConstraint(this.globalSpecialNatives[ecmascript_1.FUNCTION_PROTOTYPE], dst);
        else if (t instanceof tokens_1.AllocationSiteToken) {
            if (t.kind === "Promise")
                this.solver.addTokenConstraint(this.globalSpecialNatives[ecmascript_1.PROMISE_PROTOTYPE], dst);
            else if (t.kind === "Date")
                this.solver.addTokenConstraint(this.globalSpecialNatives[ecmascript_1.DATE_PROTOTYPE], dst);
            else if (t.kind === "RegExp")
                this.solver.addTokenConstraint(this.globalSpecialNatives[ecmascript_1.REGEXP_PROTOTYPE], dst);
            else if (t.kind === "Error")
                this.solver.addTokenConstraint(this.globalSpecialNatives[ecmascript_1.ERROR_PROTOTYPE], dst);
            else if (t.kind === "Map")
                this.solver.addTokenConstraint(this.globalSpecialNatives[ecmascript_1.MAP_PROTOTYPE], dst);
            else if (t.kind === "Set")
                this.solver.addTokenConstraint(this.globalSpecialNatives[ecmascript_1.SET_PROTOTYPE], dst);
            else if (t.kind === "WeakMap")
                this.solver.addTokenConstraint(this.globalSpecialNatives[ecmascript_1.WEAKMAP_PROTOTYPE], dst);
            else if (t.kind === "WeakSet")
                this.solver.addTokenConstraint(this.globalSpecialNatives[ecmascript_1.WEAKSET_PROTOTYPE], dst);
            else if (t.kind === "WeakRef")
                this.solver.addTokenConstraint(this.globalSpecialNatives[ecmascript_1.WEAKREF_PROTOTYPE], dst);
            else if (t.kind === "PromiseResolve" || t.kind === "PromiseReject")
                this.solver.addTokenConstraint(this.globalSpecialNatives[ecmascript_1.FUNCTION_PROTOTYPE], dst);
            else
                this.solver.addTokenConstraint(this.globalSpecialNatives[ecmascript_1.OBJECT_PROTOTYPE], dst);
        }
    }
    readPropertyBound(t, prop, dst, dstkey, thist = t) {
        const readFromGetter = (t) => {
            if (t instanceof tokens_1.FunctionToken && t.fun.params.length === 0)
                this.solver.addSubsetConstraint(this.solver.varProducer.returnVar(t.fun), dst);
        };
        const bindGetterThis = (baset, t) => {
            if (t instanceof tokens_1.FunctionToken && t.fun.params.length === 0)
                this.solver.addTokenConstraint(baset, this.solver.varProducer.thisVar(t.fun));
        };
        this.solver.addSubsetConstraint(this.solver.varProducer.objPropVar(t, prop), dst);
        if (!isGlobalNative(t) && !isUnlikelyGetterSetter(prop)) {
            const getter = this.solver.varProducer.objPropVar(t, prop, "get");
            this.solver.addForAllTokensConstraint(getter, listeners_1.TokenListener.READ_GETTER, dstkey, (t3) => readFromGetter(t3));
            this.solver.addForAllTokensConstraint(getter, listeners_1.TokenListener.READ_GETTER_THIS, { t: thist }, (t3) => bindGetterThis(thist, t3));
        }
        if (t instanceof tokens_1.ArrayToken) {
            if ((0, util_1.isArrayIndex)(prop)) {
                this.solver.addSubsetConstraint(this.solver.varProducer.arrayUnknownVar(t), dst);
            }
        }
    }
    writeProperty(src, lVar, base, prop, node, enclosing, escapeNode = node, ac = "normal", invokeSetters = true) {
        const writeToSetter = (t) => {
            if (t instanceof tokens_1.FunctionToken && t.fun.params.length === 1) {
                this.solver.addSubsetConstraint(src, this.solver.varProducer.nodeVar(t.fun.params[0]));
                this.solver.fragmentState.registerCall(node, enclosing, undefined, { accessor: true });
                this.solver.fragmentState.registerCallEdge(node, enclosing, this.a.functionInfos.get(t.fun), { accessor: true });
            }
        };
        const bindSetterThis = (t) => {
            if (t instanceof tokens_1.FunctionToken && t.fun.params.length === 1)
                this.solver.addTokenConstraint(base, this.solver.varProducer.thisVar(t.fun));
        };
        if ((0, constraintvars_1.isObjectPropertyVarObj)(base)) {
            if (!options_1.options.nativeOverwrites && prop !== "toString" && (0, ecmascript_1.isNativeMethod)(base, prop)) {
                this.solver.fragmentState.warnUnsupported(node, `Ignoring write to native property ${base}.${prop}`);
                return;
            }
            if (src)
                this.solver.addSubsetConstraint(src, this.solver.varProducer.objPropVar(base, prop, ac));
            if (invokeSetters)
                if (!isGlobalNative(base) && !isUnlikelyGetterSetter(prop))
                    this.solver.addForAllAncestorsConstraint(base, listeners_1.TokenListener.WRITE_ANCESTORS, { n: node, s: prop }, (anc) => {
                        if ((0, constraintvars_1.isObjectPropertyVarObj)(anc)) {
                            const setter = this.solver.varProducer.objPropVar(anc, prop, "set");
                            this.solver.addForAllTokensConstraint(setter, listeners_1.TokenListener.WRITE_SETTER, { n: node, s: prop }, writeToSetter);
                            this.solver.addForAllTokensConstraint(setter, listeners_1.TokenListener.WRITE_SETTER_THIS, { t: base }, bindSetterThis);
                        }
                    });
            if (base instanceof tokens_1.NativeObjectToken && (base.moduleInfo || base.name === "globalThis"))
                this.solver.fragmentState.registerEscapingToExternal(src, escapeNode, enclosing);
            if (base instanceof tokens_1.NativeObjectToken && base.name === "module" && prop === "exports")
                this.solver.addSubsetConstraint(src, this.solver.varProducer.objPropVar(this.moduleSpecialNatives["exports"], "default", ac));
        }
        else if (lVar && base instanceof tokens_1.AccessPathToken) {
            this.solver.addAccessPath(new accesspaths_1.PropertyAccessPath(lVar, prop), this.solver.varProducer.nodeVar(escapeNode), escapeNode, enclosing, base.ap);
            this.solver.fragmentState.registerEscapingToExternal(src, escapeNode, enclosing);
        }
    }
    loadModule(mode, str, resultVar, path) {
        const f = this.solver.fragmentState;
        const reexport = (0, types_1.isExportDeclaration)(path.node);
        let m;
        if (module_1.default.isBuiltin(str)) {
            if (!reexport) {
                this.solver.addAccessPath(accesspaths_1.UnknownAccessPath.instance, resultVar);
            }
            else
                f.warnUnsupported(path.node, `Ignoring re-export from built-in module '${str}'`);
        }
        else {
            m = f.loadModule(mode, str, path, this.moduleInfo);
            if (m instanceof infos_1.ModuleInfo && m.isIncluded) {
                const fp = (0, asthelpers_1.getEnclosingFunction)(path)?.node;
                const from = fp ? this.a.functionInfos.get(fp) : this.moduleInfo;
                f.registerRequireEdge(from, m);
                if (!reexport)
                    this.solver.addSubsetConstraint(this.solver.varProducer.objPropVar(this.a.canonicalizeToken(new tokens_1.NativeObjectToken("module", m)), "exports"), resultVar);
            }
            if (m) {
                const s = (0, infos_1.normalizeModuleName)(str);
                const tracked = options_1.options.trackedModules && options_1.options.trackedModules.some(e => micromatch_1.default.isMatch(m.getOfficialName(), e) || micromatch_1.default.isMatch(s, e));
                const analyzed = m instanceof infos_1.ModuleInfo && m.isIncluded;
                const ap = tracked ? new accesspaths_1.ModuleAccessPath(m, s) : analyzed ? undefined : accesspaths_1.IgnoredAccessPath.instance;
                if (ap) {
                    this.solver.addAccessPath(ap, resultVar, path.node, this.a.getEnclosingFunctionOrModule(path));
                    if ((0, types_1.isExportAllDeclaration)(path.node))
                        this.solver.addAccessPath(ap, this.solver.varProducer.objPropVar(this.a.canonicalizeToken(new tokens_1.NativeObjectToken("module", this.moduleInfo)), "exports"));
                }
                f.registerRequireCall(path.node, this.a.getEnclosingFunctionOrModule(path), m);
            }
            this.loadMapped({ spec: str }, resultVar, path, m);
        }
        return m;
    }
    assign(src, dst, path) {
        const vp = this.solver.varProducer;
        while ((0, types_1.isParenthesizedExpression)(dst))
            dst = dst.expression;
        if ((0, types_1.isIdentifier)(dst)) {
            const lVar = vp.identVar(dst, path);
            this.solver.addSubsetConstraint(src, lVar);
        }
        else if ((0, types_1.isMemberExpression)(dst) || (0, types_1.isOptionalMemberExpression)(dst)) {
            const e = (0, asthelpers_1.getEnclosingFunction)(path)?.node;
            const lVar = (0, types_1.isSuper)(dst.object) ? e ? this.solver.varProducer.thisVar(e) : undefined : this.expVar(dst.object, path);
            if (!lVar)
                return;
            const prop = (0, asthelpers_1.getProperty)(dst);
            const enclosing = this.a.getEnclosingFunctionOrModule(path);
            const assignRequireExtensions = (t) => {
                if (t instanceof tokens_1.NativeObjectToken && t.name === "require.extensions")
                    this.solver.addForAllTokensConstraint(src, listeners_1.TokenListener.WRITE_REQUIRE_EXTENSIONS, path.node, (ft) => this.invokeExternalCallback(ft, path.node, enclosing));
            };
            if (prop !== undefined) {
                this.solver.addForAllTokensConstraint(lVar, listeners_1.TokenListener.WRITE_BASE, dst, (t) => {
                    this.writeProperty(src, lVar, t, prop, dst, enclosing, path.node);
                    assignRequireExtensions(t);
                });
            }
            else {
                this.solver.fragmentState.registerDynamicPropertyWrite(lVar);
                this.solver.fragmentState.registerEscaping(src);
                if (src)
                    this.solver.addForAllTokensConstraint(lVar, listeners_1.TokenListener.WRITE_BASE_DYNAMIC, dst, (t) => {
                        if (t instanceof tokens_1.ArrayToken) {
                            this.solver.addSubsetConstraint(src, this.solver.varProducer.arrayUnknownVar(t));
                        }
                        else if (!(t instanceof tokens_1.AccessPathToken)) {
                            if (logger_1.default.isInfoEnabled())
                                this.solver.fragmentState.registerUnhandledDynamicPropertyWrite(path.node, src, options_1.options.warningsUnsupported && logger_1.default.isVerboseEnabled() ? path.getSource() : undefined);
                        }
                        assignRequireExtensions(t);
                    });
            }
        }
        else if ((0, types_1.isAssignmentPattern)(dst))
            this.assign(src, dst.left, path);
        else if ((0, types_1.isObjectPattern)(dst)) {
            const matched = new Set();
            for (const p of dst.properties)
                if ((0, types_1.isRestElement)(p)) {
                    const t = this.newObjectToken(p);
                    this.solver.addForAllTokensConstraint(src, listeners_1.TokenListener.WRITE_OBJECT_PATTERN_REST, p, (t2) => {
                        if (t2 instanceof tokens_1.AllocationSiteToken || t2 instanceof tokens_1.FunctionToken || t2 instanceof tokens_1.NativeObjectToken || t2 instanceof tokens_1.PackageObjectToken) {
                            this.solver.addForAllObjectPropertiesConstraint(t2, listeners_1.TokenListener.WRITE_OBJECT_PATTERN_REST_PROPERTIES, p, (prop) => {
                                if (!matched.has(prop))
                                    this.solver.addSubsetConstraint(this.solver.varProducer.objPropVar(t2, prop), this.solver.varProducer.objPropVar(t, prop));
                            });
                        }
                    });
                    this.solver.addTokenConstraint(t, vp.nodeVar(p));
                    this.assign(vp.nodeVar(p), p.argument, path);
                }
                else {
                    const prop = (0, asthelpers_1.getKey)(p);
                    if (prop) {
                        matched.add(prop);
                        this.readProperty(src, prop, vp.nodeVar(p), p, this.a.getEnclosingFunctionOrModule(path));
                        if ((0, types_1.isLVal)(p.value))
                            this.assign(vp.nodeVar(p), p.value, path);
                        else
                            this.solver.fragmentState.error(`Unexpected expression ${p?.value?.type}, expected LVal at ${(0, util_1.locationToStringWithFile)(p?.value?.loc)}`);
                    }
                }
        }
        else if ((0, types_1.isArrayPattern)(dst)) {
            for (const [i, p] of dst.elements.entries())
                if (p)
                    if ((0, types_1.isRestElement)(p)) {
                        const t = this.newArrayToken(p);
                        this.solver.addForAllTokensConstraint(src, listeners_1.TokenListener.WRITE_ARRAY_PATTERN_REST, p, (t2) => {
                            if (t2 instanceof tokens_1.ArrayToken) {
                                this.solver.addForAllArrayEntriesConstraint(t2, listeners_1.TokenListener.WRITE_ARRAY_PATTERN_REST_ARRAY, p, (prop) => {
                                    const newprop = parseInt(prop) - i;
                                    if (newprop >= 0)
                                        this.solver.addSubsetConstraint(this.solver.varProducer.objPropVar(t2, prop), this.solver.varProducer.objPropVar(t, String(newprop)));
                                });
                                this.solver.addSubsetConstraint(this.solver.varProducer.arrayUnknownVar(t2), this.solver.varProducer.arrayUnknownVar(t));
                            }
                        });
                        this.solver.addTokenConstraint(t, vp.nodeVar(p));
                        this.assign(vp.nodeVar(p), p.argument, path);
                    }
                    else if (!(0, types_1.isVoidPattern)(p)) {
                        this.readProperty(src, String(i), vp.nodeVar(p), p, this.a.getEnclosingFunctionOrModule(path));
                        this.assign(vp.nodeVar(p), p, path);
                    }
        }
        else if ((0, types_1.isTSParameterProperty)(dst))
            this.assign(src, dst.parameter, path);
        else if ((0, types_1.isTypeCastExpression)(dst))
            this.assign(src, dst.expression, path);
        else if ((0, types_1.isMetaProperty)(dst))
            this.solver.fragmentState.warnUnsupported(dst, "MetaProperty");
        else if ((0, types_1.isRestElement)(dst)) {
            this.assign(vp.nodeVar(dst), dst.argument, path);
        }
        else
            this.solver.fragmentState.error(`Unexpected LVal type ${dst.type} at ${(0, util_1.locationToStringWithFile)(dst.loc)}`);
    }
    readIteratorValue(src, dst, node) {
        this.solver.addForAllTokensConstraint(src, listeners_1.TokenListener.READ_ITERATOR_VALUE, node, (t) => {
            const vp = this.solver.varProducer;
            if (t instanceof tokens_1.AllocationSiteToken)
                switch (t.kind) {
                    case "Array":
                        this.solver.addSubsetConstraint(vp.arrayAllVar(t), dst);
                        break;
                    case "Set":
                        this.solver.addSubsetConstraint(vp.objPropVar(t, ecmascript_1.SET_VALUES), dst);
                        break;
                    case "Map":
                        const pair = this.newArrayToken(node);
                        this.solver.addTokenConstraint(pair, dst);
                        this.solver.addSubsetConstraint(vp.objPropVar(t, ecmascript_1.MAP_KEYS), vp.objPropVar(pair, "0"));
                        this.solver.addSubsetConstraint(vp.objPropVar(t, ecmascript_1.MAP_VALUES), vp.objPropVar(pair, "1"));
                        break;
                    case "Iterator":
                    case "ArrayKeys":
                    case "ArrayValues":
                    case "ArrayEntries":
                    case "SetValues":
                    case "SetEntries":
                    case "MapKeys":
                    case "MapValues":
                    case "MapEntries":
                    case "Generator":
                        this.solver.addSubsetConstraint(vp.objPropVar(t, "value"), dst);
                        break;
                }
        });
    }
    newObjectToken(n) {
        const t = this.a.canonicalizeToken(new tokens_1.ObjectToken(n));
        this.a.patching?.registerAllocationSite(t);
        return t;
    }
    newPrototypeToken(fun) {
        const t = this.a.canonicalizeToken(new tokens_1.PrototypeToken(fun));
        this.a.patching?.registerAllocationSite(t);
        return t;
    }
    newArrayToken(n) {
        const t = this.a.canonicalizeToken(new tokens_1.ArrayToken(n));
        this.a.patching?.registerAllocationSite(t);
        return t;
    }
    newFunctionToken(fun) {
        const t = this.a.canonicalizeToken(new tokens_1.FunctionToken(fun));
        this.a.patching?.registerAllocationSite(t);
        return t;
    }
    newRegExpToken() {
        return this.a.canonicalizeToken(new tokens_1.PackageObjectToken(this.moduleInfo.packageInfo, "RegExp"));
    }
    newPromiseToken(n) {
        return this.a.canonicalizeToken(new tokens_1.AllocationSiteToken("Promise", n));
    }
    awaitPromise(arg, res, node) {
        if (!arg || !res)
            return;
        this.solver.addForAllTokensConstraint(arg, listeners_1.TokenListener.AWAIT, node, (t) => {
            if (t instanceof tokens_1.AllocationSiteToken && t.kind === "Promise")
                this.solver.addSubsetConstraint(this.solver.varProducer.objPropVar(t, ecmascript_1.PROMISE_FULFILLED_VALUES), res);
            else
                this.solver.addTokenConstraint(t, res);
        });
    }
}
exports.Operations = Operations;
function isUnlikelyGetterSetter(prop) {
    return prop === (0, ecmascript_1.INTERNAL_PROTOTYPE)() || prop === "prototype" || prop === "toString" || (0, util_1.isArrayIndex)(prop);
}
function isGlobalNative(t) {
    return t instanceof tokens_1.NativeObjectToken && t.moduleInfo === undefined && t.name !== "globalThis";
}
//# sourceMappingURL=operations.js.map