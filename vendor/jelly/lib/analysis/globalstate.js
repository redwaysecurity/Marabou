"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.GlobalState = void 0;
const fs_1 = require("fs");
const util_1 = require("../misc/util");
const constraintvars_1 = require("./constraintvars");
const tokens_1 = require("./tokens");
const packagejson_1 = require("../misc/packagejson");
const accesspaths_1 = require("./accesspaths");
const timer_1 = __importDefault(require("../misc/timer"));
const infos_1 = require("./infos");
const assert_1 = __importDefault(require("assert"));
const path_1 = require("path");
const options_1 = require("../options");
const logger_1 = __importDefault(require("../misc/logger"));
const moduleresolver_1 = require("../typescript/moduleresolver");
const extras_1 = require("../parsing/extras");
const asthelpers_1 = require("../misc/asthelpers");
const worklist_1 = require("../misc/worklist");
class GlobalState {
    canonicalConstraintVars = new Map;
    canonicalAncestorVars = new WeakMap;
    canonicalReturnVar = new WeakMap;
    canonicalThisVar = new WeakMap;
    canonicalArgumentsVar = new WeakMap;
    canonicalObjectPropertyVar = new WeakMap;
    canonicalNodeVars = new WeakMap;
    vars = [];
    canonicalTokens = new Map;
    canonicalUnknownAccessPathToken;
    canonicalIgnoredAccessPathToken;
    canonicalNativeObjectTokens = new Map;
    tokens = [];
    canonicalAccessPaths = new Map;
    packageInfos = new Map;
    moduleInfosByPath = new Map;
    moduleInfos = new Map;
    dummyModuleInfos = new Map;
    functionInfos = new Map;
    entryFiles = new Set;
    pendingFiles = new worklist_1.Worklist();
    filesWithParseErrors = [];
    filesAnalyzed = [];
    timeoutTimer = new timer_1.default;
    packageJsonInfos = new Map();
    tsModuleResolver = new moduleresolver_1.TSModuleResolver();
    numberOfCanonicalizeVarCalls = 0;
    numberOfCanonicalizeTokenCalls = 0;
    numberOfCanonicalizeAccessPathCalls = 0;
    vulnerabilities;
    globalSpecialNatives;
    approx;
    patching;
    canonicalizeVar(v) {
        const next = () => {
            v.index = this.vars.length;
            this.vars.push(v);
            return v;
        };
        if (v instanceof constraintvars_1.NodeVar)
            return (0, util_1.getOrSet)(this.canonicalNodeVars, v.node, next);
        else if (v instanceof constraintvars_1.AncestorsVar)
            return (0, util_1.getOrSet)(this.canonicalAncestorVars, v.t, next);
        else if (v instanceof constraintvars_1.FunctionReturnVar)
            return (0, util_1.getOrSet)(this.canonicalReturnVar, v.fun, next);
        else if (v instanceof constraintvars_1.ThisVar)
            return (0, util_1.getOrSet)(this.canonicalThisVar, v.fun, next);
        else if (v instanceof constraintvars_1.ArgumentsVar)
            return (0, util_1.getOrSet)(this.canonicalArgumentsVar, v.fun, next);
        else if (v instanceof constraintvars_1.ObjectPropertyVar) {
            const props = (0, util_1.mapGetMap)(this.canonicalObjectPropertyVar, v.obj);
            const m = (0, util_1.getOrSet)(props, v.prop, () => ({
                get: undefined,
                set: undefined,
                normal: undefined,
            }));
            return (m[v.accessor] ??= next());
        }
        this.numberOfCanonicalizeVarCalls++;
        return (0, util_1.getOrSet)(this.canonicalConstraintVars, v.toString(), next);
    }
    canonicalizeToken(t) {
        const next = () => {
            t.index = this.tokens.length;
            this.tokens.push(t);
            return t;
        };
        if (t instanceof tokens_1.AccessPathToken) {
            if (t.ap === accesspaths_1.UnknownAccessPath.instance) {
                if (!this.canonicalUnknownAccessPathToken) {
                    t.hash = (0, util_1.strHash)(t.toString());
                    this.canonicalUnknownAccessPathToken = next();
                }
                return this.canonicalUnknownAccessPathToken;
            }
            if (t.ap === accesspaths_1.IgnoredAccessPath.instance) {
                if (!this.canonicalIgnoredAccessPathToken) {
                    t.hash = (0, util_1.strHash)(t.toString());
                    this.canonicalIgnoredAccessPathToken = next();
                }
                return this.canonicalIgnoredAccessPathToken;
            }
        }
        else if (t instanceof tokens_1.NativeObjectToken && !t.moduleInfo)
            return (0, util_1.getOrSet)(this.canonicalNativeObjectTokens, t.name, () => {
                t.hash = (0, util_1.strHash)(t.toString());
                return next();
            });
        this.numberOfCanonicalizeTokenCalls++;
        const s = t.toString();
        return (0, util_1.getOrSet)(this.canonicalTokens, s, () => (t.hash = (0, util_1.strHash)(s), next()));
    }
    canonicalizeAccessPath(t) {
        if (t === accesspaths_1.IgnoredAccessPath.instance || t === accesspaths_1.UnknownAccessPath.instance)
            return t;
        this.numberOfCanonicalizeAccessPathCalls++;
        return (0, util_1.getOrSet)(this.canonicalAccessPaths, t.toString(), () => t);
    }
    getModuleInfo(file) {
        const m = this.moduleInfosByPath.get(file);
        if (!m)
            assert_1.default.fail(`ModuleInfo for ${file} not found`);
        return m;
    }
    registerFunctionInfo(m, path, name) {
        const fun = path.node;
        const f = new infos_1.FunctionInfo(name, fun.loc, m, (0, extras_1.isDummyConstructor)(fun));
        this.functionInfos.set(fun, f);
        const parent = (0, asthelpers_1.getEnclosingFunction)(path)?.node;
        (parent ? this.functionInfos.get(parent).functions : m.functions).add(f);
        this.vulnerabilities?.reachedFunction(f);
    }
    reachedFile(tofile, entry, from, local) {
        let moduleInfo = this.moduleInfosByPath.get(tofile);
        if (!moduleInfo) {
            let packageInfo;
            let rel = "";
            let otherfile;
            if (from && local) {
                packageInfo = from.packageInfo;
                rel = (0, path_1.relative)(packageInfo.dir, tofile);
                if (rel.startsWith("../")) {
                    logger_1.default.warn(`Relative module reference from ${from.getPath()} to ${rel} outside current package ${packageInfo}`);
                    packageInfo = undefined;
                }
                else
                    moduleInfo = packageInfo.modules.get(rel);
            }
            if (!packageInfo) {
                const p = (0, util_1.getOrSet)(this.packageJsonInfos, (0, path_1.dirname)(tofile), () => (0, packagejson_1.getPackageJsonInfo)(tofile));
                rel = (0, path_1.relative)(p.dir, tofile);
                packageInfo = this.packageInfos.get(p.packagekey);
                if (!packageInfo) {
                    packageInfo = new infos_1.PackageInfo(p.name, p.version, p.main, p.dir, p.exports, entry);
                    this.packageInfos.set(p.packagekey, packageInfo);
                    if (!options_1.options.modulesOnly && !options_1.options.approxOnly && options_1.options.printProgress && logger_1.default.isVerboseEnabled())
                        logger_1.default.verbose(`Reached package ${packageInfo} at ${p.dir}`);
                    this.vulnerabilities?.reachedPackage(packageInfo);
                }
                else {
                    otherfile = (0, path_1.resolve)(packageInfo.dir, rel);
                    moduleInfo = this.moduleInfosByPath.get(otherfile);
                }
            }
            if (moduleInfo) {
                if (logger_1.default.isDebugEnabled())
                    logger_1.default.debug(`${moduleInfo} already encountered in another directory`);
            }
            else {
                let ignoreModule = (!entry && (options_1.options.ignoreDependencies ||
                    (!packageInfo.isEntry && ((options_1.options.includePackages && !options_1.options.includePackages.includes(packageInfo.name)))))) ||
                    options_1.options.excludePackages?.includes(packageInfo.name);
                if (!ignoreModule && options_1.options.maxFileSize !== undefined) {
                    const fileSize = (0, fs_1.statSync)(tofile).size;
                    if (fileSize > options_1.options.maxFileSize) {
                        ignoreModule = true;
                        logger_1.default.warn(`Ignoring module ${tofile} due to file size ${fileSize} > ${options_1.options.maxFileSize}`);
                    }
                }
                moduleInfo = new infos_1.ModuleInfo(rel, packageInfo, entry, !ignoreModule);
                packageInfo.modules.set(rel, moduleInfo);
                this.moduleInfos.set(moduleInfo.toString(), moduleInfo);
                if (ignoreModule)
                    logger_1.default.info(`Ignoring module ${moduleInfo}`);
                else
                    this.pendingFiles.enqueue(tofile);
                this.vulnerabilities?.reachedModule(moduleInfo);
                if (otherfile)
                    this.moduleInfosByPath.set(otherfile, moduleInfo);
            }
            this.moduleInfosByPath.set(tofile, moduleInfo);
        }
        if (from) {
            const pf = from.packageInfo;
            const mt = this.moduleInfosByPath.get(tofile);
            const pt = mt.packageInfo;
            if (pf !== pt && !pf.directDependencies.has(pt)) {
                pf.directDependencies.add(pt);
                if (logger_1.default.isDebugEnabled())
                    logger_1.default.debug(`Package ${pf} depends on ${pt}`);
            }
            if (!mt.directDependents.has(from)) {
                mt.directDependents.add(from);
                if (logger_1.default.isDebugEnabled())
                    logger_1.default.debug(`Module ${from} depends on ${mt}`);
            }
        }
        return moduleInfo;
    }
    getEnclosingFunctionOrModule(path) {
        const p = (0, asthelpers_1.getEnclosingFunction)(path)?.node;
        if (p)
            return this.functionInfos.get(p);
        const loc = path.node.loc;
        if (!loc?.module)
            assert_1.default.fail(`Function/module info not found at ${(0, util_1.locationToStringWithFile)(path.node.loc)}!?!`);
        return loc.module;
    }
    getConstraintVarParent(v) {
        const p = v.getParent();
        if (p && "loc" in p && p.loc)
            return p.loc.module;
        return undefined;
    }
}
exports.GlobalState = GlobalState;
//# sourceMappingURL=globalstate.js.map