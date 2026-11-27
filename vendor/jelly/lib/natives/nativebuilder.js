"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.buildGlobalNatives = buildGlobalNatives;
exports.buildModuleNatives = buildModuleNatives;
const tokens_1 = require("../analysis/tokens");
const ecmascript_1 = require("./ecmascript");
const nodejs_1 = require("./nodejs");
const options_1 = require("../options");
const logger_1 = __importDefault(require("../misc/logger"));
function buildGlobalNatives(solver) {
    const globalSpecialNatives = {};
    const f = solver.fragmentState;
    const a = solver.globalState;
    solver.phase = "Initializing";
    const models = [ecmascript_1.ecmascriptModels, nodejs_1.nodejsModels];
    for (const m of models) {
        function defineGlobal(name, invoke, constr = false, hidden = false, init) {
            if (options_1.options.natives || m.name === "ecmascript" || (m.name === "nodejs" && ["exports", "module"].includes(name))) {
                const t = init
                    ? init({ solver, globalSpecialNatives })
                    : a.canonicalizeToken(new tokens_1.NativeObjectToken(name, undefined, invoke, constr));
                globalSpecialNatives[name] = t;
                if (!hidden)
                    solver.addTokenConstraint(t, f.varProducer.objPropVar(globalSpecialNatives["globalThis"], name));
            }
        }
        function defineGlobalFunction(name, invoke, constr = false, hidden = false) {
            defineGlobal(name, invoke, constr, hidden);
        }
        function definePrototypeObject(name) {
            const t = a.canonicalizeToken(new tokens_1.NativeObjectToken(`${name}.prototype`));
            if (m.name === "ecmascript")
                globalSpecialNatives[t.name] = t;
            if (options_1.options.natives || m.name === "ecmascript")
                solver.addTokenConstraint(t, f.varProducer.objPropVar(globalSpecialNatives[name], "prototype"));
            return t;
        }
        function defineField(x, nf) {
        }
        function defineStaticMethod(x, nf) {
            if (options_1.options.natives) {
                const t = a.canonicalizeToken(new tokens_1.NativeObjectToken(`${x.name}.${nf.name}`, undefined, nf.invoke));
                if (m.name === "ecmascript")
                    globalSpecialNatives[t.name] = t;
                solver.addTokenConstraint(t, f.varProducer.objPropVar(globalSpecialNatives[x.name], nf.name));
            }
        }
        function defineMethod(x, nf, pro) {
            if (options_1.options.natives) {
                const t = a.canonicalizeToken(new tokens_1.NativeObjectToken(`${x.name}.prototype.${nf.name}`, undefined, nf.invoke));
                if (m.name === "ecmascript")
                    globalSpecialNatives[t.name] = t;
                solver.addTokenConstraint(t, f.varProducer.objPropVar(pro, nf.name));
            }
        }
        if (logger_1.default.isVerboseEnabled())
            logger_1.default.verbose(`Adding ${m.name}`);
        if (m.variables)
            for (const v of m.variables)
                defineGlobal(v.name, undefined, undefined, undefined, v.init);
        for (const f of m.functions)
            defineGlobalFunction(f.name, f.invoke);
        for (const x of m.classes) {
            defineGlobalFunction(x.name, x.invoke, true, x.hidden);
            const pro = definePrototypeObject(x.name);
            if (x.fields)
                for (const v of x.fields)
                    defineField(x, v);
            if (x.staticMethods)
                for (const f of x.staticMethods)
                    defineStaticMethod(x, f);
            if (x.methods)
                for (const f of x.methods)
                    defineMethod(x, f, pro);
        }
    }
    return globalSpecialNatives;
}
function buildModuleNatives(solver, moduleInfo, moduleParams) {
    const moduleSpecialNatives = {};
    const f = solver.fragmentState;
    const a = solver.globalState;
    const globalSpecialNatives = a.globalSpecialNatives;
    const models = [ecmascript_1.ecmascriptModels, nodejs_1.nodejsModels];
    for (const m of models) {
        function defineGlobal(name, init) {
            if (options_1.options.natives || m.name === "ecmascript" || (m.name === "nodejs" && ["exports", "module"].includes(name))) {
                const t = init
                    ? init({ solver, globalSpecialNatives })
                    : a.canonicalizeToken(new tokens_1.NativeObjectToken(name, moduleInfo));
                moduleSpecialNatives[name] = t;
                solver.addTokenConstraint(t, f.varProducer.nodeVar(moduleParams.get(name)));
            }
        }
        if (m.params)
            for (const v of m.params)
                defineGlobal(v.name, v.init);
    }
    for (const m of models)
        if (m.init) {
            if (logger_1.default.isVerboseEnabled())
                logger_1.default.verbose(`Running initialization for ${m.name}`);
            m.init({ solver, moduleInfo, moduleSpecialNatives, globalSpecialNatives });
        }
    return moduleSpecialNatives;
}
//# sourceMappingURL=nativebuilder.js.map