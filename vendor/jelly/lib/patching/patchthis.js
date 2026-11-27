"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.patchThis = patchThis;
const types_1 = require("@babel/types");
const tokens_1 = require("../analysis/tokens");
const logger_1 = __importDefault(require("../misc/logger"));
const ecmascript_1 = require("../natives/ecmascript");
const constraintvars_1 = require("../analysis/constraintvars");
const util_1 = require("../misc/util");
function patchThis(solver) {
    const f = solver.fragmentState;
    const vp = f.varProducer;
    const funs = new Set();
    for (const ft of f.functionTokens)
        if ((0, types_1.isFunctionDeclaration)(ft.fun) || (0, types_1.isFunctionExpression)(ft.fun) || (0, types_1.isClassMethod)(ft.fun, { kind: "constructor" })) {
            const tv = f.getRepresentative(vp.thisVar(ft.fun));
            if (f.isEmpty(tv) && (f.subsetEdges.has(tv) || f.tokenListeners.has(tv) || f.tokenListeners2.has(tv)))
                funs.add(ft);
        }
    const prototypes = new Set();
    const inversePrototypes = new Map();
    for (const ft of f.functionTokens) {
        if ((0, types_1.isClassMethod)(ft.fun, { "kind": "constructor" })) {
            for (const pt of f.getTokens(f.getRepresentative(vp.objPropVar(ft, (0, ecmascript_1.INTERNAL_PROTOTYPE)()))))
                if (pt instanceof tokens_1.FunctionToken)
                    funs.delete(pt);
        }
        else if ((0, types_1.isFunctionDeclaration)(ft.fun) || (0, types_1.isFunctionExpression)(ft.fun)) {
            for (const pt of f.getTokens(f.getRepresentative(vp.objPropVar(ft, "prototype"))))
                if ((0, constraintvars_1.isObjectPropertyVarObj)(pt)) {
                    prototypes.add(pt);
                    (0, util_1.mapGetSet)(inversePrototypes, pt).add(ft);
                }
        }
    }
    for (const pt of prototypes) {
        for (const qt of f.getTokens(f.getRepresentative(vp.objPropVar(pt, (0, ecmascript_1.INTERNAL_PROTOTYPE)()))))
            if ((0, constraintvars_1.isObjectPropertyVarObj)(qt)) {
                const its = inversePrototypes.get(qt);
                if (its)
                    for (const it of its)
                        funs.delete(it);
            }
        const props = f.objectProperties.get(pt);
        if (props)
            for (const prop of props)
                if (prop !== "constructor")
                    for (const mt of f.getTokens(f.getRepresentative(vp.objPropVar(pt, prop))))
                        if (mt instanceof tokens_1.FunctionToken)
                            funs.delete(mt);
    }
    for (const ft of funs) {
        if (logger_1.default.isDebugEnabled())
            logger_1.default.debug(`patchThis ${(0, util_1.locationToStringWithFileAndEnd)(ft.fun.loc)}`);
        const q = solver.globalState.canonicalizeToken(new tokens_1.ObjectToken(ft.fun));
        solver.addTokenConstraint(q, vp.thisVar(ft.fun));
        solver.addInherits(q, vp.objPropVar(ft, "prototype"));
    }
}
//# sourceMappingURL=patchthis.js.map