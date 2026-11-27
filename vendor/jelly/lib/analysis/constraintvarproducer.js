"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.ConstraintVarProducer = void 0;
const types_1 = require("@babel/types");
const constraintvars_1 = require("./constraintvars");
const ecmascript_1 = require("../natives/ecmascript");
const asthelpers_1 = require("../misc/asthelpers");
class ConstraintVarProducer {
    s;
    a;
    constructor(s, a) {
        this.s = s;
        this.a = a;
    }
    expVar(exp, path) {
        return this.expVar2(exp, path).v;
    }
    expVar2(exp, path) {
        while ((0, types_1.isParenthesizedExpression)(exp))
            exp = exp.expression;
        if ((0, types_1.isJSXIdentifier)(exp) && exp.name[0] !== exp.name[0].toUpperCase())
            return { v: undefined };
        if ((0, types_1.isIdentifier)(exp) || (0, types_1.isJSXIdentifier)(exp)) {
            if (exp.name === "undefined" && !path.scope.getBinding(exp.name))
                return { v: undefined };
            return this.identVar2(exp, path);
        }
        else if ((0, types_1.isNumericLiteral)(exp) || (0, types_1.isBigIntLiteral)(exp) || (0, types_1.isNullLiteral)(exp) || (0, types_1.isBooleanLiteral)(exp) ||
            (0, types_1.isStringLiteral)(exp) ||
            (0, types_1.isUnaryExpression)(exp) || (0, types_1.isBinaryExpression)(exp) || (0, types_1.isUpdateExpression)(exp))
            return { v: undefined };
        return { v: this.nodeVar(exp) };
    }
    identVar(id, path) {
        return this.identVar2(id, path).v;
    }
    identVar2(id, path) {
        const binding = path.scope.getBinding(id.name);
        if (binding)
            return { v: this.nodeVar(binding.identifier) };
        else if (id.name === "arguments")
            return { v: this.argumentsVar((0, asthelpers_1.getEnclosingNonArrowFunction)(path) ?? id.loc.module) };
        else
            return { v: this.objPropVar(this.a.globalSpecialNatives["globalThis"], id.name), unbound: true };
    }
    objPropVar(obj, prop, accessor = "normal") {
        return this.a.canonicalizeVar(constraintvars_1.ObjectPropertyVar.make(this.s, obj, prop, accessor));
    }
    arrayUnknownVar(arr) {
        return this.objPropVar(arr, ecmascript_1.ARRAY_UNKNOWN);
    }
    arrayAllVar(arr) {
        return this.objPropVar(arr, ecmascript_1.ARRAY_ALL);
    }
    returnVar(fun) {
        return this.a.canonicalizeVar(new constraintvars_1.FunctionReturnVar(fun));
    }
    thisVar(fun) {
        return this.a.canonicalizeVar(new constraintvars_1.ThisVar(fun));
    }
    argumentsVar(fun) {
        return this.a.canonicalizeVar(new constraintvars_1.ArgumentsVar(fun));
    }
    intermediateVar(n, label) {
        return this.a.canonicalizeVar(new constraintvars_1.IntermediateVar(n, label));
    }
    nodeVar(n) {
        return n !== undefined ? this.a.canonicalizeVar(new constraintvars_1.NodeVar(n)) : undefined;
    }
    ancestorsVar(t) {
        return this.a.canonicalizeVar(new constraintvars_1.AncestorsVar(t));
    }
    readResultVar(t, prop) {
        return this.a.canonicalizeVar(new constraintvars_1.ReadResultVar(t, prop));
    }
}
exports.ConstraintVarProducer = ConstraintVarProducer;
//# sourceMappingURL=constraintvarproducer.js.map