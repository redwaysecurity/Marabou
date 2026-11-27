"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.getProperty = getProperty;
exports.getKey = getKey;
exports.isParentExpressionStatement = isParentExpressionStatement;
exports.isCalleeExpression = isCalleeExpression;
exports.getExportName = getExportName;
exports.getImportName = getImportName;
exports.getClass = getClass;
exports.getAdjustedCallNodePath = getAdjustedCallNodePath;
exports.isMaybeUsedAsPromise = isMaybeUsedAsPromise;
exports.isInTryBlockOrBranch = isInTryBlockOrBranch;
exports.registerArtificialClassPropertyInitializer = registerArtificialClassPropertyInitializer;
exports.getEnclosingFunction = getEnclosingFunction;
exports.getEnclosingNonArrowFunction = getEnclosingNonArrowFunction;
exports.skipParenthesizedChildren = skipParenthesizedChildren;
exports.skipParenthesizedParents = skipParenthesizedParents;
exports.isMemberRead = isMemberRead;
exports.isIdentifierReference = isIdentifierReference;
exports.getConstructor = getConstructor;
exports.getConstantString = getConstantString;
const types_1 = require("@babel/types");
const assert_1 = __importDefault(require("assert"));
const util_1 = require("./util");
function getProperty(node) {
    if ((0, types_1.isJSXMemberExpression)(node))
        return node.property.name;
    else if ((0, types_1.isIdentifier)(node.property) && !node.computed)
        return node.property.name;
    else if ((0, types_1.isStringLiteral)(node.property))
        return node.property.value;
    else if ((0, types_1.isNumericLiteral)(node.property))
        return node.property.value.toString();
    else if ((0, types_1.isPrivateName)(node.property))
        return `#${node.property.id.name}`;
    return undefined;
}
function getKey(node) {
    if ((0, types_1.isClassPrivateProperty)(node) || (0, types_1.isClassPrivateMethod)(node))
        return `#${node.key.id.name}`;
    else if ((0, types_1.isIdentifier)(node.key) && !node.computed)
        return node.key.name;
    else if ((0, types_1.isStringLiteral)(node.key))
        return node.key.value;
    else if ((0, types_1.isNumericLiteral)(node.key) || (0, types_1.isBigIntLiteral)(node.key))
        return node.key.value.toString();
    return undefined;
}
function isParentExpressionStatement(path) {
    let p = path;
    do {
        p = p.parentPath;
    } while (p && (0, types_1.isParenthesizedExpression)(p.node));
    return p !== null && (0, types_1.isExpressionStatement)(p.node);
}
function isCallNodePath(path, opts) {
    return path.isCallExpression(opts) || path.isOptionalCallExpression(opts) || path.isNewExpression(opts);
}
function isCalleeExpression(path) {
    const parent = path.parentPath;
    if (parent?.isParenthesizedExpression())
        return isCalleeExpression(parent);
    return parent !== null && isCallNodePath(parent, { callee: path.node });
}
function getExportName(exported) {
    return (0, types_1.isIdentifier)(exported) ? exported.name : exported.value;
}
function getImportName(imp) {
    return (0, types_1.isImportSpecifier)(imp) ? (0, types_1.isIdentifier)(imp.imported) ? imp.imported.name : imp.imported.value : "default";
}
function getClass(path) {
    return path.find((p) => p.isClass())?.node;
}
function getAdjustedCallNodePath(path) {
    return (0, types_1.isParenthesizedExpression)(path.parentPath.node) &&
        ((0, types_1.isNewExpression)(path.node) ||
            (!(0, types_1.isParenthesizedExpression)(path.node.callee) && !(0, types_1.isFunctionExpression)(path.node.callee))) ?
        path.parentPath : path;
}
function isMaybeUsedAsPromise(path) {
    return !(0, types_1.isExpressionStatement)(path.node) &&
        !((0, types_1.isCallExpression)(path.parent) && path.parent.callee === path.node) &&
        !((0, types_1.isMemberExpression)(path.parent) &&
            (0, types_1.isIdentifier)(path.parent.property) &&
            !['then', 'catch'].includes(path.parent.property.name));
}
function isInTryBlockOrBranch(path) {
    let p = path;
    do {
        p = p.parentPath;
        if (p) {
            if (p.isFunction())
                return false;
            if (p.isTryStatement() || p.isIfStatement() || p.isSwitchCase() || p.isConditionalExpression())
                return true;
        }
    } while (p);
    return false;
}
function registerArtificialClassPropertyInitializer(f, path) {
    if (!path.isClassProperty() && !path.isClassPrivateProperty())
        return;
    let sl;
    if (path.isClassPrivateProperty() || !path.node.computed)
        sl = path.node.key.loc;
    else if (!path.node.static)
        sl = path.node.loc;
    else {
        const tokens = path.hub.
            file.ast.tokens;
        const keyStart = path.node.key.start;
        if (!(tokens && typeof keyStart === "number")) {
            f.error(`Unexpected key.start ${keyStart} at ${(0, util_1.locationToStringWithFileAndEnd)(path.node.loc)}`);
            return;
        }
        let lo = 0;
        for (let hi = tokens.length; lo < hi;) {
            const mid = (lo + hi) >>> 1;
            if (tokens[mid].start >= keyStart)
                hi = mid;
            else
                lo = mid + 1;
        }
        if (!(lo >= 1 && tokens[lo].start === keyStart && tokens[lo - 1].type.label === "[")) {
            f.error(`Unexpected label ${tokens[lo - 1].type.label} at ${(0, util_1.locationToStringWithFileAndEnd)(path.node.loc)}`);
            return;
        }
        sl = tokens[lo - 1].loc;
    }
    const m = path.node.loc.module;
    (0, assert_1.default)(m);
    f.registerArtificialFunction(m, sl);
}
function getEnclosingFunction(path) {
    let p = path, c = undefined, cc = undefined;
    do {
        cc = c;
        c = p.node;
        p = p?.parentPath;
        if (p && (0, types_1.isClass)(p.node) && ((0, types_1.isClassProperty)(cc) || (0, types_1.isClassPrivateProperty)(cc)) && !cc.static) {
            for (const b of p.get("body.body"))
                if ((0, types_1.isClassMethod)(b.node) && b.node.kind === "constructor")
                    return b;
            assert_1.default.fail(`Constructor not found for class ${(0, util_1.nodeToString)(p.node)}`);
        }
    } while (p && (!(0, types_1.isFunction)(p.node) || ("id" in p.node && p.node.id === c) || ("key" in p.node && p.node.key === c)));
    return p;
}
function getEnclosingNonArrowFunction(path) {
    let p = path;
    do {
        p = getEnclosingFunction(p);
    } while (p && (0, types_1.isArrowFunctionExpression)(p.node));
    return p?.node;
}
function skipParenthesizedChildren(path) {
    while (path.isParenthesizedExpression() || path.isTSAsExpression() || path.isTSTypeAssertion() || path.isTSNonNullExpression() || path.isTypeCastExpression())
        path = path.get("expression");
    return path;
}
function skipParenthesizedParents(path) {
    let p = path.parentPath, c = path;
    while (p?.isParenthesizedExpression() || p?.isTSAsExpression() || p?.isTSTypeAssertion() || p?.isTypeCastExpression() || p?.isTSNonNullExpression()) {
        c = p;
        p = p.parentPath;
    }
    return [p, c];
}
function isMemberRead(path) {
    const [p, c] = skipParenthesizedParents(path);
    (0, assert_1.default)(p);
    if (p.isAssignmentExpression({ operator: "=" }) && p.get("left") === c)
        return false;
    if (p.isUnaryExpression({ operator: "delete" }) && p.get("argument") === c)
        return false;
    if ((p.isForInStatement() || p.isForOfStatement()) && p.get("left") === c)
        return false;
    if (p.isObjectProperty() && p.get("value") === c && p.parentPath?.isObjectPattern()) {
        const pp = p.parentPath.parentPath;
        if (pp && (pp.isAssignmentExpression() || pp.isVariableDeclarator() || pp.isForInStatement() || pp.isForOfStatement()))
            return false;
    }
    if (p.isArrayPattern()) {
        const pp = p.parentPath;
        if (pp && (pp.isAssignmentExpression() || pp.isVariableDeclarator() || pp.isForInStatement() || pp.isForOfStatement()))
            return false;
    }
    return true;
}
function isIdentifierReference(path) {
    const p = path.parentPath;
    const n = path.node;
    return !(((p.isObjectProperty({ key: n }) || p.isObjectMethod({ key: n })) && !p.node.computed) ||
        (p.isMemberExpression() && p.node.property === n && !p.node.computed) ||
        (p.isClassMethod() && p.node.key === n && !p.node.computed) ||
        (p.isClassProperty() && (0, types_1.isIdentifier)(p.node.key) && p.node.key === n && !p.node.computed) ||
        p.isLabeledStatement({ label: n }) ||
        p.isMetaProperty({ property: n }) ||
        p.isImportDefaultSpecifier({ local: n }) ||
        p.isImportNamespaceSpecifier({ local: n }) ||
        p.isImportSpecifier({ imported: n }) ||
        p.isExportSpecifier({ exported: n }) ||
        (p.isObjectProperty() && p.parentPath?.isObjectPattern() && p.node.key === n && !p.node.computed));
}
function getConstructor(path) {
    for (const b of path.get("body.body"))
        if ((0, types_1.isClassMethod)(b.node) && b.node.kind === "constructor")
            return b;
    assert_1.default.fail(`Constructor not found for class ${(0, util_1.locationToStringWithFileAndEnd)(path.node.loc)}`);
}
function getConstantString(id) {
    if (id.isStringLiteral())
        return id.node.value;
    if (id.isIdentifier()) {
        const binding = id.scope.getBinding(id.node.name);
        if (binding && binding.constant && binding.constantViolations.length === 0) {
            const def = binding.path;
            if (def.isVariableDeclarator()) {
                const init = def.node.init;
                if (init && (0, types_1.isStringLiteral)(init))
                    return init.value;
            }
        }
    }
    return undefined;
}
//# sourceMappingURL=asthelpers.js.map