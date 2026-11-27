"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.JELLY_NODE_ID = void 0;
exports.replaceTypeScriptImportExportAssignmentsAndAddConstructors = replaceTypeScriptImportExportAssignmentsAndAddConstructors;
exports.isDummyConstructor = isDummyConstructor;
exports.preprocessAst = preprocessAst;
const types_1 = require("@babel/types");
const traverse_1 = __importDefault(require("@babel/traverse"));
const asthelpers_1 = require("../misc/asthelpers");
const assert_1 = __importDefault(require("assert"));
const nodejs_1 = require("../natives/nodejs");
function replaceTypeScriptImportExportAssignmentsAndAddConstructors({ template }) {
    const moduleExportsDeclaration = template("module.exports = ASSIGNMENT;");
    const moduleImportsDeclaration = template("var ID = require(MODULE);");
    return {
        visitor: {
            TSExportAssignment(path) {
                path.replaceWith(moduleExportsDeclaration({
                    ASSIGNMENT: path.node.expression
                }));
            },
            TSImportEqualsDeclaration(path) {
                if (!path.node.isExport && path.node.importKind === "value" && (0, types_1.isTSExternalModuleReference)(path.node.moduleReference)) {
                    path.replaceWith(moduleImportsDeclaration({
                        ID: path.node.id,
                        MODULE: path.node.moduleReference.expression
                    }));
                    path.scope.registerDeclaration(path);
                }
            },
            Class(path) {
                for (const b of path.node.body.body)
                    if (((0, types_1.isClassMethod)(b) || (0, types_1.isClassPrivateMethod)(b)) && b.kind === "constructor")
                        return;
                let params, body;
                if (path.node.superClass) {
                    params = [
                        (0, types_1.identifier)("p1"),
                        (0, types_1.identifier)("p2"),
                        (0, types_1.identifier)("p3"),
                        (0, types_1.identifier)("p4"),
                        (0, types_1.identifier)("p5"),
                        (0, types_1.restElement)((0, types_1.identifier)("rest"))
                    ];
                    body = (0, types_1.blockStatement)([(0, types_1.expressionStatement)((0, types_1.callExpression)((0, types_1.super)(), [
                            (0, types_1.identifier)("p1"),
                            (0, types_1.identifier)("p2"),
                            (0, types_1.identifier)("p3"),
                            (0, types_1.identifier)("p4"),
                            (0, types_1.identifier)("p5"),
                            (0, types_1.spreadElement)((0, types_1.identifier)("rest"))
                        ]))]);
                }
                else {
                    params = [];
                    body = (0, types_1.blockStatement)([]);
                }
                const c = (0, types_1.classMethod)("constructor", (0, types_1.identifier)("constructor"), params, body);
                (0, types_1.addComment)(body, "leading", "JELLY_DEFAULT");
                path.get("body").unshiftContainer("body", c);
            }
        }
    };
}
function isDummyConstructor(c) {
    return (0, types_1.isClassMethod)(c) && c.kind === "constructor" && c.body.leadingComments?.[0].value == "JELLY_DEFAULT";
}
exports.JELLY_NODE_ID = Symbol("JELLY_NODE_ID");
function preprocessAst(ast, module) {
    let nextNodeID = 0;
    function register(n) {
        if (n[exports.JELLY_NODE_ID] === undefined)
            n[exports.JELLY_NODE_ID] = nextNodeID++;
    }
    const moduleLoc = { start: { line: 0, column: 0 }, end: { line: 0, column: 0 }, module, native: "%nodejs" };
    const moduleParams = new Map();
    (0, traverse_1.default)(ast, {
        Program(path) {
            const d = (0, types_1.variableDeclaration)("var", nodejs_1.MODULE_PARAMETERS.filter(p => path.scope.getBinding(p) === undefined).map(p => {
                const id = (0, types_1.identifier)(p);
                id.loc = moduleLoc;
                moduleParams.set(p, id);
                const d = (0, types_1.variableDeclarator)(id);
                d.loc = moduleLoc;
                return d;
            }));
            d.loc = moduleLoc;
            path.scope.registerDeclaration(path.pushContainer("body", d)[0]);
            path.stop();
        }
    });
    (0, traverse_1.default)(ast, {
        enter(path) {
            const n = path.node;
            register(n);
            if (!n.loc) {
                let p = path;
                while (!p.node.loc) {
                    (0, assert_1.default)(p.parentPath);
                    p = p.parentPath;
                }
                n.loc = { filename: ast.loc?.filename, start: p?.node.loc?.start, end: p?.node.loc?.end, nodeIndex: n[exports.JELLY_NODE_ID] };
            }
            if ((((0, types_1.isClassMethod)(n) || (0, types_1.isClassPrivateMethod)(n)) && n.kind === "constructor") ||
                ((0, types_1.isCallExpression)(n) && (0, types_1.isSuper)(n.callee) && isDummyConstructor(path.findParent(p => (0, types_1.isClassMethod)(p.node))?.node))) {
                const cls = (0, asthelpers_1.getClass)(path);
                (0, assert_1.default)(cls);
                n.loc = { filename: ast.loc?.filename, start: cls.loc?.start, end: cls.loc?.end };
                if ((0, types_1.isCallExpression)(n))
                    n.loc.end = n.loc.start;
            }
            else if (((0, types_1.isClassMethod)(n) || (0, types_1.isClassPrivateMethod)(n) || (0, types_1.isClassPrivateProperty)(n)) && n.static) {
                (0, assert_1.default)(n.loc && n.key.loc);
                n.loc.start = n.key.loc.start;
            }
            if (module && n.loc.module === undefined && n.loc.native === undefined)
                n.loc.module = module;
        }
    });
    return moduleParams;
}
//# sourceMappingURL=extras.js.map