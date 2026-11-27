"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.findModules = findModules;
const types_1 = require("@babel/types");
const traverse_1 = __importDefault(require("@babel/traverse"));
const module_1 = __importDefault(require("module"));
const asthelpers_1 = require("../misc/asthelpers");
function findModules(ast, f, moduleInfo) {
    function loadModule(mode, str, path) {
        if (!module_1.default.isBuiltin(str))
            f.loadModule(mode, str, path, moduleInfo);
    }
    (0, traverse_1.default)(ast, {
        CallExpression(path) {
            const imp = (0, types_1.isImport)(path.node.callee);
            if ((imp || ((0, types_1.isIdentifier)(path.node.callee) &&
                path.node.callee.name === "require" &&
                !path.scope.getBinding(path.node.callee.name))) &&
                path.node.arguments.length >= 1) {
                const str = (0, asthelpers_1.getConstantString)(path.get("arguments.0"));
                if (str)
                    loadModule(imp ? "module" : "commonjs", str, path);
                else
                    f.warnUnsupported(path.node, "Unhandled 'require'");
            }
        },
        ImportDeclaration(path) {
            loadModule("module", path.node.source.value, path);
        },
        ExportAllDeclaration(path) {
            loadModule("module", path.node.source.value, path);
        },
        ExportNamedDeclaration(path) {
            if (path.node.source)
                loadModule("module", path.node.source.value, path);
        }
    });
}
//# sourceMappingURL=modulefinder.js.map