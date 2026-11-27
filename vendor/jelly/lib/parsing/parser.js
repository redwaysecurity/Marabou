"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.parseAndDesugar = parseAndDesugar;
const logger_1 = __importDefault(require("../misc/logger"));
const core_1 = require("@babel/core");
const parser_1 = require("@babel/parser");
const extras_1 = require("./extras");
const astcache_1 = require("./astcache");
const transformOptions = [false, true].map((fragmentStateDefined) => (0, core_1.loadOptions)({
    cloneInputAst: false,
    plugins: [
        extras_1.replaceTypeScriptImportExportAssignmentsAndAddConstructors,
        ['@babel/plugin-transform-typescript', {
                onlyRemoveTypeImports: fragmentStateDefined,
                allowDeclareFields: fragmentStateDefined,
            }],
        ['@babel/plugin-transform-template-literals', { loose: true }]
    ],
    cwd: __dirname,
    babelrc: false,
    configFile: false,
    browserslistConfigFile: false,
    ast: true,
    code: false,
}));
function parseAndDesugar(str, file, f) {
    const cached = (0, astcache_1.loadCachedAst)(str, file, f !== undefined);
    if (cached)
        return cached;
    astcache_1.astCacheStats.misses++;
    let originalAst;
    try {
        const options = {
            sourceFilename: file,
            allowImportExportEverywhere: true,
            allowAwaitOutsideFunction: true,
            allowReturnOutsideFunction: true,
            allowSuperOutsideMethod: true,
            allowUndeclaredExports: true,
            errorRecovery: true,
            attachComment: false,
            createParenthesizedExpressions: true,
            sourceType: "unambiguous",
            tokens: true,
            plugins: [
                "typescript",
                "exportDefaultFrom",
                ["decorators", { decoratorsBeforeExport: false }]
            ]
        };
        try {
            originalAst = (0, parser_1.parse)(str, options);
        }
        catch (e) {
            if (logger_1.default.isVerboseEnabled())
                logger_1.default.verbose(`Parse error for ${file}${e instanceof Error ? `: ${e.message}` : ""}, retrying with JSX and Flow enabled`);
            options.plugins.push("jsx");
            if (file.endsWith(".jsx") || file.endsWith(".js")) {
                options.plugins.push("flow");
                options.plugins.splice(options.plugins?.indexOf("typescript"), 1);
            }
            originalAst = (0, parser_1.parse)(str, options);
        }
    }
    catch (e) {
        f?.error(`Unrecoverable parse error for ${file}${e instanceof Error ? `: ${e.message}` : ""}`);
        return null;
    }
    let res;
    const p = Error.prepareStackTrace;
    const cw = console.warn;
    console.warn = function () { };
    try {
        const opts = transformOptions[f ? 1 : 0];
        res = (0, core_1.transformFromAstSync)(originalAst, str, logger_1.default.isDebugEnabled() ? { ...opts, code: true } : opts);
    }
    catch (e) {
        f?.error(`Babel transformation failed for ${file}${e instanceof Error ? `: ${e.message}` : ""}`);
        return null;
    }
    finally {
        Error.prepareStackTrace = p;
        console.warn = cw;
    }
    if (!res) {
        f?.error(`Babel transformation failed silently for ${file}`);
        return null;
    }
    if (res.code)
        if (logger_1.default.isDebugEnabled())
            logger_1.default.debug("Desugared code:\n" + res.code);
    (0, astcache_1.storeCachedAst)(str, file, f !== undefined, res.ast);
    return res.ast;
}
//# sourceMappingURL=parser.js.map