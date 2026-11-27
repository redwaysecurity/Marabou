"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.initialize = initialize;
exports.resolve = resolve;
exports.load = load;
const module_1 = __importDefault(require("module"));
const options_1 = require("../options");
const path_1 = require("path");
const sandbox_1 = require("./sandbox");
const moduleresolver_1 = require("../typescript/moduleresolver");
const node_url_1 = require("node:url");
const transform_1 = require("./transform");
const files_1 = require("../misc/files");
const url_1 = require("url");
const tsModuleResolver = new moduleresolver_1.TSModuleResolver();
let port2;
async function initialize({ opts, port2: p2 }) {
    (0, options_1.setOptions)(opts);
    port2 = p2;
}
async function resolve(specifier, context, nextResolve) {
    if (context.parentURL === `file://${__dirname}/approx.js`)
        context.parentURL = undefined;
    log("verbose", `Resolving ${specifier}${context.parentURL ? ` from ${context.parentURL}` : " (entry)"}`);
    const str = specifier.startsWith("node:") ? specifier.substring(5) : specifier;
    if (module_1.default.isBuiltin(str) && !sandbox_1.WHITELISTED.has(str))
        return {
            format: "commonjs",
            url: `node:${str}`,
            shortCircuit: true
        };
    if (context.parentURL && context.parentURL.startsWith("file://") && str.startsWith(".") &&
        [".ts", ".tsx", ".mts", ".cts"].includes((0, path_1.extname)(context.parentURL))) {
        const parentFile = (0, node_url_1.fileURLToPath)(context.parentURL);
        const r = tsModuleResolver.resolveModuleName(specifier, parentFile);
        log("debug", `Resolved as TypeScript: ${r}`);
        try {
            return {
                format: "module",
                url: (0, url_1.pathToFileURL)(r).toString(),
                shortCircuit: true
            };
        }
        catch (ex) {
            log("verbose", `TypeScript module resolution failed: ${ex}`);
        }
    }
    return nextResolve(str);
}
function transformModule(filename, code) {
    if (!filename.startsWith(options_1.options.basedir)) {
        log("verbose", `Ignoring module outside basedir: ${filename}`);
        return "";
    }
    try {
        (0, transform_1.checkFile)(filename);
    }
    catch (err) {
        log("error", String(err));
        return "";
    }
    const result = (0, transform_1.approxTransform)(code, filename, "module", log);
    if (!result)
        return "";
    port2.postMessage({
        type: "metadata",
        numStaticFunctions: result.numStaticFunctions,
        staticRequires: [...result.staticRequires],
        filename,
        codeSize: code.length
    });
    return result.transformed;
}
async function load(url, context, nextLoad) {
    try {
        const ext = (0, path_1.extname)(url);
        if ([".ts", ".tsx", ".mts", ".cts", ".jsx"].includes(ext))
            context.format = "module";
        else if (ext === "" && url.startsWith("file://") && (0, files_1.isShebang)((0, node_url_1.fileURLToPath)(url)))
            context.format = "commonjs";
        const sandboxedBuiltin = url.startsWith("node:");
        log("verbose", `Loading ${url} (ESM loader, format: ${sandboxedBuiltin ? "sandboxed builtin" : context.format})`);
        const res = await nextLoad(url, context);
        if (sandboxedBuiltin) {
            const m = url.substring(5);
            log("verbose", `Intercepting import "${m}"`);
            res.source = `const m = globalThis.${transform_1.PREFIX}builtin["${m}"];`;
            for (const p of Object.getOwnPropertyNames(require(m)))
                res.source += `module.exports["${p}"] = m["${p}"];`;
            return res;
        }
        if (res.format === "builtin" || res.format === "commonjs" || res.format === "json")
            return res;
        if (res.format !== "module")
            log("warn", `Ignoring ${url} (format: ${res.format})`);
        else if (!url.startsWith("file://"))
            log("error", `Error: Unsupported URL scheme ${url}`);
        else if (!(res.source instanceof Uint8Array))
            log("error", `Error: Unexpected source type for ${url}`);
        else {
            const filename = (0, node_url_1.fileURLToPath)(url);
            const source = new TextDecoder().decode(res.source);
            const transformed = transformModule(filename, source);
            return {
                format: "module",
                shortCircuit: true,
                source: transformed
            };
        }
    }
    catch (err) {
        log("error", `Suppressed exception at module load: ${err instanceof Error ? err.stack : err}`);
    }
    return {
        format: "commonjs",
        shortCircuit: true,
        source: `module.exports = ${transform_1.PREFIX}proxy`
    };
}
function log(level, str) {
    port2.postMessage({ type: "log", level, str });
}
//# sourceMappingURL=hooks.js.map