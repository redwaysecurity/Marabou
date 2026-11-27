"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.expand = expand;
exports.isShebang = isShebang;
exports.isLocalRequire = isLocalRequire;
exports.isAbsoluteModuleName = isAbsoluteModuleName;
exports.packageNameOfSpecifier = packageNameOfSpecifier;
exports.resolveModule = resolveModule;
exports.autoDetectBaseDir = autoDetectBaseDir;
exports.codeFromLocation = codeFromLocation;
exports.writeStreamedStringify = writeStreamedStringify;
exports.isFile = isFile;
exports.isDir = isDir;
exports.readJSON = readJSON;
const fs_1 = require("fs");
const path_1 = require("path");
const module_1 = __importDefault(require("module"));
const options_1 = require("../options");
const micromatch_1 = __importDefault(require("micromatch"));
const util_1 = require("./util");
const logger_1 = __importDefault(require("./logger"));
const stringify2stream_1 = __importDefault(require("stringify2stream"));
const packagejson_1 = require("./packagejson");
const url_1 = require("url");
const esm_1 = require("./esm");
const assert_1 = __importDefault(require("assert"));
function expand(paths) {
    if (typeof paths === "string")
        paths = [paths];
    const res = [];
    const visited = new Set();
    for (const path of paths)
        for (const e of expandRec((0, path_1.resolve)(path), false, visited))
            res.push(e);
    if (options_1.options.excludeEntries)
        return micromatch_1.default.not(res, options_1.options.excludeEntries);
    else
        return res;
}
function* expandRec(path, sub, visited) {
    try {
        path = (0, fs_1.realpathSync)(path);
        if (visited.has(path))
            return;
        visited.add(path);
        const stat = (0, fs_1.statSync)(path);
        const inNodeModules = options_1.options.library || path.includes("node_modules");
        if (stat.isDirectory()) {
            const base = (0, path_1.basename)(path);
            if (!sub || !(["node_modules", ".git", ".yarn"].includes(base) ||
                (inNodeModules &&
                    (options_1.options.skipTests && ["test", "spec", "__test__"].includes(base))) ||
                (!inNodeModules &&
                    ["out", "build", "dist", "generated", "compiled"].includes(base)))) {
                const files = (0, fs_1.readdirSync)(path);
                if (!sub || inNodeModules || !files.includes("package.json"))
                    for (const file of files.map(f => (0, path_1.resolve)(path, f)).sort((f1, f2) => {
                        return (isDir(f1) ? 1 : 0) - (isDir(f2) ? 1 : 0) || f1.localeCompare(f2);
                    }))
                        yield* expandRec(file, true, visited);
                else
                    (sub ? logger_1.default.debug : logger_1.default.warn)(`Skipping directory ${path}`);
            }
            else
                (sub ? logger_1.default.debug : logger_1.default.warn)(`Skipping directory ${path}`);
        }
        else if (stat.isFile() &&
            !path.endsWith(".d.ts") &&
            (!inNodeModules || !((options_1.options.skipTests && (path.endsWith(".spec.js") || path.endsWith(".test.js"))))) &&
            (path.endsWith(".js") || path.endsWith(".es") || path.endsWith(".mjs") || path.endsWith(".cjs") ||
                ((!inNodeModules || !sub) && (path.endsWith(".jsx") || path.endsWith(".ts") || path.endsWith(".tsx") || path.endsWith(".mts") || path.endsWith(".cts") ||
                    (!inNodeModules && isShebang(path))))))
            yield (0, path_1.relative)(options_1.options.basedir, path);
        else
            (sub ? logger_1.default.debug : logger_1.default.warn)(`Skipping file ${path}, doesn't look like a JavaScript/TypeScript file`);
    }
    catch {
        logger_1.default.error(`Error: Unable to read ${path}`);
    }
}
function isShebang(path) {
    const fd = (0, fs_1.openSync)(path, 'r');
    const buf = Buffer.alloc(256);
    (0, fs_1.readSync)(fd, buf, 0, buf.length, 0);
    (0, fs_1.closeSync)(fd);
    const str = buf.toString('utf8');
    return str.startsWith("#!") && str.substring(0, str.indexOf("\n")).includes("node");
}
function isLocalRequire(str) {
    return str.startsWith("./") || str.startsWith("../");
}
function isAbsoluteModuleName(str) {
    return !"./#".includes(str[0]);
}
function packageNameOfSpecifier(str) {
    const parts = str.split("/");
    return str.startsWith("@") && parts.length > 1 ? `${parts[0]}/${parts[1]}` : parts[0];
}
function resolveModule(mode, str, file, a) {
    if (str[0] === "/")
        throw new Error("Ignoring absolute module path");
    let filepath;
    if ([".ts", ".tsx", ".mts", ".cts"].includes((0, path_1.extname)(file))) {
        try {
            filepath = a.tsModuleResolver.resolveModuleName(str, file);
        }
        catch (e) {
            logger_1.default.debug(`TypeScript resolver failed to resolve '${str}' from ${file}: ${e}`);
            throw new Error("TypeScript");
        }
    }
    else
        switch (mode) {
            case "commonjs":
                try {
                    filepath = module_1.default.createRequire(file).resolve(str);
                }
                catch (e) {
                    logger_1.default.debug(`CommonJS resolver failed to resolve '${str}' from ${file}: ${e}`);
                    throw new Error("CommonJS");
                }
                break;
            case "module":
                try {
                    const r = (0, esm_1.resolveESM)(str, (0, url_1.pathToFileURL)(file).href);
                    if (r.startsWith("file:"))
                        filepath = (0, url_1.fileURLToPath)(r);
                    else {
                        logger_1.default.debug(`Ignoring unexpected URL from resolveESM: ${str} ${file} -> ${r}`);
                        return undefined;
                    }
                }
                catch (e) {
                    logger_1.default.debug(`ESM resolver failed to resolve '${str}' from ${file}: ${e}`);
                    try {
                        filepath = module_1.default.createRequire(file).resolve(str);
                    }
                    catch {
                        throw new Error("ESM");
                    }
                }
                break;
            default:
                mode;
                assert_1.default.fail();
        }
    if (filepath.endsWith(".json")) {
        logger_1.default.debug(`Skipping JSON file '${filepath}'`);
        return undefined;
    }
    if (filepath.endsWith(".node")) {
        logger_1.default.debug(`Skipping binary addon file '${filepath}'`);
        return undefined;
    }
    if (filepath.endsWith(".d.ts") || ![".js", ".jsx", ".es", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"].includes((0, path_1.extname)(filepath))) {
        logger_1.default.debug(`Skipping module with unrecognized extension '${filepath}'`);
        return undefined;
    }
    if (options_1.options.excludeEntries &&
        a.getModuleInfo(file).packageInfo.isEntry &&
        micromatch_1.default.isMatch(filepath, options_1.options.excludeEntries))
        return undefined;
    if (logger_1.default.isDebugEnabled())
        logger_1.default.debug(`Module '${str}' loaded by ${file} resolved to: ${filepath}`);
    return (0, fs_1.realpathSync)(filepath);
}
function autoDetectBaseDir(paths) {
    if (options_1.options.basedir) {
        if (!isDir(options_1.options.basedir)) {
            logger_1.default.info(`Error: basedir ${options_1.options.basedir} is not a directory, aborting`);
            return false;
        }
        return true;
    }
    if (paths.length === 0)
        return true;
    const t = (0, packagejson_1.findPackageJson)((0, util_1.longestCommonPrefix)(paths.map(p => {
        const p2 = (0, path_1.resolve)(process.cwd(), p);
        return isDir(p2) ? p2 : (0, path_1.dirname)(p2);
    })));
    if (!t) {
        logger_1.default.info("Can't auto-detect basedir, package.json not found (use option -b), aborting");
        return false;
    }
    options_1.options.basedir = t.dir;
    const i = options_1.options.basedir.lastIndexOf(`${path_1.sep}node_modules${path_1.sep}`);
    if (i !== -1)
        options_1.options.basedir = (0, path_1.resolve)(options_1.options.basedir.substring(0, i), "node_modules");
    logger_1.default.verbose(`Basedir auto-detected: ${options_1.options.basedir}`);
    return true;
}
const codeCache = new Map();
function codeFromLocation(loc) {
    if (!loc)
        return "-";
    const locStr = (0, util_1.locationToStringWithFileAndEnd)(loc, true);
    let content = codeCache.get(locStr);
    if (!content) {
        content = "";
        if (loc && loc.module) {
            const fileContent = (0, fs_1.readFileSync)(loc.module.getPath()).toString().split(/\r?\n/);
            let startRecord = false;
            for (let i = loc.start.line; i <= loc.end.line; i++) {
                const currLine = fileContent[i - 1];
                for (let j = 0; j < currLine.length; j++) {
                    if (i === loc.start.line && loc.start.column === j)
                        startRecord = true;
                    if (i === loc.end.line && j === loc.end.column) {
                        startRecord = false;
                        break;
                    }
                    if (startRecord)
                        content += currLine.charAt(j);
                }
            }
            content = content.replaceAll(/\s+/g, " ");
            if (content.length > 50)
                content = `${content.substring(0, 20)}...${content.substring(content.length - 20)}`;
        }
        codeCache.set(locStr, content);
    }
    return content;
}
function writeStreamedStringify(value, fd, replacer, space) {
    (0, stringify2stream_1.default)(value, (chunk) => {
        if (chunk)
            (0, fs_1.writeSync)(fd, chunk);
    }, replacer, space);
}
function isFile(p) {
    try {
        return (0, fs_1.statSync)(p).isFile();
    }
    catch {
        return false;
    }
}
function isDir(p) {
    try {
        return (0, fs_1.statSync)(p).isDirectory();
    }
    catch {
        return false;
    }
}
function readJSON(p) {
    try {
        return JSON.parse(String((0, fs_1.readFileSync)(p, "utf8")));
    }
    catch {
        return null;
    }
}
//# sourceMappingURL=files.js.map