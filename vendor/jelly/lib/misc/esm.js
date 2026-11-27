"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.resolveESM = resolveESM;
const node_path_1 = __importDefault(require("node:path"));
const node_url_1 = require("node:url");
const node_fs_1 = require("node:fs");
const node_module_1 = require("node:module");
const files_1 = require("./files");
const packageJSONCache = new Map();
const resolveCache = new Map();
function getPackageJSON(pkgJsonPath) {
    const cached = packageJSONCache.get(pkgJsonPath);
    if (cached !== undefined)
        return cached;
    const data = (0, files_1.readJSON)(pkgJsonPath);
    packageJSONCache.set(pkgJsonPath, data);
    return data;
}
function lookupPackageScope(url) {
    let dir = url.startsWith("file:") ? (0, node_url_1.fileURLToPath)(url) : url;
    if ((0, files_1.isFile)(dir))
        dir = node_path_1.default.dirname(dir);
    while (true) {
        const pkgPath = node_path_1.default.join(dir, "package.json");
        if ((0, files_1.isFile)(pkgPath))
            return pkgPath;
        const parent = node_path_1.default.dirname(dir);
        if (parent === dir)
            return null;
        if (node_path_1.default.basename(dir) === "node_modules")
            return null;
        dir = parent;
    }
}
function patternKeyCompare(keyA, keyB) {
    const indexA = keyA.indexOf("*");
    const indexB = keyB.indexOf("*");
    const baseLenA = indexA === -1 ? keyA.length : indexA + 1;
    const baseLenB = indexB === -1 ? keyB.length : indexB + 1;
    if (baseLenA > baseLenB)
        return -1;
    if (baseLenB > baseLenA)
        return 1;
    if (indexA === -1)
        return 1;
    if (indexB === -1)
        return -1;
    if (keyA.length > keyB.length)
        return -1;
    if (keyB.length > keyA.length)
        return 1;
    return 0;
}
function packageTargetResolve(packageURL, target, patternMatch, isImports, conditions) {
    if (target === null)
        return undefined;
    if (typeof target === "string") {
        if (!target.startsWith("./")) {
            if (!isImports || target.startsWith("../") || target.startsWith("/"))
                throw new Error("Invalid package target");
            let isValidURL = false;
            try {
                new URL(target);
                isValidURL = true;
            }
            catch {
            }
            if (isValidURL)
                throw new Error("Invalid package target");
            if (patternMatch !== null)
                return packageResolve(target.replace(/\*/g, patternMatch), packageURL, conditions);
            return packageResolve(target, packageURL, conditions);
        }
        const invalidSegmentRegEx = /(^|\\|\/)((\.|%2e)(\.|%2e)?|(n|%6e|%4e)(o|%6f|%4f)(d|%64|%44)(e|%65|%45)(_|%5f)(m|%6d|%4d)(o|%6f|%4f)(d|%64|%44)(u|%75|%55)(l|%6c|%4c)(e|%65|%45)(s|%73|%53))(\\|\/|$)/i;
        const afterFirstSegment = target.slice(target.indexOf('/') + 1);
        if (invalidSegmentRegEx.test(afterFirstSegment))
            throw new Error("Invalid package target");
        if (patternMatch !== null) {
            const invalidSegmentRegEx = /(^|\\|\/)((\.|%2e)(\.|%2e)?|(n|%6e|%4e)(o|%6f|%4f)(d|%64|%44)(e|%65|%45)(_|%5f)(m|%6d|%4d)(o|%6f|%4f)(d|%64|%44)(u|%75|%55)(l|%6c|%4c)(e|%65|%45)(s|%73|%53))(\\|\/|$)/i;
            if (invalidSegmentRegEx.test(patternMatch))
                throw new Error("Invalid module specifier");
        }
        let resolvedTarget = target;
        if (patternMatch !== null)
            resolvedTarget = resolvedTarget.replace(/\*/g, patternMatch);
        const resolved = new URL(resolvedTarget, packageURL);
        const resolvedPath = (0, node_url_1.fileURLToPath)(resolved);
        const packagePath = (0, node_url_1.fileURLToPath)(packageURL);
        if (!resolvedPath.startsWith(packagePath))
            throw new Error("Invalid package target");
        if (!(0, files_1.isFile)(resolvedPath))
            return undefined;
        return resolved.href;
    }
    if (Array.isArray(target)) {
        if (target.length === 0)
            return undefined;
        let lastError = null;
        let lastResult;
        for (const item of target) {
            try {
                const resolved = packageTargetResolve(packageURL, item, patternMatch, isImports, conditions);
                if (resolved !== undefined)
                    return resolved;
                lastResult = resolved;
            }
            catch (e) {
                if (e.message && e.message.includes("Invalid package target")) {
                    lastError = e;
                    continue;
                }
                throw e;
            }
        }
        if (lastError)
            throw lastError;
        return lastResult;
    }
    if (typeof target === "object") {
        const keys = Object.keys(target);
        for (const key of keys)
            if (/^\d+$/.test(key))
                throw new Error("Invalid package configuration");
        for (const key of keys)
            if (key === "default" || conditions.includes(key)) {
                const resolved = packageTargetResolve(packageURL, target[key], patternMatch, isImports, conditions);
                if (resolved !== undefined)
                    return resolved;
            }
        return undefined;
    }
    throw new Error("Invalid package target");
}
function packageImportsExportsResolve(matchKey, matchObj, packageURL, isImports, conditions) {
    if (matchKey.endsWith("/") && matchKey !== "./")
        throw new Error("Invalid module specifier");
    if (typeof matchObj === "object" && matchObj !== null && matchKey in matchObj && !matchKey.includes("*")) {
        const target = matchObj[matchKey];
        return packageTargetResolve(packageURL, target, null, isImports, conditions);
    }
    const expansionKeys = Object.keys(matchObj).filter(k => {
        const firstIndex = k.indexOf("*");
        if (firstIndex === -1)
            return false;
        return k.lastIndexOf("*") === firstIndex;
    }).sort(patternKeyCompare);
    for (const expansionKey of expansionKeys) {
        const starIndex = expansionKey.indexOf("*");
        const patternBase = expansionKey.substring(0, starIndex);
        if (matchKey === patternBase || !matchKey.startsWith(patternBase))
            continue;
        const patternTrailer = expansionKey.substring(starIndex + 1);
        if (patternTrailer.length === 0 ||
            (matchKey.endsWith(patternTrailer) && matchKey.length >= expansionKey.length)) {
            const patternMatch = matchKey.substring(patternBase.length, matchKey.length - patternTrailer.length);
            const target = matchObj[expansionKey];
            return packageTargetResolve(packageURL, target, patternMatch, isImports, conditions);
        }
    }
    return undefined;
}
function packageImportsResolve(specifier, parentURL, conditions) {
    if (!specifier.startsWith("#"))
        throw new Error("Assertion failed: specifier must start with #");
    if (specifier === "#" || specifier.startsWith("#/"))
        throw new Error("Invalid module specifier");
    const packageJsonPath = lookupPackageScope(parentURL);
    if (packageJsonPath) {
        const packageJson = getPackageJSON(packageJsonPath);
        if (typeof packageJson === "object" && packageJson !== null && "imports" in packageJson) {
            const imports = packageJson.imports;
            if (typeof imports === "object" && imports !== null) {
                const packageURL = (0, node_url_1.pathToFileURL)(node_path_1.default.dirname(packageJsonPath) + "/").href;
                const resolved = packageImportsExportsResolve(specifier, imports, packageURL, true, conditions);
                if (resolved !== undefined)
                    return resolved;
            }
        }
    }
    throw new Error(`Package import not defined: "${specifier}"`);
}
function packageExportsResolve(packageURL, subpath, exports, conditions) {
    if (typeof exports === "object" && !Array.isArray(exports) && exports !== null) {
        const keys = Object.keys(exports);
        if (keys.some(k => k === ""))
            throw new Error("Invalid package configuration");
        const hasDot = keys.some(k => k.startsWith("."));
        const hasNonDot = keys.some(k => !k.startsWith("."));
        if (hasDot && hasNonDot)
            throw new Error("Invalid package configuration");
    }
    if (subpath === ".") {
        let mainExport = undefined;
        if (typeof exports === "string" || Array.isArray(exports)) {
            mainExport = exports;
        }
        else if (typeof exports === "object" && exports !== null) {
            const keys = Object.keys(exports);
            const hasDot = keys.some(k => k.startsWith("."));
            if (!hasDot)
                mainExport = exports;
            else if ("." in exports)
                mainExport = exports["."];
        }
        if (mainExport !== undefined) {
            const resolved = packageTargetResolve(packageURL, mainExport, null, false, conditions);
            if (resolved !== undefined)
                return resolved;
        }
    }
    else if (typeof exports === "object" && !Array.isArray(exports) && exports !== null) {
        const keys = Object.keys(exports);
        const allDot = keys.every(k => k.startsWith("."));
        if (allDot) {
            if (!subpath.startsWith("./"))
                throw new Error("Invalid module specifier");
            const resolved = packageImportsExportsResolve(subpath, exports, packageURL, false, conditions);
            if (resolved !== undefined && resolved !== null)
                return resolved;
        }
    }
    throw new Error("Package path not exported");
}
function packageSelfResolve(packageName, packageSubpath, parentURL, conditions) {
    const packageJsonPath = lookupPackageScope(parentURL);
    if (!packageJsonPath)
        return undefined;
    const pjson = getPackageJSON(packageJsonPath);
    if (typeof pjson !== "object" || pjson === null || !("exports" in pjson) || pjson.exports === undefined)
        return undefined;
    if ("name" in pjson && pjson.name === packageName) {
        const packageURL = (0, node_url_1.pathToFileURL)(node_path_1.default.dirname(packageJsonPath) + "/").href;
        try {
            return packageExportsResolve(packageURL, packageSubpath, pjson.exports, conditions);
        }
        catch {
            return undefined;
        }
    }
    return undefined;
}
function packageResolve(specifier, parentURL, conditions) {
    if (specifier === "")
        throw new Error("Invalid module specifier");
    if ((0, node_module_1.isBuiltin)(specifier))
        return "node:" + specifier;
    let packageName;
    if (!specifier.startsWith("@")) {
        const firstSlash = specifier.indexOf("/");
        packageName = firstSlash === -1 ? specifier : specifier.substring(0, firstSlash);
    }
    else {
        if (!specifier.includes("/"))
            throw new Error("Invalid module specifier");
        const firstSlash = specifier.indexOf("/");
        const secondSlash = specifier.indexOf("/", firstSlash + 1);
        packageName = secondSlash === -1 ? specifier : specifier.substring(0, secondSlash);
    }
    if (packageName.startsWith(".") || packageName.includes("\\") || packageName.includes("%"))
        throw new Error("Invalid module specifier");
    const packageSubpath = "." + specifier.substring(packageName.length);
    const selfUrl = packageSelfResolve(packageName, packageSubpath, parentURL, conditions);
    if (selfUrl !== undefined)
        return selfUrl;
    let dir = parentURL.startsWith("file:") ? (0, node_url_1.fileURLToPath)(parentURL) : parentURL;
    if ((0, files_1.isFile)(dir))
        dir = node_path_1.default.dirname(dir);
    while (true) {
        const nodeModulesPath = node_path_1.default.join(dir, "node_modules", packageName);
        if ((0, files_1.isDir)(nodeModulesPath)) {
            const packageJsonPath = node_path_1.default.join(nodeModulesPath, "package.json");
            const packageURL = (0, node_url_1.pathToFileURL)(nodeModulesPath + "/").href;
            if ((0, files_1.isFile)(packageJsonPath)) {
                const pkg = getPackageJSON(packageJsonPath);
                if (typeof pkg == "object" && pkg !== null && "exports" in pkg && pkg.exports !== undefined) {
                    return packageExportsResolve(packageURL, packageSubpath, pkg.exports, conditions);
                }
            }
            if (packageSubpath === ".") {
                if ((0, files_1.isFile)(packageJsonPath)) {
                    const pkg = getPackageJSON(packageJsonPath);
                    if (typeof pkg == "object" && pkg !== null && "main" in pkg && typeof pkg.main === "string") {
                        const mainPath = node_path_1.default.join(nodeModulesPath, pkg.main);
                        if ((0, files_1.isFile)(mainPath))
                            return (0, node_url_1.pathToFileURL)(mainPath).href;
                    }
                }
                const indexPath = node_path_1.default.join(nodeModulesPath, "index.js");
                if ((0, files_1.isFile)(indexPath))
                    return (0, node_url_1.pathToFileURL)(indexPath).href;
            }
            else {
                const subpathFile = node_path_1.default.join(nodeModulesPath, packageSubpath.substring(2));
                if ((0, files_1.isFile)(subpathFile))
                    return (0, node_url_1.pathToFileURL)(subpathFile).href;
            }
        }
        const parent = node_path_1.default.dirname(dir);
        if (parent === dir)
            break;
        dir = parent;
    }
    throw new Error(`Cannot find package "${specifier}" from ${parentURL}`);
}
function resolveESM(specifier, parentURL) {
    const cacheKey = specifier + "\0" + parentURL;
    const cached = resolveCache.get(cacheKey);
    if (cached)
        return cached;
    const conditions = ["node", "import", "default"];
    let resolved;
    let parsed = null;
    try {
        parsed = new URL(specifier);
    }
    catch {
    }
    if (parsed !== null) {
        if (parsed.protocol === "node:")
            resolved = specifier;
        else if (parsed.protocol === "file:") {
            const href = parsed.href;
            if (href.includes("%2F") || href.includes("%2f") || href.includes("%5C") || href.includes("%5c"))
                throw new Error("Invalid module specifier: percent-encoded slash");
            const filePath = (0, node_url_1.fileURLToPath)(parsed);
            if ((0, files_1.isDir)(filePath))
                throw new Error("Unsupported directory import");
            if (!(0, files_1.isFile)(filePath))
                throw new Error(`Module not found: ${filePath}`);
            try {
                const realPath = (0, node_fs_1.realpathSync)(filePath);
                const realURL = (0, node_url_1.pathToFileURL)(realPath);
                if (parsed.search)
                    realURL.search = parsed.search;
                if (parsed.hash)
                    realURL.hash = parsed.hash;
                resolved = realURL.href;
            }
            catch {
                throw new Error(`Module not found: ${filePath}`);
            }
        }
        else if (parsed.protocol === "data:" || parsed.protocol === "http:" || parsed.protocol === "https:")
            resolved = parsed.href;
        else
            throw new Error(`Unsupported protocol: ${parsed.protocol}`);
    }
    else {
        if (specifier.startsWith("/") || specifier.startsWith("./") || specifier.startsWith("../")) {
            let absolutePath;
            if (specifier.startsWith("/"))
                absolutePath = specifier;
            else {
                const parentPath = parentURL.startsWith("file:") ? (0, node_url_1.fileURLToPath)(parentURL) : parentURL;
                const parentDir = (0, files_1.isFile)(parentPath) ? node_path_1.default.dirname(parentPath) : parentPath;
                absolutePath = node_path_1.default.resolve(parentDir, specifier);
            }
            if (!(0, files_1.isFile)(absolutePath))
                throw new Error(`File not found: ${absolutePath}`);
            resolved = (0, node_url_1.pathToFileURL)(absolutePath).href;
        }
        else if (specifier.startsWith("#"))
            resolved = packageImportsResolve(specifier, parentURL, conditions);
        else
            resolved = packageResolve(specifier, parentURL, conditions);
    }
    resolveCache.set(cacheKey, resolved);
    return resolved;
}
//# sourceMappingURL=esm.js.map