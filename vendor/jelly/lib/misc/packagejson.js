"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.findPackageJson = findPackageJson;
exports.getPackageJsonInfo = getPackageJsonInfo;
const util_1 = require("./util");
const path_1 = require("path");
const fs_1 = require("fs");
const logger_1 = __importDefault(require("./logger"));
const options_1 = require("../options");
const files_1 = require("./files");
function findPackageJson(file) {
    let dir = (0, files_1.isDir)(file) ? file : (0, path_1.dirname)(file);
    while (true) {
        if (options_1.options.basedir && !dir.startsWith(options_1.options.basedir))
            return undefined;
        const parentDir = (0, path_1.dirname)(dir);
        const packageJson = (0, path_1.resolve)(dir, "package.json");
        if ((0, fs_1.existsSync)(packageJson)) {
            let ok = true;
            if (dir.includes("node_modules")) {
                const b = (0, path_1.basename)(parentDir);
                ok = b === "node_modules" || (b.startsWith("@") && (0, path_1.basename)((0, path_1.dirname)(parentDir)) === "node_modules");
            }
            if (ok)
                return { packageJson, dir };
            else
                logger_1.default.verbose(`Ignoring ${packageJson} in search for package.json`);
        }
        if (parentDir === dir)
            return undefined;
        dir = parentDir;
    }
}
function parsePackageJson(packageJson) {
    return JSON.parse((0, fs_1.readFileSync)(packageJson, { encoding: "utf8" }));
}
function getPackageJsonInfo(tofile) {
    let packagekey, name, version, main, dir, exports;
    const p = findPackageJson(tofile);
    let f;
    if (p) {
        try {
            f = parsePackageJson(p.packageJson);
        }
        catch {
            logger_1.default.warn(`Unable to parse ${p.packageJson}`);
        }
    }
    if (p && f) {
        dir = p.dir;
        if (typeof f === "object" && "name" in f && typeof f.name === "string")
            name = f.name;
        else {
            logger_1.default.verbose(`Package name missing in ${p.packageJson}`);
            name = "<anonymous>";
        }
        if (typeof f === "object" && "version" in f && typeof f.version === "string")
            version = f.version;
        else
            logger_1.default.verbose(`Package version missing in ${p.packageJson}`);
        packagekey = `${name}@${version ?? "?"}`;
        if (typeof f === "object" && "main" in f && typeof f.main === "string") {
            try {
                main = (0, path_1.relative)(dir, require.resolve("./".includes(f.main[0]) ? f.main : "./" + f.main, { paths: [dir] }));
            }
            catch {
                logger_1.default.verbose(`Unable to locate package main file '${f.main}' at ${dir}`);
                main = undefined;
            }
        }
        if (typeof f === "object" && "exports" in f) {
            const patterns = [];
            let valid = true;
            const queue = [f.exports];
            while (queue.length > 0) {
                const exp = queue.pop();
                if (typeof exp === "string") {
                    if (exp === "./") {
                        patterns.length = 0;
                        patterns.push(".*");
                        break;
                    }
                    else if (exp.startsWith("./")) {
                        const path = exp.substring(2);
                        patterns.push(path.endsWith("/") ?
                            (0, util_1.escapeRegExp)(path) + ".*" :
                            (0, util_1.escapeRegExp)(path).replaceAll("\\*", "[^/]*"));
                    }
                    else {
                        valid = false;
                        logger_1.default.warn(`Warning: Non-relative export (${exp}) found in ${p.packageJson}`);
                        break;
                    }
                }
                else if (Array.isArray(exp))
                    (0, util_1.pushAll)(exp, queue);
                else if (exp === null)
                    logger_1.default.warn(`Warning: Unsupported negative exports pattern found in ${p.packageJson}`);
                else if (typeof exp === "object")
                    (0, util_1.pushAll)(Object.values(exp), queue);
                else {
                    valid = false;
                    logger_1.default.warn(`Warning: Invalid export (${exp}) found in ${p.packageJson}`);
                    break;
                }
            }
            if (valid)
                exports = new RegExp("^(" + patterns.join("|") + ")$");
        }
    }
    else {
        name = "<main>";
        packagekey = "<unknown>";
        dir = process.cwd();
    }
    return { packagekey, name, version, main, dir, exports };
}
//# sourceMappingURL=packagejson.js.map