"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.FunctionInfo = exports.DummyModuleInfo = exports.ModuleInfo = exports.PackageInfo = void 0;
exports.normalizeModuleName = normalizeModuleName;
const util_1 = require("../misc/util");
const path_1 = require("path");
class PackageInfo {
    name;
    version;
    main;
    dir;
    exports;
    isEntry;
    modules = new Map;
    directDependencies = new Set;
    constructor(name, version, main, dir, exports, isEntry) {
        this.name = name;
        this.version = version;
        this.main = main;
        this.dir = dir;
        this.exports = exports;
        this.isEntry = isEntry;
    }
    toString() {
        return `${this.name}${this.version ? `@${this.version}` : ""}`;
    }
}
exports.PackageInfo = PackageInfo;
function normalizeModuleName(s) {
    return (s.endsWith("/index.js") || s.endsWith("\\index.js")) ? s.substring(0, s.length - 9) :
        s.endsWith(".js") ? s.substring(0, s.length - 3) :
            s.endsWith(".mjs") ? s.substring(0, s.length - 4) : s;
}
class ModuleInfo {
    relativePath;
    packageInfo;
    isEntry;
    isIncluded;
    functions = new Set;
    loc;
    hash;
    directDependents = new Set;
    constructor(relativePath, packageInfo, isEntry, isIncluded) {
        this.relativePath = relativePath;
        this.packageInfo = packageInfo;
        this.isEntry = isEntry;
        this.isIncluded = isIncluded;
        this.hash = (0, util_1.strHash)(this.toString());
    }
    toString() {
        return `${this.packageInfo}:${this.relativePath}`;
    }
    getPath() {
        return `${this.packageInfo.dir}${path_1.sep}${this.relativePath}`;
    }
    getOfficialName() {
        if (this.relativePath === this.packageInfo.main)
            return this.packageInfo.name;
        return normalizeModuleName(`${this.packageInfo.name}/${this.relativePath}`);
    }
}
exports.ModuleInfo = ModuleInfo;
class DummyModuleInfo {
    requireName;
    normalizedRequireName;
    constructor(requireName) {
        this.requireName = requireName;
        this.normalizedRequireName = normalizeModuleName(requireName);
    }
    toString() {
        return `${this.normalizedRequireName}[unresolved]`;
    }
    getOfficialName() {
        return this.normalizedRequireName;
    }
}
exports.DummyModuleInfo = DummyModuleInfo;
class FunctionInfo {
    name;
    loc;
    moduleInfo;
    isDummyConstructor;
    functions = new Set;
    get packageInfo() {
        return this.moduleInfo.packageInfo;
    }
    constructor(name, loc, moduleInfo, isDummyConstructor) {
        this.name = name;
        this.loc = loc;
        this.moduleInfo = moduleInfo;
        this.isDummyConstructor = isDummyConstructor;
    }
    toString() {
        return `${this.moduleInfo}:${(0, util_1.locationToString)(this.loc)}:${this.name ?? "<anonymous>"}`;
    }
}
exports.FunctionInfo = FunctionInfo;
//# sourceMappingURL=infos.js.map