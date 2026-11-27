"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.serializeReachable = serializeReachable;
exports.saveReachable = saveReachable;
const fs_1 = require("fs");
const logger_1 = __importDefault(require("../misc/logger"));
function serializeReachable(packages, modules) {
    const seenPkg = new Set();
    const outPackages = [];
    for (const p of packages) {
        const ver = p.version || undefined;
        const key = `${p.name}@${ver ?? ""}`;
        if (seenPkg.has(key))
            continue;
        seenPkg.add(key);
        const entry = { name: p.name };
        if (ver !== undefined)
            entry.version = ver;
        outPackages.push(entry);
    }
    const outModules = [];
    for (const m of modules) {
        const entry = { moduleName: m.moduleName };
        if (m.package) {
            const ver = m.package.version || undefined;
            const pkg = { name: m.package.name };
            if (ver !== undefined)
                pkg.version = ver;
            entry.package = pkg;
        }
        outModules.push(entry);
    }
    return { packages: outPackages, modules: outModules };
}
function saveReachable(solver, path) {
    const g = solver.globalState;
    const packages = Array.from(g.packageInfos.values());
    const modules = [];
    for (const m of g.moduleInfos.values()) {
        if (m.packageInfo.isEntry)
            continue;
        modules.push({
            moduleName: m.getOfficialName(),
            package: { name: m.packageInfo.name, version: m.packageInfo.version },
        });
    }
    for (const dm of g.dummyModuleInfos.values()) {
        modules.push({ moduleName: dm.getOfficialName() });
    }
    const json = JSON.stringify(serializeReachable(packages, modules), null, 2);
    (0, fs_1.writeFileSync)(path, json);
    logger_1.default.info(`Reachable packages and modules written to ${path}`);
}
//# sourceMappingURL=reachablefile.js.map