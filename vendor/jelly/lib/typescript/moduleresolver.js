"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.TSModuleResolver = void 0;
const path = __importStar(require("path"));
const typescript_1 = __importDefault(require("typescript"));
class TSModuleResolver {
    projects = new Map();
    fileToConfig = new Map();
    results = new Map();
    canonical = typescript_1.default.sys.useCaseSensitiveFileNames ?
        (s) => s :
        (s) => s.toLowerCase();
    resolveModuleName(spec, file) {
        const abs = path.resolve(file);
        const key = `${abs}::${spec}`;
        const cached = this.results.get(key);
        if (cached)
            return cached;
        const project = this.getProject(abs);
        const res = typescript_1.default.resolveModuleName(spec, abs, project.options, project.host, project.cache).resolvedModule;
        if (!res)
            throw new Error(`Cannot resolve "${spec}" from "${file}"`);
        this.results.set(key, res.resolvedFileName);
        return res.resolvedFileName;
    }
    getProject(file) {
        const configPath = this.getConfigPath(file);
        const key = configPath ?? "__no_config__";
        const existing = this.projects.get(key);
        if (existing)
            return existing;
        const { options, configDir } = configPath ?
            this.loadTsConfig(configPath) :
            { options: {}, configDir: typescript_1.default.sys.getCurrentDirectory() };
        const host = {
            ...typescript_1.default.sys,
            fileExists: (fn) => {
                if (fn.endsWith(".d.ts"))
                    return false;
                if (fn.includes(`${path.sep}node_modules${path.sep}`))
                    if (/\.(ts|tsx|mts|cts)$/.test(fn))
                        return false;
                return typescript_1.default.sys.fileExists(fn);
            }
        };
        const cache = typescript_1.default.createModuleResolutionCache(configDir, this.canonical, options);
        const project = { options, cache, host, configDir };
        this.projects.set(key, project);
        return project;
    }
    getConfigPath(file) {
        const cached = this.fileToConfig.get(file);
        if (cached !== undefined)
            return cached;
        const dir = path.dirname(file);
        const found = typescript_1.default.findConfigFile(dir, typescript_1.default.sys.fileExists) ?? null;
        this.fileToConfig.set(file, found);
        return found;
    }
    loadTsConfig(configPath) {
        const configDir = path.dirname(configPath);
        const loaded = typescript_1.default.readConfigFile(configPath, typescript_1.default.sys.readFile);
        if (loaded.error)
            throw new Error(typescript_1.default.formatDiagnostics([loaded.error], {
                getCanonicalFileName: this.canonical,
                getCurrentDirectory: typescript_1.default.sys.getCurrentDirectory,
                getNewLine: () => typescript_1.default.sys.newLine
            }));
        const parsed = typescript_1.default.parseJsonConfigFileContent(loaded.config, typescript_1.default.sys, configDir);
        return { options: parsed.options, configDir };
    }
}
exports.TSModuleResolver = TSModuleResolver;
//# sourceMappingURL=moduleresolver.js.map