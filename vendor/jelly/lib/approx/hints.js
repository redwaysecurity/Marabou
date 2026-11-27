"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.Hints = void 0;
const util_1 = require("../misc/util");
const patching_1 = require("./patching");
const fs_1 = require("fs");
const files_1 = require("../misc/files");
const logger_1 = __importDefault(require("../misc/logger"));
class Hints {
    modules = [];
    moduleIndex = new Map();
    functions = new Set();
    reads = new Map();
    writes = new Map();
    requires = new Map();
    evals = new Map();
    addModule(m) {
        return (0, util_1.getOrSet)(this.moduleIndex, m, () => {
            this.modules.push(m);
            return this.modules.length - 1;
        });
    }
    addFunction(f) {
        this.functions.add(f);
    }
    addReadHint(h) {
        if (patching_1.APPROX_READ)
            (0, util_1.mapArrayAddNoDuplicates)(h.loc, h, this.reads, (v1, v2) => v1.prop === v2.prop && v1.valLoc === v2.valLoc && v1.valType === v2.valType);
    }
    addWriteHint(h) {
        if (patching_1.APPROX_WRITE)
            (0, util_1.mapArrayAddNoDuplicates)(h.loc, h, this.writes, (v1, v2) => v1.type === v2.type && v1.baseLoc === v2.baseLoc && v1.baseType === v2.baseType &&
                v1.prop === v2.prop && v1.valLoc === v2.valLoc && v1.valType === v2.valType);
    }
    addRequireHint(h) {
        (0, util_1.mapArrayAddNoDuplicates)(h.loc, h, this.requires, (v1, v2) => v1.str === v2.str);
    }
    addEvalHint(h) {
        (0, util_1.mapArrayAddNoDuplicates)(h.loc, h, this.evals, (v1, v2) => v1.str === v2.str);
    }
    add(newHints) {
        const moduleReindex = new Map();
        for (const [i, s] of newHints.modules.entries())
            moduleReindex.set(i, this.addModule(s));
        const convert = (loc) => `${moduleReindex.get(parseInt(loc))}${loc.substring(loc.indexOf(":"))}`;
        for (const f of newHints.functions)
            this.addFunction(convert(f));
        for (const { loc, prop, valLoc, valType } of newHints.reads) {
            this.addReadHint({
                loc: convert(loc),
                prop,
                valLoc: convert(valLoc),
                valType
            });
        }
        for (const { type, loc, baseLoc, baseType, prop, valLoc, valType } of newHints.writes) {
            this.addWriteHint({
                type,
                loc: convert(loc),
                baseLoc: convert(baseLoc),
                baseType,
                prop,
                valLoc: convert(valLoc),
                valType
            });
        }
        for (const { loc, str } of newHints.requires)
            this.addRequireHint({
                loc: convert(loc),
                str
            });
        for (const { loc, str } of newHints.evals)
            this.addEvalHint({
                loc: convert(loc),
                str
            });
    }
    toJSON() {
        return {
            modules: this.modules,
            functions: Array.from(this.functions),
            reads: Array.from(this.reads.values()).flat(),
            writes: Array.from(this.writes.values()).flat(),
            requires: Array.from(this.requires.values()).flat(),
            evals: Array.from(this.evals.values()).flat()
        };
    }
    saveToFile(file) {
        const fd = (0, fs_1.openSync)(file, "w");
        (0, files_1.writeStreamedStringify)(this.toJSON(), fd);
        (0, fs_1.closeSync)(fd);
        logger_1.default.info(`Approximate interpretation hints written to ${file}`);
    }
    clearHints() {
        this.reads.clear();
        this.writes.clear();
        this.requires.clear();
        this.evals.clear();
    }
}
exports.Hints = Hints;
//# sourceMappingURL=hints.js.map