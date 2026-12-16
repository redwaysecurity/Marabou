"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.getResolutionMap = getResolutionMap;
const fs_1 = require("fs");
const options_1 = require("../options");
const logger_1 = __importDefault(require("./logger"));
let loadedFrom;
let loaded;
function getResolutionMap() {
    const file = options_1.options.resolutionMap;
    if (!file)
        return undefined;
    if (loadedFrom !== file) {
        loadedFrom = file;
        try {
            loaded = JSON.parse((0, fs_1.readFileSync)(file, "utf8"));
        }
        catch (e) {
            logger_1.default.warn(`Warning: Unable to read resolution map ${file}: ${e}`);
            loaded = undefined;
        }
    }
    return loaded;
}
//# sourceMappingURL=resolutionmap.js.map