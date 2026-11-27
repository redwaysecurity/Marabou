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
exports.getMemoryUsage = getMemoryUsage;
exports.getMemoryLimit = getMemoryLimit;
const options_1 = require("../options");
const assert_1 = __importDefault(require("assert"));
const v8 = __importStar(require("v8"));
const logger_1 = __importStar(require("./logger"));
function getMemoryUsage() {
    if (options_1.options.gc) {
        (0, assert_1.default)(typeof gc === "function");
        (0, logger_1.writeStdOutIfActive)("Garbage collecting...");
        gc();
        gc();
    }
    const res = Math.ceil(process.memoryUsage().heapUsed / 1048576);
    if ((options_1.options.gc && options_1.options.printProgress && logger_1.default.isInfoEnabled()) || logger_1.default.isVerboseEnabled())
        logger_1.default.info(`Memory usage: ${res}MB`);
    return res;
}
function getMemoryLimit() {
    return Math.ceil(v8.getHeapStatistics().heap_size_limit / 1048576);
}
//# sourceMappingURL=memory.js.map