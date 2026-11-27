"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.isTTY = exports.CLEAR = exports.RESET = exports.BOLD = exports.GREY = exports.WHITE = exports.CYAN = exports.GREEN = exports.DEFAULT = exports.YELLOW = exports.RED = void 0;
exports.setLogLevel = setLogLevel;
exports.logToFile = logToFile;
exports.writeStdOut = writeStdOut;
exports.writeStdOutIfActive = writeStdOutIfActive;
const os_1 = require("os");
const winston_1 = __importDefault(require("winston"));
const options_1 = require("../options");
const path_1 = require("path");
const node_fs_1 = require("node:fs");
exports.RED = "\x1b[31m";
exports.YELLOW = "\x1b[33m";
exports.DEFAULT = "\x1b[39m";
exports.GREEN = "\x1b[32m";
exports.CYAN = "\x1b[36m";
exports.WHITE = "\x1b[97m";
exports.GREY = "\x1b[90m";
exports.BOLD = "\x1b[1m";
exports.RESET = "\x1b[0m";
exports.CLEAR = "\x1b[0K";
const colors = {
    error: exports.RED,
    warn: exports.YELLOW,
    info: exports.DEFAULT,
    verbose: exports.GREEN,
    debug: exports.CYAN,
};
const stdout = process.stdout;
exports.isTTY = stdout.isTTY;
const logger = winston_1.default.createLogger({
    level: "info",
    format: winston_1.default.format.printf(({ level, message }) => exports.isTTY && options_1.options?.tty && !options_1.options.logfile ? colors[level] + message + exports.RESET + exports.CLEAR : message),
    transports: new winston_1.default.transports.Stream({ stream: stdout })
});
exports.default = logger;
function setLogLevel(level) {
    logger.level = options_1.options.loglevel = level;
    for (const lvl of Object.keys(colors)) {
        const fnName = `is${lvl.charAt(0).toUpperCase() + lvl.slice(1)}Enabled`;
        delete logger[fnName];
        Object.defineProperty(logger, fnName, {
            value: logger.isLevelEnabled(lvl) ? () => true : () => false,
            writable: false,
            configurable: true,
            enumerable: false
        });
    }
}
function logToFile(file) {
    if (file)
        try {
            (0, node_fs_1.truncateSync)(file, 0);
        }
        catch { }
    const t = new winston_1.default.transports.File({
        filename: file ?? `${(0, os_1.tmpdir)()}${path_1.sep}jelly-${process.pid}.log`
    });
    logger.remove(logger.transports[0]);
    logger.add(t);
    return t;
}
function writeStdOut(s) {
    stdout.write(exports.WHITE + exports.BOLD + s.substring(0, stdout.columns) + exports.RESET + exports.CLEAR + "\r");
}
function writeStdOutIfActive(s) {
    if (options_1.options.printProgress && options_1.options.tty && !options_1.options.logfile && exports.isTTY && logger.level === "info")
        writeStdOut(s);
}
//# sourceMappingURL=logger.js.map