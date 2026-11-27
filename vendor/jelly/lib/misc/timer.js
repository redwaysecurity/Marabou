"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.TimeoutException = void 0;
exports.nanoToMs = nanoToMs;
const options_1 = require("../options");
const hrtime = process.hrtime;
class Timer {
    startTime;
    constructor() {
        this.startTime = hrtime.bigint();
    }
    elapsed() {
        return hrtime.bigint() - this.startTime;
    }
    checkTimeout() {
        if (options_1.options.timeout && this.elapsed() > BigInt(options_1.options.timeout) * 1000000000n)
            throw new TimeoutException();
    }
}
exports.default = Timer;
class TimeoutException extends Error {
    constructor() {
        super("Analysis time limit exceeded");
    }
}
exports.TimeoutException = TimeoutException;
function nanoToMs(n) {
    return `${n / 1000000n}ms`;
}
//# sourceMappingURL=timer.js.map