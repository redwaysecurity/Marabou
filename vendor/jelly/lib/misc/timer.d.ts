export default class Timer {
    startTime: bigint;
    constructor();
    elapsed(): bigint;
    checkTimeout(): void;
}
export declare class TimeoutException extends Error {
    constructor();
}
export declare function nanoToMs(n: bigint): string;
