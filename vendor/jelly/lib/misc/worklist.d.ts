export declare class Worklist<T> {
    private first;
    private last;
    enqueue(v: T): void;
    [Symbol.iterator](): Generator<T>;
    isNonEmpty(): boolean;
}
