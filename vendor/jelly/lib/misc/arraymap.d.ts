export type Indexed = {
    index: number;
};
export declare class ArrayMap<KS, K extends Indexed & KS, V> {
    readonly dom: Array<KS>;
    protected a: Array<V | undefined>;
    private s;
    constructor(dom: Array<KS>);
    get size(): number;
    get(k: K): V | undefined;
    set(k: K, v: V): void;
    delete(k: K): void;
    has(k: K): boolean;
    keys(): Generator<KS>;
    values(): Generator<V>;
    [Symbol.iterator](): Generator<[KS, V]>;
}
export declare class ArrayMapSet<KS, K extends Indexed & KS, V> extends ArrayMap<KS, K, Set<V>> {
    getSet(k: K): Set<V>;
}
export declare class ArrayMapMap<KS, K1 extends Indexed & KS, K2, V> extends ArrayMap<KS, K1, Map<K2, V>> {
    getMap(k: K1): Map<K2, V>;
    totalSize(): number;
}
