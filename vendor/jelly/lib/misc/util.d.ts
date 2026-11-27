import { Node, SourceLocation } from "@babel/types";
import { ModuleInfo } from "../analysis/infos";
import { CallGraph } from "../typings/callgraph";
export type SimpleLocation = {
    start: {
        line: number;
        column: number;
    };
    end: {
        line: number;
        column: number;
    };
};
export type Location = SimpleLocation & {
    module?: ModuleInfo;
    native?: string;
    nodeIndex?: number;
};
export type LocationJSON = string;
export type FilePath = string;
export declare enum Ternary {
    True = 1,
    False = 0,
    Maybe = -1
}
export declare function ternaryOr(t1: Ternary, t2: Ternary): Ternary;
export declare function ternaryToString(t: Ternary): string;
export declare function nodeToString(n: Node): string;
export declare function locationToString(loc: Location | null | undefined, withFilename?: boolean, withEnd?: boolean, useModuleName?: boolean): string;
export declare function locationToStringWithFile(loc: Location | null | undefined, useModuleName?: boolean): string;
export declare function locationToStringWithFileAndEnd(loc: Location | null | undefined, useModuleName?: boolean): string;
export declare function locationContains(loc: Location | null | undefined, file: string, line: number): boolean;
export declare function locationIn(loc1: SimpleLocation, loc2: SimpleLocation | undefined | null): boolean;
export declare function mapGetMap<K1, K2, V>(m: Map<K1, Map<K2, V>>, k1: K1): Map<K2, V>;
export declare function mapGetMap<K1 extends object, K2, V>(m: WeakMap<K1, Map<K2, V>>, k1: K1): Map<K2, V>;
export declare function mapGetSet<K, V>(m: Map<K, Set<V>>, k: K): Set<V>;
export declare function mapGetSetPair<K, V1, V2>(m: Map<K, [Set<V1>, V2]>, k: K, v: V2): Set<V1>;
export declare function mapGetArray<K, V>(m: Map<K, Array<V>>, k: K): Array<V>;
export declare function mapGetArray<K extends object, V>(m: WeakMap<K, Array<V>>, k: K): Array<V>;
export declare function pushArraySingle<K, V>(m: Map<K, Array<V> | V>, k: K, v: V, vs: Array<V> | V | undefined): Array<V> | V;
export declare function getOrSet<K, V>(m: Map<K, V>, k: K, v: () => V): V;
export declare function getOrSet<K extends object, V>(m: WeakMap<K, V>, k: K, v: () => V): V;
export declare function mapMapSize<K1, K2, V>(m: Map<K1, Map<K2, V>>): number;
export declare function mapSetAddAll<K, V>(from: Map<K, Set<V>>, to: Map<K, Set<V>>): void;
export declare function mapArrayPushAll<K, V>(from: Map<K, Array<V>>, to: Map<K, Array<V>>): void;
export declare function mapMapSetAll<K1, K2, V>(from: Map<K1, Map<K2, V>>, to: Map<K1, Map<K2, V>>): void;
export declare function mapMapMapSetAll<K1, K2, K3, V>(from: Map<K1, Map<K2, Map<K3, V>>>, to: Map<K1, Map<K2, Map<K3, V>>>): void;
export declare function addAll<T>(from: Iterable<T> | Set<T> | Array<T> | undefined, to: Set<T>): number;
export declare function setAll<K, V>(from: Map<K, V>, to: Map<K, V>): void;
export declare function mapArrayAdd<K, V>(k: K, v: V, m: Map<K, Array<V>>): void;
export declare function mapArrayAdd<K extends object, V>(k: K, v: V, m: WeakMap<K, Array<V>>): void;
export declare function mapArrayAddNoDuplicates<K, V>(k: K, v: V, m: Map<K, Array<V>>, eq: (v1: V, v2: V) => boolean): void;
export declare function mapArraySize<K, V>(m: Map<K, Array<V>>): number;
export declare function deleteAll<T>(xs: Iterable<T>, s: Set<T>): void;
export declare function deleteMapSetPairAll<K, V1, V2>(m: Map<K, [Set<V1>, V2]>, k: K, vs: Set<V1>): void;
export declare function addMapHybridSet<K, V>(k: K, v: V, to: Map<K, V | Set<V>>): boolean;
export declare function addAllMapHybridSet<K, V>(from: Map<K, V | Set<V>>, to: Map<K, V | Set<V>>): void;
export declare function getMapHybridSetSize<K, V>(m: Map<K, V | Set<V>>): number;
export declare function mapSetToPairArray<K, V>(x: Map<K, Set<V>>): Array<[K, V]>;
export declare function addPairArrayToMapSet<K, V>(from: Array<[K, V]>, to: Map<K, Set<V>>): void;
export declare function pushAll<V>(from: Iterable<V>, to: Array<V>): void;
export declare function escapeRegExp(s: string): string;
export declare function strHash(s: string): number;
export declare function isArrayIndex(prop: string): boolean;
export declare function percent(x: number): string;
export declare class SourceLocationsToJSON {
    private readonly fileIndex;
    private readonly files;
    constructor(files: Array<string>);
    private getFileIndex;
    makeLocString(loc: (SourceLocation & {
        filename?: string;
    }) | Location | null | undefined): LocationJSON;
    parseLocationJSON(loc: LocationJSON): {
        loc?: SimpleLocation;
        fileIndex: number;
        file: string;
    };
}
export declare function mapCallsToFunctions(cg: CallGraph): Map<number, number>;
export declare function longestCommonPrefix(a: Array<string>): string;
export declare function stringify(x: any, space?: string | number): string;
export declare function getNodeHash(n: Node): bigint;
