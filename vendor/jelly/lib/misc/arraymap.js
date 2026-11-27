"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.ArrayMapMap = exports.ArrayMapSet = exports.ArrayMap = void 0;
class ArrayMap {
    dom;
    a = [];
    s = 0;
    constructor(dom) {
        this.dom = dom;
    }
    get size() {
        return this.s;
    }
    get(k) {
        return this.a[k.index];
    }
    set(k, v) {
        if (this.a[k.index] === undefined)
            this.s++;
        this.a[k.index] = v;
    }
    delete(k) {
        if (this.a[k.index] !== undefined)
            this.s--;
        this.a[k.index] = undefined;
    }
    has(k) {
        return this.a[k.index] !== undefined;
    }
    *keys() {
        for (const [i, v] of this.a.entries())
            if (v !== undefined)
                yield this.dom[i];
    }
    *values() {
        for (const v of this.a)
            if (v !== undefined)
                yield v;
    }
    *[Symbol.iterator]() {
        for (const [i, v] of this.a.entries())
            if (v !== undefined)
                yield [this.dom[i], v];
    }
}
exports.ArrayMap = ArrayMap;
class ArrayMapSet extends ArrayMap {
    getSet(k) {
        let s = this.get(k);
        if (s === undefined) {
            s = new Set;
            this.set(k, s);
        }
        return s;
    }
}
exports.ArrayMapSet = ArrayMapSet;
class ArrayMapMap extends ArrayMap {
    getMap(k) {
        let m = this.get(k);
        if (m === undefined) {
            m = new Map;
            this.set(k, m);
        }
        return m;
    }
    totalSize() {
        let s = 0;
        for (const m of this.a.values())
            if (m !== undefined)
                s += m.size;
        return s;
    }
}
exports.ArrayMapMap = ArrayMapMap;
//# sourceMappingURL=arraymap.js.map