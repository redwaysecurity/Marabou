"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.Worklist = void 0;
class Node {
    value;
    next;
    constructor(value) {
        this.value = value;
    }
}
class Worklist {
    first;
    last;
    enqueue(v) {
        const n = new Node(v);
        if (this.last)
            this.last.next = n;
        else
            this.first = n;
        this.last = n;
    }
    *[Symbol.iterator]() {
        while (this.first) {
            const c = this.first;
            this.first = c.next;
            if (this.first === undefined)
                this.last = undefined;
            yield c.value;
        }
    }
    isNonEmpty() {
        return this.first !== undefined;
    }
}
exports.Worklist = Worklist;
//# sourceMappingURL=worklist.js.map