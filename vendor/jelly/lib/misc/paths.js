"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.yen = yen;
const assert_1 = __importDefault(require("assert"));
const util_1 = require("./util");
function yen(g, source, target, K) {
    const ksp = [];
    const candidates = [];
    let kthPath = getShortestPath(g, source, target);
    if (!kthPath)
        return ksp;
    ksp.push(kthPath);
    for (let k = 1; k < K; k++) {
        const previousPath = ksp[k - 1];
        for (let i = 0; i < previousPath.edges.length; i++) {
            const removed = new Set();
            const spurNode = previousPath.edges[i].from;
            const rootPath = clonePathTo(previousPath, i);
            for (const p of ksp)
                if (isPathEqual(rootPath, clonePathTo(p, i)))
                    removed.add(p.edges[i]);
            for (const rootPathEdge of rootPath.edges) {
                const rn = rootPathEdge.from;
                if (rn !== spurNode)
                    removed.add(rn);
            }
            const spurPath = getShortestPath(g, spurNode, target, removed);
            if (spurPath !== undefined) {
                const totalPath = clonePath(rootPath);
                (0, util_1.pushAll)(spurPath.edges, totalPath.edges);
                totalPath.totalCost += spurPath.totalCost;
                if (!isPathExistInArray(candidates, totalPath))
                    candidates.push(totalPath);
            }
        }
        let isNewPath;
        do {
            kthPath = removeBestCandidate(candidates);
            isNewPath = true;
            if (kthPath !== undefined)
                for (const p of ksp)
                    if (isPathEqual(p, kthPath)) {
                        isNewPath = false;
                        break;
                    }
        } while (!isNewPath);
        if (kthPath === undefined)
            break;
        ksp.push(kthPath);
    }
    return ksp;
}
function getShortestPath(g, source, target, removed) {
    const { distance, back } = dijkstra(g, source, removed);
    if (distance.get(target) === Number.POSITIVE_INFINITY)
        return undefined;
    const edges = [];
    let currentNode = target;
    while (currentNode !== source) {
        const b = back.get(currentNode);
        (0, assert_1.default)(b !== undefined && b.from !== undefined);
        edges.push(b);
        currentNode = b.from;
    }
    return {
        totalCost: distance.get(target),
        edges: edges.reverse()
    };
}
function clonePathTo(path, i) {
    const newPath = { totalCost: 0, edges: [] };
    const len = path.edges.length;
    if (i > len)
        i = len;
    for (let j = 0; j < i; j++) {
        const edge = path.edges[j];
        newPath.edges.push(edge);
        newPath.totalCost += edge.weight;
    }
    return newPath;
}
function isPathEqual(path1, path2) {
    if (path1.edges.length !== path2.edges.length)
        return false;
    for (let i = 0; i < path1.edges.length; i++) {
        const edge1 = path1.edges[i];
        const edge2 = path2.edges[i];
        if (edge1.from !== edge2.from)
            return false;
        if (edge1.to !== edge2.to)
            return false;
    }
    return true;
}
function clonePath(path) {
    return {
        totalCost: path.totalCost,
        edges: Array.from(path.edges)
    };
}
function isPathExistInArray(candidates, path) {
    return candidates.some(candi => isPathEqual(candi, path));
}
function removeBestCandidate(candidates) {
    return candidates.sort((a, b) => b.totalCost - a.totalCost).pop();
}
function dijkstra(g, source, removed) {
    const distance = new Map();
    const back = new Map();
    const pq = new PriorityQueue();
    g.nodes.forEach((v) => {
        if (!removed?.has(v)) {
            const d = v === source ? 0 : Number.POSITIVE_INFINITY;
            distance.set(v, d);
            pq.add(v, d);
        }
    });
    while (pq.size() > 0) {
        const v = pq.removeMin();
        const vd = distance.get(v);
        if (vd === Number.POSITIVE_INFINITY)
            break;
        v.edges.forEach((edge) => {
            if (!removed?.has(edge)) {
                const w = edge.to;
                if (!removed?.has(w)) {
                    const wd = distance.get(w);
                    const d = vd + edge.weight;
                    if (d < wd) {
                        distance.set(w, d);
                        back.set(w, edge);
                        edge.from = v;
                        pq.decrease(w, d);
                    }
                }
            }
        });
    }
    return { distance, back };
}
class PriorityQueue {
    arr = [];
    keyIndices = new Map();
    size() {
        return this.arr.length;
    }
    add(key, priority) {
        if (!this.keyIndices.has(key)) {
            const arr = this.arr;
            const index = arr.length;
            this.keyIndices.set(key, index);
            arr.push({ key: key, priority: priority });
            this.dec(index);
            return true;
        }
        return false;
    }
    removeMin() {
        this.swap(0, this.arr.length - 1);
        const min = this.arr.pop();
        this.keyIndices.delete(min.key);
        this.heapify(0);
        return min.key;
    }
    decrease(key, priority) {
        const index = this.keyIndices.get(key);
        (0, assert_1.default)(priority <= this.arr[index].priority);
        this.arr[index].priority = priority;
        this.dec(index);
    }
    heapify(i) {
        const arr = this.arr;
        const l = 2 * i;
        const r = l + 1;
        let largest = i;
        if (l < arr.length) {
            largest = arr[l].priority < arr[largest].priority ? l : largest;
            if (r < arr.length)
                largest = arr[r].priority < arr[largest].priority ? r : largest;
            if (largest !== i) {
                this.swap(i, largest);
                this.heapify(largest);
            }
        }
    }
    dec(index) {
        const arr = this.arr;
        const priority = arr[index].priority;
        let parent;
        while (index !== 0) {
            parent = index >> 1;
            if (arr[parent].priority < priority)
                break;
            this.swap(index, parent);
            index = parent;
        }
    }
    swap(i, j) {
        const arr = this.arr;
        const keyIndices = this.keyIndices;
        const origArrI = arr[i];
        const origArrJ = arr[j];
        arr[i] = origArrJ;
        arr[j] = origArrI;
        keyIndices.set(origArrJ.key, i);
        keyIndices.set(origArrI.key, j);
    }
}
//# sourceMappingURL=paths.js.map