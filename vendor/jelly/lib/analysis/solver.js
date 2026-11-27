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
exports.AbortedException = void 0;
const constraintvars_1 = require("./constraintvars");
const logger_1 = __importStar(require("../misc/logger"));
const tokens_1 = require("./tokens");
const globalstate_1 = require("./globalstate");
const util_1 = require("../misc/util");
const assert_1 = __importDefault(require("assert"));
const accesspaths_1 = require("./accesspaths");
const types_1 = require("@babel/types");
const fragmentstate_1 = require("./fragmentstate");
const listeners_1 = require("./listeners");
const scc_1 = require("../misc/scc");
const options_1 = require("../options");
const timer_1 = __importStar(require("../misc/timer"));
const promises_1 = require("timers/promises");
const memory_1 = require("../misc/memory");
const diagnostics_1 = __importDefault(require("./diagnostics"));
const ecmascript_1 = require("../natives/ecmascript");
const CYCLE_ELIMINATION_MINIMUM = 100;
const CYCLE_ELIMINATION_FACTOR = 1.2;
class AbortedException extends Error {
}
exports.AbortedException = AbortedException;
class Solver {
    globalState = new globalstate_1.GlobalState;
    fragmentState = new fragmentstate_1.FragmentState(this);
    get varProducer() {
        return this.fragmentState.varProducer;
    }
    unprocessedTokens = new Map;
    listeners = new Map;
    diagnostics = new diagnostics_1.default;
    abort;
    propagationsThrottled = 0;
    postponedListenersProcessed = 0;
    phase;
    timer = new timer_1.default();
    constructor(abort) {
        this.abort = abort;
    }
    updateDiagnostics() {
        const a = this.globalState;
        const f = this.fragmentState;
        const d = this.diagnostics;
        d.functions = a.functionInfos.size;
        d.vars = f.getNumberOfVarsWithTokens();
        d.listeners = f.tokenListeners.totalSize() + f.tokenListeners2.totalSize() +
            f.arrayEntriesListeners.totalSize() + f.objectPropertiesListeners.totalSize();
        d.tokens = f.numberOfTokens;
        d.subsetEdges = f.numberOfSubsetEdges;
        d.functionToFunctionEdges = f.numberOfFunctionToFunctionEdges;
        d.callToFunctionEdges = f.numberOfCallToFunctionEdges;
        d.uniqueTokens = a.canonicalTokens.size;
        d.maxMemoryUsage = Math.max(d.maxMemoryUsage, (0, memory_1.getMemoryUsage)());
        d.unhandledDynamicPropertyWrites = f.unhandledDynamicPropertyWrites.size;
        d.unhandledDynamicPropertyReads = f.unhandledDynamicPropertyReads.size;
    }
    addTokenConstraint(t, to) {
        if (to === undefined)
            return;
        if (logger_1.default.isDebugEnabled())
            logger_1.default.debug(`Adding constraint ${t} \u2208 ${to}`);
        this.addToken(t, this.fragmentState.getRepresentative(to));
    }
    enqueueListenerCall(la) {
        this.fragmentState.postponedListenerCalls.push(la);
    }
    enqueueListenerCall2(la) {
        this.fragmentState.postponedListenerCalls2.push(la);
    }
    addToken(t, toRep) {
        const f = this.fragmentState;
        if (f.addToken(t, toRep)) {
            f.vars.add(toRep);
            this.tokenAdded(toRep, t);
            return true;
        }
        return false;
    }
    addTokens(ts, toRep) {
        const f = this.fragmentState;
        f.vars.add(toRep);
        if (ts instanceof tokens_1.Token) {
            if (f.addToken(ts, toRep))
                this.tokenAdded(toRep, ts);
        }
        else {
            let ws = undefined;
            for (const t of f.addTokens(ts, toRep))
                ws = this.tokenAdded(toRep, t, ws);
        }
    }
    tokenAdded(toRep, t, ws) {
        if (logger_1.default.isDebugEnabled())
            logger_1.default.debug(`Added token ${t} to ${toRep}`);
        if (logger_1.default.isVerboseEnabled()) {
            (0, assert_1.default)(!this.fragmentState.redirections.has(toRep));
            (0, assert_1.default)(!this.isIgnoredVar(toRep));
        }
        if (!ws)
            ws = this.unprocessedTokens.get(toRep);
        ws = (0, util_1.pushArraySingle)(this.unprocessedTokens, toRep, t, ws);
        this.diagnostics.unprocessedTokensSize++;
        if (this.diagnostics.unprocessedTokensSize % 100 === 0)
            this.printDiagnostics();
        return ws;
    }
    addAccessPath(ap, to, node, encl, subap) {
        if (!to)
            return;
        const abstractProp = ap instanceof accesspaths_1.PropertyAccessPath && !(subap instanceof accesspaths_1.ModuleAccessPath && ap.prop === "default") && options_1.patternProperties && !options_1.patternProperties.has(ap.prop);
        const ap2 = this.globalState.canonicalizeAccessPath(subap instanceof accesspaths_1.IgnoredAccessPath || (subap instanceof accesspaths_1.UnknownAccessPath && (ap instanceof accesspaths_1.CallResultAccessPath || ap instanceof accesspaths_1.ComponentAccessPath || abstractProp)) ? subap :
            abstractProp ? new accesspaths_1.PropertyAccessPath(ap.base, "?") : ap);
        if (logger_1.default.isDebugEnabled())
            logger_1.default.debug(`Adding access path ${ap2}${ap2 !== ap ? ` (${ap})` : ""} at ${to}${subap ? ` (sub-expression access path: ${subap})` : ""}`);
        const f = this.fragmentState;
        const asn = to instanceof constraintvars_1.NodeVar && (0, types_1.isAssignmentExpression)(to.node);
        if (!asn)
            this.addToken(f.a.canonicalizeToken(new tokens_1.AccessPathToken(ap2)), f.getRepresentative(to));
        if (!(ap2 instanceof accesspaths_1.UnknownAccessPath || ap2 instanceof accesspaths_1.IgnoredAccessPath) &&
            (to instanceof constraintvars_1.NodeVar || (to instanceof constraintvars_1.IntermediateVar && to.label === "import"))) {
            (0, assert_1.default)(node !== undefined && encl !== undefined);
            if (ap2 instanceof accesspaths_1.ModuleAccessPath)
                (0, util_1.mapGetMap)(f.moduleAccessPaths, ap2).set(node, encl);
            else if (ap2 instanceof accesspaths_1.PropertyAccessPath)
                (0, util_1.mapGetMap)((0, util_1.mapGetMap)(asn ? f.propertyWriteAccessPaths : f.propertyReadAccessPaths, subap), ap2.prop).set(node, { bp: ap2, sub: ap2.base, encl });
            else if (ap2 instanceof accesspaths_1.CallResultAccessPath)
                (0, util_1.mapGetMap)(f.callResultAccessPaths, subap).set(node, { bp: ap2, sub: ap2.caller, encl });
            else if (ap2 instanceof accesspaths_1.ComponentAccessPath)
                (0, util_1.mapGetMap)(f.componentAccessPaths, subap).set(node, { bp: ap2, sub: ap2.component, encl });
            else
                assert_1.default.fail("Unexpected AccessPath");
        }
    }
    printDiagnostics() {
        if (options_1.options.printProgress && options_1.options.tty && logger_1.isTTY && !options_1.options.logfile && logger_1.default.level === "info") {
            const d = Number(this.timer.elapsed() / 1000000n);
            if (d > this.diagnostics.lastPrintDiagnosticsTime + 100) {
                this.diagnostics.lastPrintDiagnosticsTime = d;
                const f = this.fragmentState;
                (0, logger_1.writeStdOut)(`${this.phase}... ` +
                    `(total time: ${d}ms, call edges: ${f.numberOfCallToFunctionEdges}` +
                    (options_1.options.diagnostics ? `, vars: ${f.getNumberOfVarsWithTokens()}, tokens: ${f.numberOfTokens}, subsets: ${f.numberOfSubsetEdges}, ` +
                        (options_1.options.maxIndirections !== undefined ? `round: ${this.diagnostics.round}, ` : "") +
                        `wave: ${this.diagnostics.wave}, ` +
                        `propagations: ${this.diagnostics.propagations}, worklist: ${this.diagnostics.unprocessedTokensSize + f.postponedListenerCalls.length + f.postponedListenerCalls2.length - this.postponedListenersProcessed}` : "") +
                    ")");
                f.a.timeoutTimer.checkTimeout();
            }
        }
    }
    addSubsetConstraint(from, to) {
        if (from === undefined || to === undefined)
            return;
        if (this.isIgnoredVar(from) || this.isIgnoredVar(to))
            return;
        if (logger_1.default.isDebugEnabled())
            logger_1.default.debug(`Adding constraint ${from} \u2286 ${to}`);
        const f = this.fragmentState;
        this.addSubsetEdge(f.getRepresentative(from), f.getRepresentative(to));
    }
    addSubsetEdge(fromRep, toRep) {
        if (fromRep !== toRep) {
            const f = this.fragmentState;
            const s = f.subsetEdges.getSet(fromRep);
            if (!s.has(toRep)) {
                s.add(toRep);
                f.numberOfSubsetEdges++;
                f.reverseSubsetEdges.getSet(toRep).add(fromRep);
                if (logger_1.default.isVerboseEnabled())
                    (0, assert_1.default)(!f.redirections.has(fromRep) && !f.redirections.has(toRep));
                f.vars.add(fromRep);
                f.vars.add(toRep);
                const [size, ts] = this.fragmentState.getTokensSize(fromRep);
                if (size > 0) {
                    if (logger_1.default.isDebugEnabled())
                        logger_1.default.debug(`Worklist size: ${this.diagnostics.unprocessedTokensSize}, propagating ${size} token${size !== 1 ? "s" : ""} from ${fromRep}`);
                    this.addTokens(ts, toRep);
                    this.incrementPropagations();
                }
                if (options_1.options.cycleElimination)
                    f.nodesWithNewEdges.add(fromRep);
            }
        }
    }
    checkListenerIDCollision(id, key) {
        const x = this.listeners.get(id);
        if (x) {
            if (x.l !== key.l || x.n !== key.n || x.t !== key.t || x.s !== key.s) {
                const format = (x) => `(${listeners_1.TokenListener[x.l] ?? ""}${x.t ?? ""},${x.s ?? ""},${x.n ? (0, util_1.nodeToString)(x.n) : ""},${x.n ? ` at ${(0, util_1.locationToStringWithFileAndEnd)(x.n.loc)}` : ""}`;
                logger_1.default.error(`Error: Hash collision in getListenerID ${id}: ${format(x)} != ${format(key)}`);
            }
        }
        else
            this.listeners.set(id, key);
    }
    getListenerID(key) {
        let id = 0n;
        if (key.t) {
            (0, assert_1.default)(key.t.hash !== undefined);
            id += BigInt(key.t.hash);
        }
        if (key.n)
            id += (0, util_1.getNodeHash)(key.n);
        if (key.s)
            id ^= BigInt((0, util_1.strHash)(key.s));
        id = (id << 16n) | BigInt(key.l);
        this.checkListenerIDCollision(id, key);
        return id;
    }
    addForAllTokensConstraint(v, key, opts, listener) {
        if (v === undefined)
            return;
        const f = this.fragmentState;
        const vRep = f.getRepresentative(v);
        const lkey = { l: key, ...((0, types_1.isNode)(opts) ? { n: opts } : opts) };
        if (logger_1.default.isDebugEnabled())
            logger_1.default.debug(`Adding universally quantified constraint #${listeners_1.TokenListener[key]} to ${vRep} at ${lkey.n ? (0, util_1.locationToStringWithFileAndEnd)(lkey.n.loc) : lkey.t}`);
        this.addForAllTokensConstraintPrivate(vRep, this.getListenerID(lkey), key, listener);
    }
    addForAllTokensConstraintPrivate(vRep, id, key, listener) {
        if (this.isIgnoredVar(vRep))
            return false;
        const f = this.fragmentState;
        let bound = false;
        if (options_1.options.maxIndirections !== undefined)
            switch (key) {
                case listeners_1.TokenListener.CALL_FUNCTION:
                case listeners_1.TokenListener.WRITE_BASE:
                case listeners_1.TokenListener.WRITE_BASE_DYNAMIC:
                    bound = true;
                    break;
                default:
                    if (options_1.options.fullIndirectionBounding)
                        switch (key) {
                            case listeners_1.TokenListener.CALL_METHOD:
                            case listeners_1.TokenListener.READ_BASE:
                            case listeners_1.TokenListener.READ_BASE_DYNAMIC:
                                bound = true;
                                break;
                        }
                    break;
            }
        const m = (bound ? f.tokenListeners2 : f.tokenListeners).getMap(vRep);
        if (!m.has(id)) {
            if (bound)
                for (const t of f.getTokens(vRep))
                    this.callTokenListener2(id, listener, t);
            else
                for (const t of f.getTokens(vRep))
                    this.callTokenListener(id, listener, t);
            m.set(id, listener);
            f.vars.add(vRep);
            return true;
        }
        return false;
    }
    callTokenListener(id, listener, t, now) {
        const s = (0, util_1.mapGetSet)(this.fragmentState.listenersProcessed, id);
        if (!s.has(t)) {
            s.add(t);
            if (now)
                listener(t);
            else {
                this.enqueueListenerCall([listener, t]);
                this.diagnostics.tokenListenerNotifications++;
            }
        }
    }
    callTokenListener2(id, listener, t) {
        const s = (0, util_1.mapGetSet)(this.fragmentState.listenersProcessed, id);
        if (!s.has(t)) {
            s.add(t);
            this.enqueueListenerCall2([listener, t]);
            this.diagnostics.tokenListener2Notifications++;
        }
    }
    addForAllAncestorsConstraint(t, key, opts, listener) {
        if (logger_1.default.isDebugEnabled())
            logger_1.default.debug(`Adding ancestors constraint to ${t} ${opts.n ? `at ${(0, util_1.nodeToString)(opts.n)}` : `${listeners_1.TokenListener[key]} ${opts.s}`}`);
        const id = this.getListenerID({ ...opts, l: key, t });
        const anc = this.fragmentState.getRepresentative(this.varProducer.ancestorsVar(t));
        if (this.addForAllTokensConstraintPrivate(anc, id, key, listener)) {
            this.callTokenListener(id, listener, t, true);
            const g = this.globalState.globalSpecialNatives;
            if (g) {
                if (t instanceof tokens_1.ObjectToken || t instanceof tokens_1.PrototypeToken)
                    this.callTokenListener(id, listener, g[ecmascript_1.OBJECT_PROTOTYPE]);
                else if (t instanceof tokens_1.ArrayToken) {
                    this.callTokenListener(id, listener, g[ecmascript_1.ARRAY_PROTOTYPE]);
                    this.callTokenListener(id, listener, g[ecmascript_1.OBJECT_PROTOTYPE]);
                }
                else if (t instanceof tokens_1.FunctionToken) {
                    this.callTokenListener(id, listener, g[ecmascript_1.FUNCTION_PROTOTYPE]);
                    this.callTokenListener(id, listener, g[ecmascript_1.OBJECT_PROTOTYPE]);
                }
                else if (t instanceof tokens_1.AllocationSiteToken) {
                    if (t.kind === "Promise")
                        this.callTokenListener(id, listener, g[ecmascript_1.PROMISE_PROTOTYPE]);
                    else if (t.kind === "Date")
                        this.callTokenListener(id, listener, g[ecmascript_1.DATE_PROTOTYPE]);
                    else if (t.kind === "RegExp")
                        this.callTokenListener(id, listener, g[ecmascript_1.REGEXP_PROTOTYPE]);
                    else if (t.kind === "Error")
                        this.callTokenListener(id, listener, g[ecmascript_1.ERROR_PROTOTYPE]);
                    else if (t.kind === "Map")
                        this.callTokenListener(id, listener, g[ecmascript_1.MAP_PROTOTYPE]);
                    else if (t.kind === "Set")
                        this.callTokenListener(id, listener, g[ecmascript_1.SET_PROTOTYPE]);
                    else if (t.kind === "WeakMap")
                        this.callTokenListener(id, listener, g[ecmascript_1.WEAKMAP_PROTOTYPE]);
                    else if (t.kind === "WeakSet")
                        this.callTokenListener(id, listener, g[ecmascript_1.WEAKSET_PROTOTYPE]);
                    else if (t.kind === "WeakRef")
                        this.callTokenListener(id, listener, g[ecmascript_1.WEAKREF_PROTOTYPE]);
                    else if (t.kind === "PromiseResolve" || t.kind === "PromiseReject")
                        this.callTokenListener(id, listener, g[ecmascript_1.FUNCTION_PROTOTYPE]);
                    this.callTokenListener(id, listener, g[ecmascript_1.OBJECT_PROTOTYPE]);
                }
            }
        }
    }
    addInherits(child, parent) {
        if (child === parent)
            return;
        const f = this.fragmentState;
        if (logger_1.default.isDebugEnabled())
            logger_1.default.debug(`Adding inheritance relation ${child} -> ${parent}`);
        const dst = f.getRepresentative(f.varProducer.objPropVar(child, (0, ecmascript_1.INTERNAL_PROTOTYPE)()));
        if (parent instanceof tokens_1.Token)
            this.addToken(parent, dst);
        else
            this.addSubsetEdge(f.getRepresentative(parent), dst);
    }
    addForAllArrayEntriesConstraint(t, key, n, listener) {
        if (logger_1.default.isDebugEnabled())
            logger_1.default.debug(`Adding array entries constraint #${listeners_1.TokenListener[key]} to ${t}`);
        const id = this.getListenerID({ l: key, n });
        const m = this.runArrayEntriesListener(t, id, listener);
        if (m) {
            m.set(id, listener);
        }
    }
    runArrayEntriesListener(t, id, listener) {
        const f = this.fragmentState;
        const m = f.arrayEntriesListeners.getMap(t);
        if (!m.has(id)) {
            const ps = f.arrayEntries.get(t);
            if (ps)
                for (const p of ps) {
                    this.enqueueListenerCall([listener, p]);
                    this.diagnostics.arrayEntriesListenerNotifications++;
                }
            return m;
        }
        else
            return false;
    }
    addArrayEntry(a, prop) {
        if (!(0, util_1.isArrayIndex)(prop))
            return;
        const f = this.fragmentState;
        const ps = f.arrayEntries.getSet(a);
        if (!ps.has(prop)) {
            if (logger_1.default.isDebugEnabled())
                logger_1.default.debug(`Adding array entry ${a}[${prop}]`);
            ps.add(prop);
            const ts = f.arrayEntriesListeners.get(a);
            if (ts)
                for (const listener of ts.values()) {
                    this.enqueueListenerCall([listener, prop]);
                    this.diagnostics.arrayEntriesListenerNotifications++;
                }
            this.addSubsetEdge(f.getRepresentative(f.varProducer.objPropVar(a, prop)), f.getRepresentative(f.varProducer.arrayAllVar(a)));
        }
    }
    addForAllObjectPropertiesConstraint(t, key, n, listener) {
        if (logger_1.default.isDebugEnabled())
            logger_1.default.debug(`Adding object properties constraint #${listeners_1.TokenListener[key]} to ${t}`);
        const id = this.getListenerID({ l: key, n });
        const m = this.runObjectPropertiesListener(t, id, listener);
        if (m) {
            m.set(id, listener);
        }
    }
    runObjectPropertiesListener(t, id, listener) {
        const f = this.fragmentState;
        const m = f.objectPropertiesListeners.getMap(t);
        if (!m.has(id)) {
            const ps = f.objectProperties.get(t);
            if (ps)
                for (const p of ps)
                    if (!(0, ecmascript_1.isInternalProperty)(p)) {
                        this.enqueueListenerCall([listener, p]);
                        this.diagnostics.objectPropertiesListenerNotifications++;
                    }
            return m;
        }
        else
            return false;
    }
    addObjectProperty(a, prop) {
        const f = this.fragmentState;
        const ps = f.objectProperties.getSet(a);
        if (!ps.has(prop)) {
            if (logger_1.default.isDebugEnabled())
                logger_1.default.debug(`Adding object property ${a}.${prop}`);
            ps.add(prop);
            if (!(0, ecmascript_1.isInternalProperty)(prop)) {
                const ts = f.objectPropertiesListeners.get(a);
                if (ts)
                    for (const listener of ts.values()) {
                        this.enqueueListenerCall([listener, prop]);
                        this.diagnostics.objectPropertiesListenerNotifications++;
                    }
            }
            if (a instanceof tokens_1.ArrayToken && prop === ecmascript_1.ARRAY_UNKNOWN)
                this.addSubsetEdge(f.getRepresentative(f.varProducer.arrayUnknownVar(a)), f.getRepresentative(f.varProducer.arrayAllVar(a)));
            if (prop === (0, ecmascript_1.INTERNAL_PROTOTYPE)()) {
                this.addForAllTokensConstraint(f.varProducer.objPropVar(a, prop), listeners_1.TokenListener.ANCESTORS, { t: a }, (b) => {
                    const aVar = this.varProducer.ancestorsVar(a);
                    this.addTokenConstraint(b, aVar);
                    if ((0, constraintvars_1.isObjectPropertyVarObj)(b))
                        this.addSubsetConstraint(this.varProducer.ancestorsVar(b), aVar);
                });
            }
        }
    }
    redirect(v, rep) {
        const f = this.fragmentState;
        (0, assert_1.default)(f.vars.has(v) && f.vars.has(rep));
        if (v === rep)
            return;
        if (logger_1.default.isDebugEnabled())
            logger_1.default.debug(`Redirecting ${v} to ${rep}`);
        f.redirections.set(v, rep);
        f.nodesWithNewEdges.delete(v);
        this.processTokens(v);
        const [size, has] = this.fragmentState.getSizeAndHas(v);
        this.fragmentState.deleteVar(v);
        f.numberOfTokens -= size;
        const rts = new Set;
        for (const t of f.getTokens(rep))
            if (!has(t))
                rts.add(t);
        const repOut = f.subsetEdges.getSet(rep);
        const repIn = f.reverseSubsetEdges.getSet(rep);
        const vOut = f.subsetEdges.get(v);
        if (vOut) {
            for (const w of vOut) {
                if (w !== rep) {
                    const qs = f.reverseSubsetEdges.get(w);
                    (0, assert_1.default)(qs, "Subset edges empty");
                    qs.delete(v);
                    if (!repOut.has(w)) {
                        repOut.add(w);
                        qs.add(rep);
                        f.numberOfSubsetEdges++;
                    }
                    this.addTokens(rts, w);
                }
            }
            f.numberOfSubsetEdges -= vOut.size;
            f.subsetEdges.delete(v);
        }
        const vIn = f.reverseSubsetEdges.get(v);
        if (vIn) {
            for (const w of vIn)
                if (w !== rep) {
                    const qs = f.subsetEdges.get(w);
                    (0, assert_1.default)(qs, "Subset edges empty");
                    qs.delete(v);
                    if (!repIn.has(w)) {
                        repIn.add(w);
                        qs.add(rep);
                        f.numberOfSubsetEdges++;
                    }
                }
            f.numberOfSubsetEdges -= vIn.size;
            f.reverseSubsetEdges.delete(v);
        }
        repOut.delete(v);
        repIn.delete(v);
        if (repOut.size === 0)
            f.subsetEdges.delete(rep);
        if (repIn.size === 0)
            f.reverseSubsetEdges.delete(rep);
        const tr = f.tokenListeners.get(v);
        if (tr) {
            const qr = f.tokenListeners.getMap(rep);
            for (const [k, listener] of tr)
                if (!qr.has(k)) {
                    qr.set(k, listener);
                    for (const t of rts)
                        this.callTokenListener(k, listener, t);
                }
            f.tokenListeners.delete(v);
        }
        const tr2 = f.tokenListeners2.get(v);
        if (tr2) {
            const qr = f.tokenListeners2.getMap(rep);
            for (const [k, listener] of tr2)
                if (!qr.has(k)) {
                    qr.set(k, listener);
                    for (const t of rts)
                        this.callTokenListener2(k, listener, t);
                }
            f.tokenListeners2.delete(v);
        }
        (0, assert_1.default)(!this.unprocessedTokens.has(v));
        f.vars.delete(v);
    }
    processTokens(v) {
        const ts = this.unprocessedTokens.get(v);
        if (ts !== undefined) {
            const size = Array.isArray(ts) ? ts.length : 1;
            if (logger_1.default.isDebugEnabled())
                logger_1.default.debug(`Worklist size: ${this.diagnostics.unprocessedTokensSize}, propagating ${size} token${size !== 1 ? "s" : ""} from ${v}`);
            this.unprocessedTokens.delete(v);
            this.diagnostics.unprocessedTokensSize -= size;
            const f = this.fragmentState;
            (0, assert_1.default)(f.vars.has(v));
            const s = f.subsetEdges.get(v);
            if (s) {
                for (const to of s)
                    this.addTokens(ts, to);
                this.incrementPropagations();
            }
            const tr = f.tokenListeners.get(v);
            if (tr)
                if (Array.isArray(ts))
                    for (const t of ts)
                        for (const [id, listener] of tr)
                            this.callTokenListener(id, listener, t);
                else
                    for (const [id, listener] of tr)
                        this.callTokenListener(id, listener, ts);
            const trc = f.tokenListeners2.get(v);
            if (trc)
                if (Array.isArray(ts))
                    for (const t of ts)
                        for (const [id, listener] of trc)
                            this.callTokenListener2(id, listener, t);
                else
                    for (const [id, listener] of trc)
                        this.callTokenListener2(id, listener, ts);
        }
    }
    incrementPropagations() {
        this.diagnostics.propagations++;
        if (this.diagnostics.propagations % 100 === 0) {
            this.globalState.timeoutTimer.checkTimeout();
            this.printDiagnostics();
        }
    }
    isIgnoredVar(v) {
        return v instanceof constraintvars_1.ObjectPropertyVar && v.obj instanceof tokens_1.NativeObjectToken && !v.obj.moduleInfo && (v.accessor === "get" || v.accessor === "set");
    }
    async propagate(phase) {
        this.phase = phase;
        if (logger_1.default.isDebugEnabled())
            logger_1.default.debug("Processing constraints until fixpoint...");
        const { fragmentState: f, diagnostics: d } = this;
        f.a.timeoutTimer.checkTimeout();
        await this.checkAbort();
        if (logger_1.default.isVerboseEnabled())
            logger_1.default.verbose(`Propagating (tokens: ${this.unprocessedTokens.size}, non-bounded: ${f.postponedListenerCalls.length}, bounded: ${f.postponedListenerCalls2.length})`);
        let wave = 1, round = 1;
        while (this.unprocessedTokens.size > 0 || f.postponedListenerCalls.length > 0 || f.postponedListenerCalls2.length > 0) {
            d.wave = wave;
            d.round = round;
            if (logger_1.default.isVerboseEnabled())
                logger_1.default.verbose(`Fixpoint wave: ${wave} (call edges: ${f.numberOfCallToFunctionEdges}, vars: ${f.getNumberOfVarsWithTokens()}, tokens: ${f.numberOfTokens}, subsets: ${f.numberOfSubsetEdges})`);
            if (options_1.options.maxWaves !== undefined && wave > options_1.options.maxWaves) {
                f.warn("Fixpoint wave limit reached, aborting propagation");
                d.waveLimitReached++;
                d.unprocessedTokensSize = 0;
                this.unprocessedTokens.clear();
                f.nodesWithNewEdges.clear();
                f.postponedListenerCalls.length = 0;
                break;
            }
            if (this.unprocessedTokens.size > 0) {
                if (options_1.options.cycleElimination && f.numberOfSubsetEdges >= CYCLE_ELIMINATION_MINIMUM && f.numberOfSubsetEdges >= f.prevNumEdges * CYCLE_ELIMINATION_FACTOR) {
                    const nodes = new Set();
                    for (const v of f.nodesWithNewEdges)
                        nodes.add(f.getRepresentative(v));
                    if (nodes.size > 0) {
                        const edgesBefore = f.numberOfSubsetEdges;
                        const timer1 = new timer_1.default();
                        const [reps, repmap] = (0, scc_1.nuutila)(nodes, (v) => f.subsetEdges.get(v));
                        if (logger_1.default.isVerboseEnabled())
                            logger_1.default.verbose(`Cycle detection roots: ${nodes.size}, components: ${reps.length}`);
                        for (const [v, rep] of repmap)
                            this.redirect(v, rep);
                        f.prevNumEdges = f.numberOfSubsetEdges;
                        d.totalCycleEliminationTime += timer1.elapsed();
                        d.totalCycleEliminationRuns++;
                        if (logger_1.default.isVerboseEnabled())
                            logger_1.default.verbose(`Cycle detection roots: ${nodes.size} roots, edges: ${edgesBefore} -> ${f.numberOfSubsetEdges} (${(0, timer_1.nanoToMs)(timer1.elapsed())})`);
                        const timer2 = new timer_1.default();
                        if (logger_1.default.isVerboseEnabled())
                            logger_1.default.verbose(`Processing ${d.unprocessedTokensSize} new token${d.unprocessedTokensSize !== 1 ? "s" : ""}`);
                        try {
                            for (let i = reps.length - 1; i >= 0; i--) {
                                const v = reps[i];
                                this.processTokens(v);
                                await this.checkAbort(true);
                            }
                        }
                        finally {
                            d.totalPropagationTime += timer2.elapsed();
                        }
                        f.nodesWithNewEdges.clear();
                    }
                    const timer3 = new timer_1.default();
                    for (const v of this.unprocessedTokens.keys())
                        this.processTokens(v);
                    d.totalPropagationTime += timer3.elapsed();
                }
                else {
                    if (logger_1.default.isVerboseEnabled())
                        logger_1.default.verbose(`Processing ${d.unprocessedTokensSize} new token${d.unprocessedTokensSize !== 1 ? "s" : ""}`);
                    const timer = new timer_1.default();
                    try {
                        for (const v of this.unprocessedTokens.keys()) {
                            this.processTokens(v);
                            await this.checkAbort(true);
                        }
                    }
                    finally {
                        d.totalPropagationTime += timer.elapsed();
                    }
                }
            }
            if (this.unprocessedTokens.size !== 0 || d.unprocessedTokensSize !== this.unprocessedTokens.size)
                assert_1.default.fail(`worklist non-empty: unprocessedTokens.size: ${this.unprocessedTokens.size}, unprocessedTokensSize: ${d.unprocessedTokensSize}`);
            if (f.postponedListenerCalls.length > 0) {
                if (logger_1.default.isVerboseEnabled())
                    logger_1.default.verbose(`Processing non-bounded listener calls: ${f.postponedListenerCalls.length}`);
                const timer = new timer_1.default();
                d.listenerNotificationRounds++;
                try {
                    for (const [fun, arg] of f.postponedListenerCalls) {
                        fun(arg);
                        if (++this.postponedListenersProcessed % 100 === 0) {
                            f.a.timeoutTimer.checkTimeout();
                            this.printDiagnostics();
                        }
                    }
                }
                finally {
                    d.totalListenerCallTime += timer.elapsed();
                }
                f.postponedListenerCalls.length = this.postponedListenersProcessed = 0;
            }
            else if (f.postponedListenerCalls2.length > 0) {
                if (options_1.options.maxIndirections !== undefined && round > options_1.options.maxIndirections) {
                    d.indirectionsLimitReached++;
                    d.unprocessedTokensSize = 0;
                    this.unprocessedTokens.clear();
                    f.nodesWithNewEdges.clear();
                    f.postponedListenerCalls.length = 0;
                    f.postponedListenerCalls2.length = 0;
                }
                else {
                    if (logger_1.default.isVerboseEnabled())
                        logger_1.default.verbose(`Processing bounded listener calls: ${f.postponedListenerCalls2.length}`);
                    const timer = new timer_1.default();
                    d.listenerNotificationRounds++;
                    const calls = Array.from(f.postponedListenerCalls2);
                    f.postponedListenerCalls2.length = this.postponedListenersProcessed = 0;
                    try {
                        for (const [fun, args] of calls) {
                            fun.apply(undefined, Array.isArray(args) ? args : [args]);
                            if (++this.postponedListenersProcessed % 100 === 0) {
                                f.a.timeoutTimer.checkTimeout();
                                this.printDiagnostics();
                            }
                        }
                    }
                    finally {
                        d.totalListenerCallTime += timer.elapsed();
                    }
                    if (logger_1.default.isVerboseEnabled() || (options_1.options.diagnostics && options_1.options.printProgress))
                        logger_1.default.info(`${logger_1.isTTY ? logger_1.GREY : ""}Round ${round} completed after ${(0, timer_1.nanoToMs)(this.timer.elapsed())} (call edges: ${f.numberOfCallToFunctionEdges}, vars: ${f.getNumberOfVarsWithTokens()}, tokens: ${f.numberOfTokens}, subsets: ${f.numberOfSubsetEdges})${logger_1.isTTY ? logger_1.RESET : ""}`);
                    round++;
                }
            }
            if (logger_1.default.isVerboseEnabled())
                logger_1.default.verbose(`Wave ${wave} completed after ${(0, timer_1.nanoToMs)(this.timer.elapsed())}`);
            wave++;
        }
        if (logger_1.default.isVerboseEnabled() || (options_1.options.diagnostics && options_1.options.printProgress))
            logger_1.default.info(`${logger_1.isTTY ? logger_1.GREY : ""}${phase} completed after ${(0, timer_1.nanoToMs)(this.timer.elapsed())} (call edges: ${f.numberOfCallToFunctionEdges}, vars: ${f.getNumberOfVarsWithTokens()}, tokens: ${f.numberOfTokens}, subsets: ${f.numberOfSubsetEdges})${logger_1.isTTY ? logger_1.RESET : ""}`);
        if (d.unprocessedTokensSize !== 0)
            assert_1.default.fail(`unprocessedTokensSize non-zero after propagate: ${d.unprocessedTokensSize}`);
    }
    async checkAbort(throttle = false) {
        if (this.abort) {
            if (throttle) {
                if (this.diagnostics.propagations < this.propagationsThrottled + 10000)
                    return;
                this.propagationsThrottled = this.diagnostics.propagations;
            }
            await (0, promises_1.setImmediate)();
            if (this.abort()) {
                logger_1.default.verbose("Abort signal received");
                throw new AbortedException();
            }
        }
    }
}
exports.default = Solver;
//# sourceMappingURL=solver.js.map