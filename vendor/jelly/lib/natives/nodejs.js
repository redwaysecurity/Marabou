"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.MODULE_PARAMETERS = exports.nodejsModels = void 0;
const tokens_1 = require("../analysis/tokens");
const nativehelpers_1 = require("./nativehelpers");
exports.nodejsModels = {
    name: "nodejs",
    init: (p) => {
        const a = p.solver.globalState;
        const vp = p.solver.varProducer;
        const exp = p.moduleSpecialNatives["exports"];
        const req = a.canonicalizeToken(new tokens_1.NativeObjectToken("require", p.moduleInfo));
        const mod = p.moduleSpecialNatives["module"];
        p.solver.addTokenConstraint(exp, vp.objPropVar(mod, "exports"));
        p.solver.addTokenConstraint(exp, vp.objPropVar(exp, "default"));
        const args = a.canonicalizeToken(new tokens_1.ArrayToken(p.moduleInfo));
        p.solver.addTokenConstraint(args, vp.argumentsVar(p.moduleInfo));
        p.solver.addTokenConstraint(exp, vp.objPropVar(args, "0"));
        p.solver.addTokenConstraint(req, vp.objPropVar(args, "1"));
        p.solver.addTokenConstraint(mod, vp.objPropVar(args, "2"));
        const reqext = a.canonicalizeToken(new tokens_1.NativeObjectToken("require.extensions", p.moduleInfo));
        p.solver.addTokenConstraint(reqext, vp.objPropVar(req, "extensions"));
    },
    params: [
        {
            name: "require"
        },
        {
            name: "module"
        },
        {
            name: "exports"
        },
        {
            name: "__filename"
        },
        {
            name: "__dirname"
        }
    ],
    variables: [
        {
            name: "console"
        },
        {
            name: "global",
            init: (p) => {
                return p.globalSpecialNatives["globalThis"];
            }
        },
        {
            name: "performance"
        },
        {
            name: "process"
        }
    ],
    functions: [
        {
            name: "atob"
        },
        {
            name: "btoa"
        },
        {
            name: "clearImmediate"
        },
        {
            name: "clearInterval"
        },
        {
            name: "clearTimeout"
        },
        {
            name: "queueMicrotask",
            invoke: (p) => {
                (0, nativehelpers_1.invokeCallback)("queueMicrotask", p);
            }
        },
        {
            name: "setImmediate",
            invoke: (p) => {
                (0, nativehelpers_1.invokeCallback)("setImmediate", p);
            }
        },
        {
            name: "setInterval",
            invoke: (p) => {
                (0, nativehelpers_1.invokeCallback)("setInterval", p);
            }
        },
        {
            name: "setTimeout",
            invoke: (p) => {
                (0, nativehelpers_1.invokeCallback)("setTimeout", p);
            }
        },
        {
            name: "structuredClone",
            invoke: (p) => {
            }
        },
    ],
    classes: [
        {
            name: "AbortController"
        },
        {
            name: "AbortSignal"
        },
        {
            name: "BroadcastChannel"
        },
        {
            name: "Buffer"
        },
        {
            name: "DOMException"
        },
        {
            name: "Event"
        },
        {
            name: "EventTarget"
        },
        {
            name: "MessageChannel"
        },
        {
            name: "MessageEvent"
        },
        {
            name: "MessagePort"
        },
        {
            name: "TextDecoder"
        },
        {
            name: "TextEncoder"
        },
        {
            name: "URL"
        },
        {
            name: "URLSearchParams"
        }
    ]
};
exports.MODULE_PARAMETERS = exports.nodejsModels.params.map(p => p.name);
//# sourceMappingURL=nodejs.js.map