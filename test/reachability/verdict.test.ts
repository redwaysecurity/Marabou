import { describe, expect, it } from 'vitest';
import { CallGraphModel } from '../../src/reachability/analysis/callgraph.js';
import { verdictForSpec, type VerdictContext } from '../../src/reachability/analysis/verdict.js';
import type { JellyCallGraph, JellyMatches } from '../../src/reachability/jelly/types.js';
import type { VulnerableFunctionSpec } from '../../src/reachability/spec/schema.js';

const PROJ = '/proj';

const CG: JellyCallGraph = {
  entries: ['index.js'],
  files: ['index.js', 'src/feature.js', 'node_modules/lodash/lodash.js'],
  functions: {
    0: '0:1:1:10:1', // index module (entry root)
    1: '0:2:1:4:1', // main
    2: '1:1:1:9:1', // feature module
    3: '1:2:1:4:1', // reachableFn (app, reachable from entry)
    4: '1:6:1:8:1', // deadFn (app, NOT reachable — no caller)
    5: '2:100:1:110:1', // lodash.template (dep, reachable via fn3)
    6: '2:200:1:210:1', // lodash dead fn (dep, NOT reachable — no caller)
  },
  calls: {},
  fun2fun: [
    [0, 1],
    [1, 3],
    [3, 5],
  ],
  call2fun: [],
};

// Convenient match locations (matches.json uses absolute paths).
const IN_REACHABLE_APP = `${PROJ}/src/feature.js:3:5:3:20`; // inside reachableFn (fn3)
const IN_DEAD_APP = `${PROJ}/src/feature.js:7:1:7:9`; // inside deadFn (fn4)
const IN_DEAD_DEP = `${PROJ}/node_modules/lodash/lodash.js:205:1:205:10`; // inside fn6 (dep, dead)

function makeCtx(over: Partial<VerdictContext> & { matches: JellyMatches }): VerdictContext {
  const model = new CallGraphModel(CG, PROJ, new Map([['lodash', '4.17.15']]));
  const { reachable, parent } = model.computeReachable(
    model.entryFunctionIndices([`${PROJ}/index.js`]),
  );
  return {
    model,
    reachableSet: reachable,
    parent,
    ambiguityCount: 0,
    reachablePackages: new Set(['lodash']),
    reducedAnalysis: false,
    staticLoadProof: null,
    ...over,
  };
}

function spec(partial: Partial<VulnerableFunctionSpec> = {}): VulnerableFunctionSpec {
  return {
    advisoryId: 'ADV',
    aliases: [],
    package: 'lodash',
    versionRange: '<4.17.21',
    apiPattern: 'call <lodash>.template',
    ...partial,
  };
}

describe('verdictForSpec — confidence ladder', () => {
  it('REACHABLE when the matched API is in a function reachable from the entry', () => {
    const ctx = makeCtx({
      matches: { m0: [`${PROJ}/src/feature.js:2:1:4:1`, IN_REACHABLE_APP] },
    });
    const f = verdictForSpec('m0', spec(), ctx);
    expect(f.verdict).toBe('reachable');
    expect(f.evidencePath?.length).toBeGreaterThan(0);
    expect(f.targets.length).toBeGreaterThan(0);
    // callSite is the NARROWEST match span (the call expression at line 3), not the
    // enclosing function's definition line (2) that the evidencePath terminal carries.
    expect(f.callSite).toEqual({ file: 'src/feature.js', line: 3 });
    expect(f.evidencePath?.at(-1)?.line).toBe(2);
  });

  it('USED-IN-APP when the API is called in app code with no traced entry path', () => {
    const ctx = makeCtx({ matches: { m0: [IN_DEAD_APP] } }); // app code, not reachable from entry
    const f = verdictForSpec('m0', spec(), ctx);
    expect(f.verdict).toBe('used-in-app');
    expect(f.reason).toMatch(/application's own code|framework/i);
    expect(f.evidencePath?.[0]?.package).toBe('<app>');
  });

  it('USED-IN-APP takes priority over dynamic ambiguity (positive evidence wins)', () => {
    const ctx = makeCtx({ matches: { m0: [IN_DEAD_APP] }, ambiguityCount: 5 });
    expect(verdictForSpec('m0', spec(), ctx).verdict).toBe('used-in-app');
  });

  it('NOT-REACHABLE when the API is used only in dead DEPENDENCY code, no ambiguity', () => {
    const ctx = makeCtx({ matches: { m0: [IN_DEAD_DEP] }, ambiguityCount: 0 });
    expect(verdictForSpec('m0', spec(), ctx).verdict).toBe('not-reachable');
  });

  it('downgrades a dead-dependency match to UNKNOWN when dynamic features exist', () => {
    const ctx = makeCtx({ matches: { m0: [IN_DEAD_DEP] }, ambiguityCount: 5 });
    expect(verdictForSpec('m0', spec(), ctx).verdict).toBe('unknown');
  });

  it('UNKNOWN when the package is loaded but the pattern did not match (never "safe")', () => {
    const ctx = makeCtx({ matches: {} });
    expect(verdictForSpec('m0', spec(), ctx).verdict).toBe('unknown');
  });

  it('NOT-REACHABLE when the package is never loaded and no ambiguity', () => {
    const ctx = makeCtx({ matches: {}, reachablePackages: new Set() });
    expect(verdictForSpec('m0', spec({ package: 'ghost' }), ctx).verdict).toBe('not-reachable');
  });

  it('UNKNOWN when the package is not observed loaded but dynamic features exist', () => {
    const ctx = makeCtx({ matches: {}, reachablePackages: new Set(), ambiguityCount: 3 });
    expect(verdictForSpec('m0', spec({ package: 'ghost' }), ctx).verdict).toBe('unknown');
  });
});

describe('verdictForSpec — reduced analysis', () => {
  it('collapses a dead-DEPENDENCY not-reachable to UNKNOWN', () => {
    const ctx = makeCtx({ matches: { m0: [IN_DEAD_DEP] }, reducedAnalysis: true });
    const f = verdictForSpec('m0', spec(), ctx);
    expect(f.verdict).toBe('unknown');
    expect(f.reason).toMatch(/scope-limited|bounded/i);
  });

  it('collapses a never-loaded package to UNKNOWN', () => {
    const ctx = makeCtx({ matches: {}, reachablePackages: new Set(), reducedAnalysis: true });
    expect(verdictForSpec('m0', spec({ package: 'ghost' }), ctx).verdict).toBe('unknown');
  });

  it('does NOT collapse USED-IN-APP (it rests on a real match)', () => {
    const ctx = makeCtx({ matches: { m0: [IN_DEAD_APP] }, reducedAnalysis: true });
    expect(verdictForSpec('m0', spec(), ctx).verdict).toBe('used-in-app');
  });

  it('does NOT collapse REACHABLE (a found path is real)', () => {
    const ctx = makeCtx({
      matches: { m0: [`${PROJ}/src/feature.js:2:1:4:1`, IN_REACHABLE_APP] },
      reducedAnalysis: true,
    });
    expect(verdictForSpec('m0', spec(), ctx).verdict).toBe('reachable');
  });
});

describe('verdictForSpec — static load-closure proof', () => {
  // A bounded closure that omits the package proves nothing reachable can load it,
  // so a never-loaded package survives the reduced-collapse as NOT-REACHABLE.
  const proof = (loaded: string[], bounded = true) => ({
    staticLoadProof: { bounded, loadedPackages: new Set(loaded) },
  });

  it('keeps a never-loaded package NOT-REACHABLE under reduced analysis when proven unloadable', () => {
    const ctx = makeCtx({
      matches: {},
      reachablePackages: new Set(),
      reducedAnalysis: true,
      ...proof(['react-native', 'axios']), // 'ghost' is absent from the bounded closure
    });
    const f = verdictForSpec('m0', spec({ package: 'ghost' }), ctx);
    expect(f.verdict).toBe('not-reachable');
    expect(f.reason).toMatch(/static import\/require closure/i);
  });

  it('overrides the ambiguity gate (the closure accounts for every load site)', () => {
    const ctx = makeCtx({
      matches: {},
      reachablePackages: new Set(),
      reducedAnalysis: true,
      ambiguityCount: 5, // Jelly saw dynamic requires, but they are in unreachable code
      ...proof(['react-native']),
    });
    expect(verdictForSpec('m0', spec({ package: 'ghost' }), ctx).verdict).toBe('not-reachable');
  });

  it('NAMES the file that blocked the proof, so the unknown can be acted on', () => {
    const ctx = makeCtx({
      matches: {},
      reachablePackages: new Set(),
      reducedAnalysis: true,
      ambiguityCount: 3,
      staticLoadProof: {
        bounded: false,
        loadedPackages: new Set(['react-native']),
        dynamicLoadBlockers: [
          '/proj/node_modules/svgo/lib/svgo-node.js',
          '/proj/node_modules/other/x.js',
        ],
      },
    });
    const f = verdictForSpec('m0', spec({ package: 'ghost' }), ctx);
    expect(f.verdict).toBe('unknown');
    // The count alone ("3 dynamic sites") is unactionable, and it counts a
    // DIFFERENT mechanism (Jelly's warnings) than the one that actually withheld
    // the proof (Marabou's own closure walk).
    expect(f.reason).toMatch(/svgo\/lib\/svgo-node\.js/);
    expect(f.reason).toMatch(/and 1 more/);
    // And it says what to DO with that file, not merely that it exists.
    expect(f.reason).toMatch(/to settle it/i);
  });

  it('says nothing extra when the closure was bounded (no blocker to name)', () => {
    const ctx = makeCtx({
      matches: {},
      reachablePackages: new Set(),
      reducedAnalysis: true,
      ambiguityCount: 3,
      ...proof(['react-native', 'ghost']), // bounded, and the package IS loaded
    });
    const f = verdictForSpec('m0', spec({ package: 'ghost' }), ctx);
    expect(f.reason).not.toMatch(/dynamic require\/import in/i);
  });

  it('prunes dead-DEPENDENCY matches too when the package is proven unloadable', () => {
    const ctx = makeCtx({
      matches: { m0: [IN_DEAD_DEP] },
      reducedAnalysis: true,
      ...proof(['react-native']), // lodash absent → its dead-code match cannot run
    });
    expect(verdictForSpec('m0', spec(), ctx).verdict).toBe('not-reachable');
  });

  it('does NOT prune when the closure is UNBOUNDED (a hidden load could exist)', () => {
    const ctx = makeCtx({
      matches: {},
      reachablePackages: new Set(),
      reducedAnalysis: true,
      ...proof(['react-native'], false),
    });
    expect(verdictForSpec('m0', spec({ package: 'ghost' }), ctx).verdict).toBe('unknown');
  });

  it('does NOT prune a package that IS in the closure (it can be loaded)', () => {
    const ctx = makeCtx({
      matches: {},
      reachablePackages: new Set(),
      reducedAnalysis: true,
      ...proof(['lodash', 'react-native']), // lodash present → not proven unloadable
    });
    expect(verdictForSpec('m0', spec(), ctx).verdict).toBe('unknown');
  });
});

describe('verdictForSpec — unknownReason (structured cause)', () => {
  it('called-in-dependency: matched in dead dep code, a dynamic load keeps it open', () => {
    const ctx = makeCtx({ matches: { m0: [IN_DEAD_DEP] }, ambiguityCount: 5 });
    const f = verdictForSpec('m0', spec(), ctx);
    expect(f.verdict).toBe('unknown');
    expect(f.unknownReason?.cause).toBe('called-in-dependency');
    expect(f.unknownReason?.nextStep).toBeTruthy();
  });

  it('dynamic-load-possible: package not loaded, API uncalled, a dynamic load could pull it in', () => {
    const ctx = makeCtx({ matches: {}, reachablePackages: new Set(), ambiguityCount: 3 });
    const f = verdictForSpec('m0', spec({ package: 'ghost' }), ctx);
    expect(f.verdict).toBe('unknown');
    expect(f.unknownReason?.cause).toBe('dynamic-load-possible');
  });

  it('loaded-no-match: package loaded but the pattern did not match', () => {
    const ctx = makeCtx({ matches: {} }); // reachablePackages defaults to {lodash}
    const f = verdictForSpec('m0', spec(), ctx);
    expect(f.verdict).toBe('unknown');
    expect(f.unknownReason?.cause).toBe('loaded-no-match');
  });

  describe('API-absence proof: a loaded package whose vulnerable member nothing names', () => {
    const usage = (names: Record<string, Record<string, { count: number; files: string[] }>>, dyn: Record<string, { count: number; files: string[] }> = {}) => ({
      staticLoadProof: {
        bounded: true,
        loadedPackages: new Set(['lodash']),
        apiUsage: { filesScanned: 300, names, dynamicDispatch: dyn, importers: { lodash: 2 }, probed: { names: ['template'], packages: ['lodash'] } },
      },
    });

    it('emits NOT-REACHABLE with the evidence when the name is spelled only inside the package', () => {
      const ctx = makeCtx({ matches: {}, reducedAnalysis: true, ambiguityCount: 3, ...usage({ template: { lodash: { count: 4, files: ['node_modules/lodash/lodash.js'] } } }) });
      const f = verdictForSpec('m0', spec(), ctx);
      expect(f.verdict).toBe('not-reachable');
      expect(f.apiAbsenceProof).toEqual({ names: ['template'], filesScanned: 300 });
      expect(f.reason).toContain('`template` is spelled nowhere');
      expect(f.reason).toContain('300 files');
      expect(f.unknownReason).toBeUndefined();
    });

    it('stays UNKNOWN and names the file when the app or another package spells the name', () => {
      const ctx = makeCtx({ matches: {}, ...usage({ template: { '<app>': { count: 1, files: ['src/render.js'] } } }) });
      const f = verdictForSpec('m0', spec(), ctx);
      expect(f.verdict).toBe('unknown');
      expect(f.unknownReason?.cause).toBe('loaded-no-match');
      expect(f.reason).toContain('`template` is spelled in the app (src/render.js)');
    });

    it('stays UNKNOWN when an importer dispatches by a computed name', () => {
      const ctx = makeCtx({ matches: {}, ...usage({}, { lodash: { count: 1, files: ['src/util.js'] } }) });
      const f = verdictForSpec('m0', spec(), ctx);
      expect(f.verdict).toBe('unknown');
      expect(f.reason).toContain('computed name or uses eval (src/util.js)');
    });

    it('does not fire on an unbounded closure or a pattern without a member name', () => {
      const unbounded = makeCtx({ matches: {}, staticLoadProof: { bounded: false, loadedPackages: new Set(['lodash']), apiUsage: { filesScanned: 1, names: {}, dynamicDispatch: {}, importers: {} } } });
      expect(verdictForSpec('m0', spec(), unbounded).verdict).toBe('unknown');
      const bare = makeCtx({ matches: {}, ...usage({}) });
      expect(verdictForSpec('m0', spec({ apiPattern: 'call <lodash>' }), bare).verdict).toBe('unknown');
    });

    it('a bare module pattern is decided by the BINDING-absence proof, which names itself and the bindings checked', () => {
      const bindings = (call: boolean) => ({
        lodash: { specs: { lodash: { members: { map: { count: 3, files: ['src/a.js'] } }, ...(call ? { call: { count: 1, files: ['src/b.js'] } } : {}) } }, hasExportsMap: false },
      });
      const mk = (call: boolean) =>
        makeCtx({
          matches: {},
          staticLoadProof: {
            bounded: true,
            loadedPackages: new Set(['lodash']),
            apiUsage: { filesScanned: 120, names: {}, namesInImporters: {}, dynamicDispatch: {}, importers: { lodash: 2 }, bindings: bindings(call), probed: { names: [], packages: ['lodash'] } },
          },
        });
      const proven = verdictForSpec('m0', spec({ apiPattern: 'call <lodash>' }), mk(false));
      expect(proven.verdict).toBe('not-reachable');
      expect(proven.provedBy).toBe('binding-absence');
      expect(proven.apiAbsenceProof).toEqual({ names: [], filesScanned: 120, bindings: ['"lodash" called'] });
      expect(proven.reason).toContain('(binding-absence proof)');
      const blocked = verdictForSpec('m0', spec({ apiPattern: 'call <lodash>' }), mk(true));
      expect(blocked.verdict).toBe('unknown');
      expect(blocked.reason).toContain('the binding of "lodash" is called (src/b.js)');
    });

    it('is BLOCKED for a framework/build-injected package: its own code calls the API from inside', () => {
      // Spelled only inside the package — which would prove absence for an ordinary
      // dependency — but the package is force-loaded by the build (transform-runtime),
      // whose compiled output calls the helper without the app ever naming it.
      const ctx = makeCtx({
        matches: {},
        ...usage({ template: { lodash: { count: 4, files: ['node_modules/lodash/lodash.js'] } } }),
      });
      ctx.staticLoadProof!.frameworkRuntime = new Set(['lodash']);
      ctx.staticLoadProof!.frameworkRuntimeWhy = { lodash: 'babel.config.json enables transform-runtime' };
      const f = verdictForSpec('m0', spec(), ctx);
      expect(f.verdict).toBe('unknown');
      expect(f.unknownReason?.cause).toBe('loaded-no-match');
      expect(f.apiAbsenceProof).toBeUndefined();
      expect(f.reason).toContain('loaded by the framework or build toolchain, whose own code inside the package can call the API');
      expect(f.reason).toContain('babel.config.json enables transform-runtime');
    });

    it('never touches a finding with a match: reachable stays reachable', () => {
      const ctx = makeCtx({ matches: { m0: [IN_REACHABLE_APP] }, ...usage({}) });
      expect(verdictForSpec('m0', spec(), ctx).verdict).toBe('reachable');
    });
  });

  it('no-entry-points: maximal ambiguity (no usable entry) names the real blocker', () => {
    const ctx = makeCtx({ matches: { m0: [IN_DEAD_DEP] }, ambiguityCount: Number.MAX_SAFE_INTEGER });
    const f = verdictForSpec('m0', spec(), ctx);
    expect(f.verdict).toBe('unknown');
    expect(f.unknownReason?.cause).toBe('no-entry-points');
  });

  it('reduced-scope: would be not-reachable but the scope was reduced (non-framework pkg)', () => {
    const ctx = makeCtx({ matches: { m0: [IN_DEAD_DEP] }, reducedAnalysis: true });
    const f = verdictForSpec('m0', spec(), ctx);
    expect(f.verdict).toBe('unknown');
    expect(f.unknownReason?.cause).toBe('reduced-scope');
  });

  it('framework-internal: reduced + the package is the app framework runtime', () => {
    const ctx = makeCtx({
      matches: { m0: [IN_DEAD_DEP] },
      reducedAnalysis: true,
      staticLoadProof: {
        bounded: true,
        loadedPackages: new Set(['lodash']), // present → not proven unloadable
        frameworkRuntime: new Set(['lodash']), // and it is the framework runtime
      },
    });
    const f = verdictForSpec('m0', spec(), ctx);
    expect(f.verdict).toBe('unknown');
    expect(f.unknownReason?.cause).toBe('framework-internal');
  });

  it('framework-internal: the reason says WHY the runtime is loaded when the closure recorded it', () => {
    const why = 'babel.config.json enables @babel/plugin-transform-runtime, which rewrites Babel\'s helpers into imports of @babel/runtime in the compiled output';
    const ctx = makeCtx({
      matches: { m0: [IN_DEAD_DEP] },
      reducedAnalysis: true,
      staticLoadProof: {
        bounded: true,
        loadedPackages: new Set(['lodash']),
        frameworkRuntime: new Set(['lodash']),
        frameworkRuntimeWhy: { lodash: why },
      },
    });
    const f = verdictForSpec('m0', spec(), ctx);
    expect(f.verdict).toBe('unknown');
    expect(f.unknownReason?.cause).toBe('framework-internal');
    expect(f.reason).toContain('loaded by the framework or build toolchain rather than by an app import');
    expect(f.reason).toContain(why);
  });

  it('framework-internal: the WHY is also on the "never loaded from the entry points" branch', () => {
    // No match at all and Jelly saw no load (a build-injected package is import-invisible):
    // the closure force-loaded it, so the reduced-scope unknown must say why.
    const why = 'babel.config.json enables @babel/plugin-transform-runtime';
    const ctx = makeCtx({
      matches: {},
      reachablePackages: new Set(),
      reducedAnalysis: true,
      staticLoadProof: { bounded: true, loadedPackages: new Set(['ghost']), frameworkRuntime: new Set(['ghost']), frameworkRuntimeWhy: { ghost: why } },
    });
    const f = verdictForSpec('m0', spec({ package: 'ghost' }), ctx);
    expect(f.verdict).toBe('unknown');
    expect(f.unknownReason?.cause).toBe('framework-internal');
    expect(f.reason).toContain('never loaded from the configured entry points');
    expect(f.reason).toContain(why);
  });

  it('a non-unknown verdict carries no unknownReason', () => {
    const ctx = makeCtx({ matches: { m0: [IN_REACHABLE_APP] } });
    const f = verdictForSpec('m0', spec(), ctx);
    expect(f.verdict).toBe('reachable');
    expect(f.unknownReason).toBeUndefined();
  });
});


/**
 * Which reachable match site the evidence path leads to must not depend on the
 * ORDER Jelly listed the matches in — that order follows the spec/pattern order,
 * which differs between the CLI (file order) and the web (library row order), and
 * the 2026-12-02 audit found 190 findings whose evidence differed for that reason
 * alone. The path shown is the SHORTEST over every reachable site, ties broken by
 * (file, line) of the target function; used-in-app picks its site the same way.
 */
describe('verdictForSpec — target choice is order-independent', () => {
  // Two reachable targets: fn5 (lodash.template, depth 3: 0→1→3→5) and fn3
  // (reachableFn in app code, depth 2: 0→1→3). fn3 is the nearer one.
  const FAR = `${PROJ}/node_modules/lodash/lodash.js:105:1:105:10`; // inside fn5
  const NEAR = IN_REACHABLE_APP; // inside fn3

  it('leads to the nearest reachable site even when Jelly listed it last', () => {
    const listedFarFirst = verdictForSpec('m0', spec(), makeCtx({ matches: { m0: [FAR, NEAR] } }));
    const listedNearFirst = verdictForSpec('m0', spec(), makeCtx({ matches: { m0: [NEAR, FAR] } }));
    expect(listedFarFirst.verdict).toBe('reachable');
    expect(listedFarFirst.evidencePath?.map((h) => `${h.file}:${h.line}`)).toEqual(
      listedNearFirst.evidencePath?.map((h) => `${h.file}:${h.line}`),
    );
    expect(listedFarFirst.evidencePath?.at(-1)?.file).toBe('src/feature.js');
    expect(listedFarFirst.callSite).toEqual(listedNearFirst.callSite);
  });

  it('breaks an equal-depth tie by (file, line), not by listing order', () => {
    // Give the dead app function a caller so two app targets sit at the same depth.
    const cg: JellyCallGraph = { ...CG, fun2fun: [...CG.fun2fun, [1, 4]] };
    const model = new CallGraphModel(cg, PROJ, new Map([['lodash', '4.17.15']]));
    const { reachable, parent } = model.computeReachable(model.entryFunctionIndices([`${PROJ}/index.js`]));
    const ctx = (matches: JellyMatches): VerdictContext => ({
      model, reachableSet: reachable, parent, ambiguityCount: 0, reachablePackages: new Set(['lodash']), reducedAnalysis: false, staticLoadProof: null, matches,
    });
    const a = verdictForSpec('m0', spec(), ctx({ m0: [IN_DEAD_APP, IN_REACHABLE_APP] }));
    const b = verdictForSpec('m0', spec(), ctx({ m0: [IN_REACHABLE_APP, IN_DEAD_APP] }));
    expect(a.callSite).toEqual(b.callSite);
    // feature.js line 2 (reachableFn) sorts before line 6 (deadFn).
    expect(a.callSite?.line).toBe(3);
  });
});
