import { describe, expect, it } from 'vitest';
import {
  CallGraphModel,
  packageForPath,
  parseLoc,
} from '../../src/reachability/analysis/callgraph.js';
import type { JellyCallGraph } from '../../src/reachability/jelly/types.js';

const PROJ = '/proj';

/**
 * Synthetic call graph (no Jelly needed):
 *   index.js:        fn0 = module scope (widest), fn1 = main
 *   src/feature.js:  fn2 = module scope, fn3 = reachableFn, fn4 = deadFn (no caller)
 *   node_modules/lodash/lodash.js: fn5 = template
 * Edges: module(0) -> main(1) -> reachableFn(3) -> lodash.template(5)
 */
const CG: JellyCallGraph = {
  entries: ['index.js'],
  files: ['index.js', 'src/feature.js', 'node_modules/lodash/lodash.js'],
  functions: {
    0: '0:1:1:10:1',
    1: '0:2:1:4:1',
    2: '1:1:1:9:1',
    3: '1:2:1:4:1',
    4: '1:6:1:8:1',
    5: '2:100:1:110:1',
  },
  calls: {},
  fun2fun: [
    [0, 1],
    [1, 3],
    [3, 5],
  ],
  call2fun: [],
};

const versions = new Map([['lodash', '4.17.15']]);

function model(): CallGraphModel {
  return new CallGraphModel(CG, PROJ, versions);
}

describe('parseLoc', () => {
  it('parses fileIndex:sl:sc:el:ec', () => {
    expect(parseLoc('2:100:1:110:1')).toEqual({
      fileToken: '2',
      startLine: 100,
      startCol: 1,
      endLine: 110,
      endCol: 1,
    });
  });
  it('tolerates ? placeholders', () => {
    expect(parseLoc('0:1:?:?:?')?.startCol).toBeNull();
  });
});

describe('packageForPath', () => {
  it('extracts the package and inner path after the last node_modules', () => {
    expect(packageForPath('node_modules/lodash/lodash.js')).toEqual({
      pkg: 'lodash',
      fileInPackage: 'lodash.js',
    });
  });
  it('handles scoped packages and nested node_modules', () => {
    expect(packageForPath('a/node_modules/x/node_modules/@scope/pkg/lib/i.js')).toEqual({
      pkg: '@scope/pkg',
      fileInPackage: 'lib/i.js',
    });
  });
  it('returns undefined for app code', () => {
    expect(packageForPath('src/feature.js')).toBeUndefined();
  });
});

describe('CallGraphModel reachability', () => {
  it('picks the widest-span function per entry file as the root', () => {
    expect(model().entryFunctionIndices([`${PROJ}/index.js`])).toEqual([0]);
  });

  it('computes the reachable set from the entry, excluding dead code', () => {
    const m = model();
    const { reachable } = m.computeReachable(m.entryFunctionIndices([`${PROJ}/index.js`]));
    expect([...reachable].sort()).toEqual([0, 1, 3, 5]);
    expect(reachable.has(4)).toBe(false); // deadFn unreachable
  });

  it('resolves a match location to its enclosing function', () => {
    const m = model();
    // a call site inside reachableFn (fn3, span 1:2 .. 1:4)
    expect(m.enclosingFunctionForLocString(`${PROJ}/src/feature.js:3:5:3:20`)).toBe(3);
    // a call site inside deadFn (fn4, span 1:6 .. 1:8)
    expect(m.enclosingFunctionForLocString(`${PROJ}/src/feature.js:7:1:7:9`)).toBe(4);
  });

  it('maps a function index to a FunctionIdentity (package, version, file)', () => {
    const id = model().identityOf(5);
    expect(id.package).toBe('lodash');
    expect(id.version).toBe('4.17.15');
    expect(id.file).toBe('lodash.js');
    expect(id.line).toBe(100);
  });

  it('maps app code to the <app> sentinel with a project-relative file', () => {
    const id = model().identityOf(3);
    expect(id.package).toBe('<app>');
    expect(id.file).toBe('src/feature.js');
  });

  it('reconstructs an entry->target evidence path', () => {
    const m = model();
    const { reachable, parent } = m.computeReachable(
      m.entryFunctionIndices([`${PROJ}/index.js`]),
    );
    expect(reachable.has(5)).toBe(true);
    const pathIds = m.pathTo(5, parent).map((fi) => `${fi.package}:${fi.file}`);
    expect(pathIds).toEqual([
      '<app>:index.js',
      '<app>:index.js',
      '<app>:src/feature.js',
      'lodash:lodash.js',
    ]);
  });

  it('leaves callLine absent when the graph carries no call sites', () => {
    // CG above has `calls: {}` / `call2fun: []` — nothing to resolve from, so a
    // hop falls back to the declaration line rather than inventing one.
    const m = model();
    const { parent } = m.computeReachable(m.entryFunctionIndices([`${PROJ}/index.js`]));
    expect(m.pathTo(5, parent).every((s) => s.callLine === undefined)).toBe(true);
  });
});

/**
 * Both module-scope functions START AT LINE 1 — the shape that made every trace
 * hop point at a file's license header (`/**`) instead of the call. The call
 * sites that carry each edge live in `calls` + `call2fun`, which is what the hops
 * must resolve to. Edge 1->2 is deliberately AMBIGUOUS (two sites).
 */
const CG_WITH_CALLS: JellyCallGraph = {
  entries: ['index.js'],
  files: ['index.js', 'src/feature.js', 'node_modules/lodash/lodash.js'],
  functions: {
    0: '0:1:1:40:1', // index.js module scope   — declaration line 1
    1: '1:1:1:30:1', // feature.js module scope — declaration line 1
    2: '2:100:1:110:1', // lodash.template
  },
  calls: {
    0: '0:7:1:7:30', // index.js:7      require('./src/feature')
    1: '1:12:1:12:40', // feature.js:12   _.template(...)
    2: '1:19:1:19:40', // feature.js:19   _.template(...) again — same edge
  },
  fun2fun: [
    [0, 1],
    [1, 2],
  ],
  call2fun: [
    [0, 1],
    [1, 2],
    [2, 2],
  ],
};

describe('CallGraphModel evidence-path call sites', () => {
  function pathToTemplate() {
    const m = new CallGraphModel(CG_WITH_CALLS, PROJ, versions);
    const { parent } = m.computeReachable(m.entryFunctionIndices([`${PROJ}/index.js`]));
    return { m, steps: m.pathTo(2, parent) };
  }

  it('points each hop at the line where it calls the next, not the declaration', () => {
    const { steps } = pathToTemplate();
    expect(steps.map((s) => s.callLine)).toEqual([7, 12, undefined]);
  });

  it('keeps `line` as the DECLARATION line — the runtime tracer joins on it', () => {
    // The whole point of a separate `callLine`: repurposing `line` would break
    // `functionKey`, the identity the second tool overlays "called at runtime" on.
    const { steps } = pathToTemplate();
    expect(steps.map((s) => s.line)).toEqual([1, 1, 100]);
  });

  it('leaves the terminal hop without a callLine (it has no next call)', () => {
    const { steps } = pathToTemplate();
    expect(steps[steps.length - 1]!.callLine).toBeUndefined();
  });

  it('reports an ambiguous edge instead of passing the first site off as the only one', () => {
    const { steps } = pathToTemplate();
    expect(steps[1]!.callSites).toBe(2); // feature.js:12 AND :19 reach lodash.template
    expect(steps[1]!.callLine).toBe(12); // the first, ascending
    expect(steps[0]!.callSites).toBeUndefined(); // a single site stays unannotated
  });

  it('exposes the call sites of one edge directly', () => {
    const { m } = pathToTemplate();
    expect(m.callSiteBetween(0, 1)).toEqual({ line: 7, count: 1 });
    expect(m.callSiteBetween(1, 2)).toEqual({ line: 12, count: 2 });
    expect(m.callSiteBetween(2, 0)).toBeUndefined(); // no such edge
  });
});
