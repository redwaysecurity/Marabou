import { describe, expect, it } from 'vitest';
import { applyBridgeRequests, findCallExprAt } from '../../src/reachability/taint/engine.js';

/**
 * The value-flow graph indexes variables by BASENAME + line, which in a real app
 * is a heavy collision: a 1400-file closure put 1512 variables under the single
 * key `index.js:38`, from every `index.js` in scope, of which only 4 belonged to
 * the file actually being matched.
 *
 * Picking the nearest column out of that bucket anchors the sink in an unrelated
 * file — the taint path then points at code that has nothing to do with the
 * finding. `VarLoc` already carries the absolute path; these tests pin that it is
 * used, and that the basename fallback survives for a backend that cannot supply
 * one.
 */
type Loc = { file: string; base: string; line: number; col: number; type: string };

/** The two fields `findCallExprAt` reads, and nothing else. */
function graphOf(locs: Loc[]): any {
  const byBaseLine = new Map<string, unknown[]>();
  const locCache = new Map<unknown, Loc>();
  for (const l of locs) {
    const v = Symbol(`${l.file}:${l.line}:${l.col}`);
    locCache.set(v, l);
    const k = `${l.base}:${l.line}`;
    const bucket = byBaseLine.get(k) ?? [];
    bucket.push(v);
    byBaseLine.set(k, bucket);
  }
  return { byBaseLine, locCache };
}

const at = (file: string, line: number, col: number, type = 'CallExpression'): Loc => ({
  file,
  base: file.slice(file.lastIndexOf('/') + 1),
  line,
  col,
  type,
});

describe('sink anchoring across basename collisions', () => {
  const WANTED = '/app/node_modules/@acme/common/dist/core/httpConnector/index.js';
  const OTHER = '/app/node_modules/axios/dist/index.js';

  it('prefers the matched FILE over a nearer column in another file', () => {
    // The other file has a call at the exact column asked for; the right file's
    // is 6 columns away. Column proximity alone would pick the wrong one.
    const g = graphOf([at(OTHER, 38, 12), at(WANTED, 38, 18)]);
    const v = findCallExprAt(g, WANTED, 38, 12);
    expect(g.locCache.get(v).file).toBe(WANTED);
  });

  it('still picks the nearest column WITHIN the matched file', () => {
    const g = graphOf([at(WANTED, 38, 5), at(WANTED, 38, 30), at(OTHER, 38, 12)]);
    const v = findCallExprAt(g, WANTED, 38, 28);
    expect(g.locCache.get(v).col).toBe(30);
  });

  it('falls back to the whole bucket when no entry carries the matched path', () => {
    // A backend that cannot supply a path must keep the old behaviour rather
    // than resolve nothing at all.
    const g = graphOf([at(OTHER, 38, 12)]);
    const v = findCallExprAt(g, WANTED, 38, 12);
    expect(g.locCache.get(v).file).toBe(OTHER);
  });

  it('resolves NOTHING rather than reach into another file for a call', () => {
    // The matched file has a variable at this line, but it is not a call. The
    // fallback is deliberately not taken here: same-file entries EXIST, so the
    // answer is "no call at that spot", not "some other file's call". Anchoring
    // a sink in an unrelated file is worse than having no sink — it produces a
    // taint path pointing at code the finding has nothing to do with.
    const g = graphOf([at(WANTED, 38, 12, 'MemberExpression'), at(OTHER, 38, 40)]);
    expect(findCallExprAt(g, WANTED, 38, 12)).toBeUndefined();
  });

  it('returns undefined when the basename:line key is absent entirely', () => {
    expect(findCallExprAt(graphOf([at(OTHER, 99, 1)]), WANTED, 38, 12)).toBeUndefined();
  });
});

/**
 * The SAME collision, one layer up: every source, bridge endpoint and alias is
 * resolved through `findVarAt` / `findVarByName` / `resolveEndpoint`, which were
 * all keyed on the basename alone. Fixing it for the sink only moved the problem
 * — measured on the same micro-frontend, taint reached a router-derived binding
 * and then died at the very next hop, because the bridge for `String(x)` resolved
 * its endpoints into some other `index.js` entirely.
 *
 * These drive the real entry point (`applyBridgeRequests`) rather than the
 * private locators, so what is pinned is the behaviour a scan depends on.
 */
type Var = { index: number };

function flowGraphOf(locs: (Loc & { name?: string })[]): any {
  const byBaseLine = new Map<string, Var[]>();
  const byIdentName = new Map<string, Var[]>();
  const locCache = new Map<Var, Loc & { name?: string }>();
  locs.forEach((l, i) => {
    const v: Var = { index: i };
    locCache.set(v, l);
    const bl = byBaseLine.get(`${l.base}:${l.line}`) ?? [];
    bl.push(v);
    byBaseLine.set(`${l.base}:${l.line}`, bl);
    if (l.type === 'Identifier' && l.name) {
      const bn = byIdentName.get(l.name) ?? [];
      bn.push(v);
      byIdentName.set(l.name, bn);
    }
  });
  return {
    byBaseLine,
    byIdentName,
    locCache,
    fwd: new Map<number, Set<Var>>(),
    bridgeKind: new Map<string, unknown[]>(),
    rep: (v: Var) => v,
  };
}

const ident = (file: string, line: number, col: number, name: string) => ({
  ...at(file, line, col, 'Identifier'),
  name,
});

/** Every var this bridge produced an edge INTO, as `file:line`. */
function edgeTargets(g: any): string[] {
  const out: string[] = [];
  for (const [from, set] of g.fwd) {
    for (const to of set) {
      const lf = g.locCache.get([...g.locCache.keys()].find((k: Var) => k.index === from));
      const lt = g.locCache.get(to);
      out.push(`${lf.file}:${lf.line} -> ${lt.file}:${lt.line}`);
    }
  }
  return out;
}

describe('bridge endpoints across basename collisions', () => {
  const WANTED = '/app/node_modules/@acme/web-module/dist/pages/pageA/index.js';
  const OTHER = '/app/node_modules/@acme/other-module/dist/pages/somethingElse/index.js';

  it('resolves an UNNAMED endpoint in the right file, not the nearest column', () => {
    // The bridge is `String(q)` → the call result. The call result has no name,
    // so only the path separates it from another file's line 190.
    const g = flowGraphOf([
      at(OTHER, 190, 30), // decoy: exact column asked for
      ident(WANTED, 190, 45, 'q'),
      at(WANTED, 190, 38), // the real call result
    ]);
    applyBridgeRequests(g, [
      {
        from: [{ file: WANTED, line: 190, col: 45, name: 'q' }],
        to: { file: WANTED, line: 190, col: 30 },
        kind: 'global-transparent',
      },
    ]);
    expect(edgeTargets(g)).toEqual([`${WANTED}:190 -> ${WANTED}:190`]);
  });

  it('resolves a NAMED endpoint in the right file when the name is not unique', () => {
    // `q` exists in both files. By-name lookup used to return whichever came
    // first in the index, which is an arbitrary file.
    const g = flowGraphOf([
      ident(OTHER, 46, 9, 'q'),
      ident(WANTED, 46, 9, 'q'),
      at(WANTED, 190, 38),
    ]);
    applyBridgeRequests(g, [
      {
        from: [{ file: WANTED, line: 46, col: 9, name: 'q' }],
        to: { file: WANTED, line: 190, col: 38 },
        kind: 'global-transparent',
      },
    ]);
    expect(edgeTargets(g)).toEqual([`${WANTED}:46 -> ${WANTED}:190`]);
  });

  it('keeps the basename fallback for a backend with no comparable path', () => {
    const g = flowGraphOf([ident(OTHER, 46, 9, 'q'), at(OTHER, 190, 38)]);
    applyBridgeRequests(g, [
      {
        from: [{ file: WANTED, line: 46, col: 9, name: 'q' }],
        to: { file: WANTED, line: 190, col: 38 },
        kind: 'global-transparent',
      },
    ]);
    expect(edgeTargets(g)).toEqual([`${OTHER}:46 -> ${OTHER}:190`]);
  });

  it('does not stand a NAMED endpoint Jelly never modelled on the nearest expression', () => {
    // `_.template(text)`: Jelly made a var for the callee `_.template` and one for
    // the call, both at column 3, and none for the argument `text` at column 14.
    // By name there is nothing; by column, the nearest var is the callee — which
    // would bridge `_.template` into its own call result, an edge that stands for
    // no value flow. An identifier's var starts where the identifier does, or is
    // absent.
    const g = flowGraphOf([
      at(WANTED, 15, 3, 'MemberExpression'),
      at(WANTED, 15, 3, 'CallExpression'),
    ]);
    applyBridgeRequests(g, [
      {
        from: [{ file: WANTED, line: 15, col: 14, name: 'text', nodeType: 'Identifier' }],
        to: { file: WANTED, line: 15, col: 3, nodeType: 'CallExpression' },
        kind: 'library-transform',
      },
    ]);
    expect(edgeTargets(g)).toEqual([]);
  });

  it('still resolves a NAMED endpoint by its exact column when the name index misses it', () => {
    // A var that STARTS at the identifier (`text.trim()` as one expression) is
    // the identifier's value widened, an acceptable over-approximation.
    const g = flowGraphOf([at(WANTED, 15, 14, 'CallExpression'), at(WANTED, 15, 3, 'CallExpression')]);
    applyBridgeRequests(g, [
      {
        from: [{ file: WANTED, line: 15, col: 14, name: 'text', nodeType: 'Identifier' }],
        to: { file: WANTED, line: 15, col: 3, nodeType: 'CallExpression' },
        kind: 'library-transform',
      },
    ]);
    expect(edgeTargets(g)).toEqual([`${WANTED}:15 -> ${WANTED}:15`]);
  });

  it('does not treat a path that merely ENDS with another as the same file', () => {
    // `.../pageA/index.js` vs `.../xpageA/index.js`: a bare
    // endsWith would call these one file. The separator anchor is what stops it.
    const NEAR = WANTED.replace('/pageA/', '/xpageA/');
    const g = flowGraphOf([ident(NEAR, 46, 9, 'q'), at(NEAR, 190, 38)]);
    applyBridgeRequests(g, [
      {
        from: [{ file: WANTED, line: 46, col: 9, name: 'q' }],
        to: { file: WANTED, line: 190, col: 38 },
        kind: 'global-transparent',
      },
    ]);
    // Falls back (nothing matches the real path), which is the documented
    // behaviour — the point is that it is a FALLBACK, not a path match.
    expect(edgeTargets(g)).toEqual([`${NEAR}:46 -> ${NEAR}:190`]);
  });
});

/**
 * Path-aware was still not enough: a name is not unique WITHIN a file either.
 * Measured on `@acme/common`, one module binds `config` four times — two
 * parameters and two `var`s, in four separate scopes — and the sink for
 * `this._axios.request(config)` was anchored on the first of them. The taint
 * arrived at the right `config` (the parameter on the line above) and the sink
 * sat on a different one, so the flow died one hop from the end.
 */
describe('binding resolution within one file', () => {
  const F = '/app/node_modules/@acme/common/dist/core/httpConnector/index.js';
  // The real module, reduced: `var config` (16), a param (26), the param that
  // matters (37), another `var` (50).
  const bindings = [16, 26, 37, 50].map((l) => ident(F, l, 24, 'config'));

  it('picks the binding that GOVERNS the use, not the first in the file', () => {
    const g = flowGraphOf([...bindings, at(F, 38, 30)]);
    applyBridgeRequests(g, [
      {
        from: [{ file: F, line: 38, col: 24, name: 'config' }],
        to: { file: F, line: 38, col: 30 },
        kind: 'global-transparent',
      },
    ]);
    // The edge must start at line 37 — the parameter of the enclosing function.
    expect(edgeTargets(g)).toEqual([`${F}:37 -> ${F}:38`]);
  });

  it('accepts a binding AFTER the use when none precedes it', () => {
    // A hoisted function declaration is bound below its first call.
    const g = flowGraphOf([ident(F, 90, 10, 'helper'), at(F, 12, 4)]);
    applyBridgeRequests(g, [
      {
        from: [{ file: F, line: 12, col: 10, name: 'helper' }],
        to: { file: F, line: 12, col: 4 },
        kind: 'global-transparent',
      },
    ]);
    expect(edgeTargets(g)).toEqual([`${F}:90 -> ${F}:12`]);
  });

  it('is a no-op when the name is bound only once', () => {
    const g = flowGraphOf([ident(F, 37, 24, 'sole'), at(F, 38, 30)]);
    applyBridgeRequests(g, [
      {
        from: [{ file: F, line: 38, col: 24, name: 'sole' }],
        to: { file: F, line: 38, col: 30 },
        kind: 'global-transparent',
      },
    ]);
    expect(edgeTargets(g)).toEqual([`${F}:37 -> ${F}:38`]);
  });
});
