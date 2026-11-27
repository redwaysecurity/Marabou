import { describe, expect, it } from 'vitest';
import { CallGraphModel } from '../../src/reachability/analysis/callgraph.js';
import type { JellyCallGraph } from '../../src/reachability/jelly/types.js';

const PROJ = '/proj';

/**
 * module(0) -> main(1) -> reachableFn(3) -> lodash.template(5)
 * plus a sibling helper(6) called by main(1) but off the path, and deadFn(4).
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
    6: '1:5:1:5:9',
  },
  calls: {},
  fun2fun: [
    [0, 1],
    [1, 3],
    [3, 5],
    [1, 6],
  ],
  call2fun: [],
};

const versions = new Map([['lodash', '4.17.15']]);

function built() {
  const m = new CallGraphModel(CG, PROJ, versions);
  const { parent } = m.computeReachable(m.entryFunctionIndices([`${PROJ}/index.js`]));
  return { m, parent };
}

describe('CallGraphModel.serializeSubgraph', () => {
  it('marks the entry→target path and includes neighborhood edges', () => {
    const { m, parent } = built();
    const g = m.serializeSubgraph([5], parent, 2);

    const ids = g.nodes.map((n) => n.id).sort((a, b) => a - b);
    // path nodes 0,1,3,5 are present; helper(6) enters via the 1-hop neighborhood.
    expect(ids).toEqual(expect.arrayContaining([0, 1, 3, 5, 6]));

    const onPath = new Set(g.nodes.filter((n) => n.onEvidencePath).map((n) => n.id));
    expect([...onPath].sort((a, b) => a - b)).toEqual([0, 1, 3, 5]);
    expect(onPath.has(6)).toBe(false); // off the evidence path

    // lodash node flagged as dependency (not inApp); app fns are inApp.
    expect(g.nodes.find((n) => n.id === 5)?.inApp).toBe(false);
    expect(g.nodes.find((n) => n.id === 3)?.inApp).toBe(true);

    // edges only between included nodes, matching fun2fun.
    const edgeKeys = new Set(g.edges.map((e) => `${e.from}->${e.to}`));
    expect(edgeKeys.has('0->1')).toBe(true);
    expect(edgeKeys.has('3->5')).toBe(true);
    expect(edgeKeys.has('1->6')).toBe(true);
  });

  it('bounds the subgraph by maxNodes while keeping path nodes', () => {
    const { m, parent } = built();
    const g = m.serializeSubgraph([5], parent, 2, 4);
    // Path is 4 nodes (0,1,3,5) — all retained even at the cap.
    for (const id of [0, 1, 3, 5]) expect(g.nodes.some((n) => n.id === id)).toBe(true);
  });
});
