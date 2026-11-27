import { describe, expect, it } from 'vitest';
import { CallGraphModel } from '../../src/reachability/analysis/callgraph.js';
import type { FrameworkCallEdge } from '../../src/reachability/analysis/callgraph.js';
import {
  allFrameworkInvocations,
  frameworkTechnique,
  frameworkTechniqueId,
  type FrameworkInvocation,
} from '../../src/reachability/framework/registry.js';
import type { JellyCallGraph } from '../../src/reachability/jelly/types.js';
import { buildCallLayer, buildDependencyLayer } from '../../src/reachability/analysis/flow-graph.js';
import type { TechniqueDescriptor, TechniqueId } from '../../src/core/flow-graph.js';

describe('framework technique ids', () => {
  it('are unique across the whole registry', () => {
    const models = allFrameworkInvocations();
    const ids = models.map(frameworkTechniqueId);
    // A collision would silently merge two frameworks' guarantees under one
    // dictionary entry — the exact mis-attribution the citation rule prevents.
    expect(new Set(ids).size).toBe(models.length);
  });

  it('carry the cited guarantee, the framework and the trigger kind', () => {
    for (const model of allFrameworkInvocations()) {
      const t = frameworkTechnique(model);
      expect(t.origin).toBe('marabou');
      // A framework contract ASSERTS the call; the JavaScript never expresses it.
      expect(t.epistemics).toBe('modeled');
      expect(t.framework).toBe(model.framework);
      expect(t.trigger).toBe(model.trigger.kind);
      // The whole point of the feature: a claim a reviewer can check.
      expect(t.guarantee).toBeTruthy();
    }
  });

  it('distinguish one attribute across different JSX element constraints', () => {
    const base = { framework: 'x', label: 'l', guarantee: 'g' };
    const intrinsic: FrameworkInvocation = {
      ...base,
      trigger: { kind: 'jsx-attr', attr: 'onChange', on: 'intrinsic' },
    };
    const imported: FrameworkInvocation = {
      ...base,
      trigger: { kind: 'jsx-attr', attr: 'onChange', on: { importedFrom: ['formik'] } },
    };
    // Dropping the constraint from the key would collide these — the Radix /
    // React Native confusion that `requires` exists to prevent.
    expect(frameworkTechniqueId(intrinsic)).not.toBe(frameworkTechniqueId(imported));
  });
});

/**
 * module(0) -> comp(1); comp(1) renders a handler(2) the framework invokes.
 * Jelly sees 0->1 only; 1->2 exists solely because a framework model says so.
 */
const CG: JellyCallGraph = {
  entries: ['index.js'],
  files: ['index.js'],
  functions: { 0: '0:1:1:20:1', 1: '0:2:1:10:1', 2: '0:4:1:6:1' },
  calls: {},
  fun2fun: [[0, 1]],
  call2fun: [],
};

const MODEL: FrameworkInvocation = {
  trigger: { kind: 'jsx-attr', attr: 'onChangeText' },
  framework: 'react-native',
  label: 'RN invokes TextInput.onChangeText',
  guarantee: 'TextInput: "Callback that is called when the text input\'s text changes."',
};

const span = (startLine: number, endLine: number) => ({
  file: '/proj/index.js',
  startLine,
  startCol: 1,
  endLine,
  endCol: 1,
});

function build(edges: FrameworkCallEdge[]) {
  return new CallGraphModel(CG, '/proj', new Map(), edges);
}

describe('CallGraphModel framework provenance', () => {
  it('keeps the model that justified a synthetic edge', () => {
    const m = build([{ caller: span(2, 10), callee: span(4, 6), model: MODEL }]);

    const claims = m.frameworkClaimsFor(1, 2);
    expect(claims).toHaveLength(1);
    expect(claims![0]!.model.framework).toBe('react-native');
    // The citation survives to the consumer — this is what was discarded before.
    expect(claims![0]!.model.guarantee).toContain('Callback that is called');
    expect(claims![0]!.corroborated).toBe(false);
  });

  it('marks an edge Jelly already observed as CORROBORATED, not asserted', () => {
    // 0 -> 1 is in fun2fun. A model that also justifies it is corroborating an
    // observed call, not asserting an unobserved one.
    const m = build([{ caller: span(1, 20), callee: span(2, 10), model: MODEL }]);

    const claims = m.frameworkClaimsFor(0, 1);
    expect(claims).toHaveLength(1);
    expect(claims![0]!.corroborated).toBe(true);
  });

  it('records every model justifying the same edge, not just the first', () => {
    const second: FrameworkInvocation = { ...MODEL, framework: 'expo', label: 'other' };
    const m = build([
      { caller: span(2, 10), callee: span(4, 6), model: MODEL },
      { caller: span(2, 10), callee: span(4, 6), model: second },
    ]);

    const claims = m.frameworkClaimsFor(1, 2);
    expect(claims).toHaveLength(2);
    expect(claims!.map((c) => c.model.framework)).toEqual(['react-native', 'expo']);
    // Neither claim is corroborated: Jelly never saw 1 -> 2. Two models agreeing
    // with each other is not an observation, and an earlier model having already
    // added the edge must not make a later one look like confirmation.
    expect(claims!.every((c) => !c.corroborated)).toBe(true);
  });

  it('names the framework-mediated hop on the evidence path', () => {
    const m = build([{ caller: span(2, 10), callee: span(4, 6), model: MODEL }]);
    const { parent } = m.computeReachable(m.entryFunctionIndices(['/proj/index.js']));
    const steps = m.pathTo(2, parent);

    // 0 -> 1 is Jelly's; 1 -> 2 is the modelled hop. The path must say WHICH.
    expect(steps).toHaveLength(3);
    expect(steps[0]!.via).toBeUndefined();
    expect(steps[1]!.via).toHaveLength(1);
    expect(steps[1]!.via![0]!.framework).toBe('react-native');
    expect(steps[1]!.via![0]!.epistemics).toBe('modeled');
    expect(steps[1]!.via![0]!.guarantee).toContain('Callback that is called');
    // The terminal hop has no next call, so nothing mediates it.
    expect(steps[2]!.via).toBeUndefined();
  });

  it('does NOT mark a hop whose edge Jelly observed for itself', () => {
    // A model that merely agrees with an edge already in `fun2fun` must not make
    // a fully-traced path read as framework-mediated.
    const m = build([{ caller: span(1, 20), callee: span(2, 10), model: MODEL }]);
    const { parent } = m.computeReachable(m.entryFunctionIndices(['/proj/index.js']));
    expect(m.pathTo(1, parent)[0]!.via).toBeUndefined();
  });

  it('still reports reachability unchanged (edges only ever ADD paths)', () => {
    const m = build([{ caller: span(2, 10), callee: span(4, 6), model: MODEL }]);
    const { reachable } = m.computeReachable(m.entryFunctionIndices(['/proj/index.js']));
    expect(reachable.has(2)).toBe(true); // reached only via the framework edge
  });
});


describe('call layer', () => {
  function layer() {
    const m = build([{ caller: span(2, 10), callee: span(4, 6), model: MODEL }]);
    const entries = m.entryFunctionIndices(['/proj/index.js']);
    const { parent } = m.computeReachable(entries);
    const techniques: Record<TechniqueId, TechniqueDescriptor> = {};
    return { l: buildCallLayer(m, [2], parent, entries, techniques), techniques };
  }

  it('INCLUDES the framework edge — the thing serializeSubgraph drops', () => {
    const { l } = layer();
    // 1 -> 2 exists only because a framework contract says so. Reading
    // `cg.fun2fun` instead of the solved graph leaves node 2 unreachable on
    // screen while the verdict rests on it.
    const edge = l.edges.find((e) => e.id === 'c:1->c:2');
    expect(edge).toBeDefined();
    expect(edge!.origin).toBe('marabou');
    expect(edge!.provenance).toHaveLength(1);
    expect(edge!.provenance[0]!.technique).toContain('react-native');
  });

  it('keeps Jelly edges attributed to Jelly', () => {
    const { l } = layer();
    const edge = l.edges.find((e) => e.id === 'c:0->c:1');
    expect(edge!.origin).toBe('jelly');
    expect(edge!.provenance.every((p) => p.origin === 'jelly')).toBe(true);
  });

  it('publishes the cited guarantee in the technique dictionary', () => {
    const { l, techniques } = layer();
    const id = l.edges.find((e) => e.id === 'c:1->c:2')!.provenance[0]!.technique;
    expect(techniques[id]!.guarantee).toContain('Callback that is called');
    expect(techniques[id]!.epistemics).toBe('modeled');
    // Jelly's own technique is registered too, so a legend can render both.
    expect(techniques['cg.jelly.fun2fun']!.epistemics).toBe('observed');
  });

  it('separates cleanly: filtering to jelly-origin reproduces fun2fun', () => {
    const { l } = layer();
    const jellyOnly = l.edges.filter((e) => e.origin === 'jelly').map((e) => e.id);
    // CG.fun2fun is exactly [[0,1]] — the enriched graph must remain separable
    // back into the original, or it cannot be used to validate the analysis.
    expect(jellyOnly).toEqual(['c:0->c:1']);
  });

  it('spends a tight edge budget on the path and the enrichments, not on noise', () => {
    const m = build([{ caller: span(2, 10), callee: span(4, 6), model: MODEL }]);
    const entries = m.entryFunctionIndices(['/proj/index.js']);
    const { parent } = m.computeReachable(entries);
    const techniques: Record<TechniqueId, TechniqueDescriptor> = {};
    // Room for ONE edge. A dense call graph measured on a real app produced 2050
    // edges over 150 nodes; dropping in arrival order would spend the whole
    // budget on ordinary observed calls and hide the thing the page is for.
    const l = buildCallLayer(m, [2], parent, entries, techniques, { maxEdges: 1 });

    expect(l.edges).toHaveLength(1);
    expect(l.budget.edgeCap).toBe(1);
    expect(l.budget.omitted.cappedEdges).toBeGreaterThan(0);
    // Truncation is never silent.
    expect(l.budget.truncated).toBe(true);
    // The surviving edge is on the evidence path.
    expect(l.edges[0]!.onPath).toBe(true);
  });

  it('reports the framework-edge canary', () => {
    const { l } = layer();
    // `resolved: 0` against a non-zero `requested` is how a broken span contract
    // shows up as a bug rather than as "this app uses no frameworks".
    expect(l.frameworkEdges).toEqual({ requested: 1, resolved: 1, edges: 1, inView: 1 });
  });

  it('counts PROPOSALS, not distinct edges, against what the scan asked for', () => {
    // Several constructs routinely land on ONE edge: nine JSX handlers in one
    // component share an enclosing-function pair. Reporting only the distinct
    // edge count against the proposal count reads as "the difference failed" —
    // on a real app that looked like 8 broken edges when none were broken.
    const second: FrameworkInvocation = { ...MODEL, framework: 'expo', label: 'other' };
    const m = build([
      { caller: span(2, 10), callee: span(4, 6), model: MODEL },
      { caller: span(2, 10), callee: span(4, 6), model: second }, // SAME pair
    ]);
    const entries = m.entryFunctionIndices(['/proj/index.js']);
    const { parent } = m.computeReachable(entries);
    const techniques: Record<TechniqueId, TechniqueDescriptor> = {};
    const l = buildCallLayer(m, [2], parent, entries, techniques, { frameworkEdgesRequested: 2 });

    expect(l.frameworkEdges.requested).toBe(2);
    expect(l.frameworkEdges.resolved).toBe(2); // both accepted
    expect(l.frameworkEdges.edges).toBe(1); // collapsing to one edge
  });

  it('separates "resolved into the graph" from "visible in this view"', () => {
    // An edge that resolved but sits AWAY from the seeded targets falls outside
    // the bounded subgraph. Counting that as "not resolved" produced a false
    // alarm on a real app: 26 found, 0 shown, and a message calling it a bug
    // when the edges were fine and simply far from the vulnerable call chain.
    const m = build([{ caller: span(2, 10), callee: span(4, 6), model: MODEL }]);
    const entries = m.entryFunctionIndices(['/proj/index.js']);
    const { parent } = m.computeReachable(entries);
    const techniques: Record<TechniqueId, TechniqueDescriptor> = {};
    // Seed on the ENTRY only, with no neighbourhood: the 1->2 framework edge
    // resolved into the model but cannot appear here.
    const l = buildCallLayer(m, [0], parent, entries, techniques, { hops: 0, maxNodes: 1 });

    expect(l.frameworkEdges.resolved).toBe(1); // it IS in the call graph
    expect(l.frameworkEdges.inView).toBe(0); // just not in this window
    // Which means the canary must NOT fire.
    expect(l.frameworkEdges.resolved === 0 && l.frameworkEdges.requested > 0).toBe(false);
  });

  it('marks path nodes and reports an untruncated budget', () => {
    const { l } = layer();
    const onPath = l.nodes.filter((n) => n.roles.some((r) => r.kind === 'on-path'));
    expect(onPath.map((n) => n.id).sort()).toEqual(['c:0', 'c:1', 'c:2']);
    expect(l.budget.truncated).toBe(false);
  });
});

/**
 * A graph in the shape Jelly SERIALIZES: functions first, then one top-level
 * function per file, in `files` order. index.js (module 1) requires lib.js
 * (module 2) and calls `f` (0), which lives in lib.js.
 */
const IMPORT_CG: JellyCallGraph = {
  entries: ['index.js'],
  files: ['index.js', 'lib.js'],
  functions: { 0: '1:2:1:4:2', 1: '0:1:1:5:1', 2: '1:1:1:6:1' },
  calls: { 3: '0:1:11:1:26', 4: '0:3:1:3:4' },
  fun2fun: [
    [1, 2],
    [1, 0],
  ],
  call2fun: [
    [3, 2],
    [4, 0],
  ],
};

describe('call vs dependency layers', () => {
  const m = new CallGraphModel(IMPORT_CG, '/proj', new Map(), []);
  const entries = m.entryFunctionIndices(['/proj/index.js']);
  const { parent } = m.computeReachable(entries);

  it('recognises the module functions by Jelly\'s serialization order', () => {
    expect(m.isModuleFunction(1)).toBe(true);
    expect(m.isModuleFunction(2)).toBe(true);
    expect(m.isModuleFunction(0)).toBe(false);
    expect(m.moduleOfFunction(0)).toBe(2);
    // The hand-built graph above does not follow that order, so it has none —
    // the guard, not a coincidence.
    expect(new CallGraphModel(CG, '/proj', new Map(), []).isModuleFunction(2)).toBe(false);
  });

  it('keeps calls in the call layer and moves the import out of it', () => {
    const l = buildCallLayer(m, [0], parent, entries, {});
    expect(l.edges.map((e) => e.id)).toEqual(['c:1->c:0']);
    // lib.js's top level calls nothing, so it is only a file: not a call node.
    expect(l.nodes.map((n) => n.id).sort()).toEqual(['c:0', 'c:1']);
    expect(l.edges[0]!.sites![0]).toMatchObject({ startLine: 3, startCol: 1, endLine: 3, endCol: 4 });
    expect(l.nodes.find((n) => n.id === 'c:0')!.payload.span).toEqual({
      startLine: 2,
      startCol: 1,
      endLine: 4,
      endCol: 2,
    });
  });

  it('shows the import between FILES, with the function-level edge it stands for', () => {
    const techniques: Record<TechniqueId, TechniqueDescriptor> = {};
    const d = buildDependencyLayer(m, [0], parent, entries, techniques);
    expect(d.edges).toHaveLength(1);
    expect(d.edges[0]).toMatchObject({
      from: 'd:0',
      to: 'd:1',
      layer: 'dependency',
      origin: 'jelly',
      via: [{ from: 'c:1', to: 'c:2' }],
      callLine: 1,
    });
    expect(d.nodes.map((n) => [n.id, n.payload.file, n.payload.moduleNode]).sort()).toEqual([
      ['d:0', 'index.js', 'c:1'],
      ['d:1', 'lib.js', 'c:2'],
    ]);
    expect(d.nodes.find((n) => n.id === 'd:0')!.roles.map((r) => r.kind)).toContain('entry');
    expect(techniques['dep.jelly.require']?.epistemics).toBe('observed');
  });
});
