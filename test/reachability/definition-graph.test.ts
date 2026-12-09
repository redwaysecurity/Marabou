import { mkdtempSync, mkdirSync, realpathSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';
import type { NodePath } from '@babel/traverse';
import { describe, expect, it } from 'vitest';
import { buildDefinitionLayer } from '../../src/reachability/taint/definition-graph.js';
import type { FlowGraph } from '../../src/reachability/taint/engine.js';
import type { DefinitionFlowLayer, FlowEdge } from '../../src/core/flow-graph.js';

/**
 * The DEFINITION layer, built from the program text alone.
 *
 * No Jelly: a synthetic `FlowGraph` whose variables are anchored on nodes of a
 * Babel parse of a small program, exactly as the real backends anchor theirs
 * (one variable per binding at its declaration, one per call/member expression),
 * and a chain of those variables standing for the engine's reached path. What is
 * asserted is the shape the user asked for: one node per DEFINITION, one labelled
 * TRANSFORMATION per edge, in order — for the six programs the brief names.
 */

const traverse = ((traverseModule as unknown as { default?: unknown }).default ??
  traverseModule) as unknown as (ast: unknown, v: unknown) => void;

interface Anchor {
  /** Bind to the declaration identifier of this name. */
  name?: string;
  /** Bind to the first node whose source text equals this. */
  text?: string;
  /** Node type to match when `text` is ambiguous. */
  type?: string;
  /** Unlocated variable (no node). */
  unlocated?: string;
  kind?: string;
}

function mkGraph(code: string, anchors: Anchor[]): { graph: FlowGraph; dir: string; file: string } {
  const dir = realpathSync(mkdtempSync(path.join(os.tmpdir(), 'marabou-defgraph-')));
  mkdirSync(path.join(dir, 'src'));
  const file = path.join(dir, 'src', 'app.ts');
  writeFileSync(file, code);
  const ast = parse(code, { sourceType: 'module', plugins: ['typescript', 'jsx'] });
  const idents: NodePath[] = [];
  const all: NodePath[] = [];
  traverse(ast, {
    enter(p: NodePath) {
      all.push(p);
      if (p.isIdentifier()) idents.push(p);
    },
  });
  const allVars: any[] = [];
  const locCache = new Map<any, any>();
  for (const a of anchors) {
    let node: any;
    if (a.name) {
      const decl = idents.find((p) => (p.node as any).name === a.name && p.scope.getBinding(a.name!)?.identifier === p.node);
      if (!decl) throw new Error(`no binding ${a.name}`);
      node = decl.node;
    } else if (a.text) {
      const hit = all.find((p) => (!a.type || p.node.type === a.type) && code.slice(p.node.start!, p.node.end!) === a.text);
      if (!hit) throw new Error(`no node for ${a.text}`);
      node = hit.node;
    }
    const v: any = { index: allVars.length, node, ...(a.unlocated ? { repr: a.unlocated, kind: a.kind ?? 'FunctionReturnVar' } : {}) };
    allVars.push(v);
    if (node) {
      node.loc.filename = file;
      locCache.set(v, {
        file,
        base: 'app.ts',
        line: node.loc.start.line,
        col: node.loc.start.column + 1,
        name: node.type === 'Identifier' ? node.name : undefined,
        type: node.type,
      });
    }
  }
  const graph = {
    fragmentState: undefined,
    fwd: new Map(),
    allVars,
    byNode: new Map(),
    rep: (v: any) => v,
    bridgeKind: new Map(),
    locCache,
    byBaseLine: new Map(),
    byIdentName: new Map(),
  } as unknown as FlowGraph;
  return { graph, dir, file };
}

/** `name#v` for a binding node, else the kind, plus the line — readable in a failure. */
function nodeName(layer: DefinitionFlowLayer, id: string): string {
  const n = layer.nodes.find((x) => x.id === id)!;
  const p = n.payload;
  // The sink argument keeps the datum's name, but reads as what it is here.
  const nm = p.kind === 'sink-arg' ? 'sink-arg' : p.name ? (p.versions > 1 ? `${p.name}#${p.version}` : p.name) : p.kind;
  return `${nm}@${p.site.startLine}`;
}

/** The step number of `e` along trace `i` — the TRACE's, never the edge's. */
function stepNo(layer: DefinitionFlowLayer, e: FlowEdge, i = 0): number | undefined {
  return layer.traces[i]!.steps?.[e.id];
}

/** The trace's edges in step order, rendered `from --op:label--> to`. */
function steps(layer: DefinitionFlowLayer, i = 0): string[] {
  const t = layer.traces[i]!;
  const es = t.edgeIds
    .map((id) => layer.edges.find((e) => e.id === id)!)
    .sort((a, b) => (stepNo(layer, a, i) ?? 0) - (stepNo(layer, b, i) ?? 0) || a.from.localeCompare(b.from));
  return es.map(
    (e) =>
      `${stepNo(layer, e, i)} ${nodeName(layer, e.from)} --${e.transform!.op}:${e.transform!.label}${e.transform!.merged ? ' MERGED' : ''}--> ${nodeName(layer, e.to)}`,
  );
}

function build(code: string, anchors: Anchor[], chain: number[], sinkLine: number, sinkArg?: { line: number; col: number; name?: string }) {
  const { graph, dir } = mkGraph(code, anchors);
  const techniques = {};
  const layer = buildDefinitionLayer(graph, [{ advisoryId: 'A', sink: { file: 'src/app.ts', line: sinkLine, ...(sinkArg ? { arg: sinkArg } : {}) }, vars: chain }], dir, techniques, {
    backend: 'dataflow',
    sourceVars: [{ index: 0, taxonomy: 'test', label: 'input' }],
  });
  return { layer, techniques };
}

const on = (e: FlowEdge) => e.transform!;

describe('definition layer — the six programs of the brief', () => {
  it('(a) plain copy: an `=` edge so the flow is not broken', () => {
    const code = `declare const x: string;\ndeclare function sink(v: unknown): void;\nconst y = x;\nsink(y);\n`;
    const { layer } = build(code, [{ name: 'x' }, { name: 'y' }], [0, 1], 4);
    expect(steps(layer)).toEqual(['1 x@1 --assign:pass-through--> y@3', '2 y@3 --assign:pass-through--> sink-arg@4']);
    // Handing the value to the call does not change it: the step is a pass-through
    // whose ROLE says where it goes, and the node is still `y`.
    const into = layer.edges.find((e) => stepNo(layer, e) === 2)!;
    expect(on(into).role).toBe('arg #0 of sink(·)');
    const param = layer.edges.find((e) => on(e).op === 'param');
    expect(param).toBeUndefined();
    expect(layer.nodes.find((n) => n.payload.kind === 'sink-arg')!.payload.name).toBe('y');
    const sink = layer.nodes.find((n) => n.payload.kind === 'sink-arg')!;
    expect(sink.roles.some((r) => r.kind === 'sink')).toBe(true);
    expect(layer.nodes.find((n) => n.payload.name === 'x')!.roles.some((r) => r.kind === 'source')).toBe(true);
  });

  it('(b) concatenation with a literal: the edge names the operator and the literal', () => {
    const code = `declare const x: string;\ndeclare function sink(v: unknown): void;\nconst y = x + "a";\nsink(y);\n`;
    const { layer } = build(code, [{ name: 'x' }, { name: 'y' }], [0, 1], 4);
    expect(steps(layer)).toEqual(['1 x@1 --plus:· + "a"--> y@3', '2 y@3 --assign:pass-through--> sink-arg@4']);
    const e = layer.edges.find((x) => on(x).op === 'plus')!;
    expect(on(e).literals).toEqual(['"a"']);
    expect(on(e).role).toBe('left');
  });

  it('(c) reassignment: each definition is its own node, versioned', () => {
    const code = `declare const x: string;\ndeclare function sink(v: unknown): void;\nlet y = x;\ny = y + "a";\nsink(y);\n`;
    // ONE Jelly variable for `y` (flow-insensitive) — the versions are ours.
    const { layer } = build(code, [{ name: 'x' }, { name: 'y' }], [0, 1], 5);
    expect(steps(layer)).toEqual([
      '1 x@1 --assign:pass-through--> y#1@3',
      '2 y#1@3 --plus:· + "a"--> y#2@4',
      '3 y#2@4 --assign:pass-through--> sink-arg@5',
    ]);
    const ys = layer.nodes.filter((n) => n.payload.kind === 'binding' && n.payload.name === 'y');
    expect(ys.map((n) => n.payload.version).sort()).toEqual([1, 2]);
    expect(ys.every((n) => n.payload.versions === 2)).toBe(true);
  });

  it('(d) two inputs: two edges sharing one operation id and one step number', () => {
    const code = `declare const x: string;\ndeclare const y: string;\ndeclare function sink(v: unknown): void;\nconst z = x + y;\nsink(z);\n`;
    const { layer } = build(code, [{ name: 'x' }, { name: 'z' }], [0, 1], 5);
    expect(steps(layer)).toEqual(['1 x@1 --plus:· + y--> z@4', '2 z@4 --assign:pass-through--> sink-arg@5']);
    const plus = layer.edges.filter((e) => on(e).op === 'plus');
    expect(plus).toHaveLength(2);
    const [a, b] = plus;
    expect(on(a!).opId).toBe(on(b!).opId);
    // The sibling operand is drawn (history), shares the step number, but is not on the path.
    const fromY = plus.find((e) => nodeName(layer, e.from).startsWith('y@'))!;
    expect(stepNo(layer, fromY)).toBe(1);
    expect(fromY.onPath).toBeUndefined();
    expect(on(fromY).label).toBe('x + ·');
    expect(on(fromY).role).toBe('right');
  });

  it('(e) call, return, template: parameter and return steps, then the template', () => {
    const code = [
      'declare const x: string;',
      'declare function sink(v: unknown): void;',
      'function f(p: string) {',
      '  return p.trim();',
      '}',
      'const r = f(x);',
      'sink(`${r}/q`);',
      '',
    ].join('\n');
    // Jelly's chain: x → p (param) → FunctionReturnVar(f) [no node] → f(x) call → r
    const { layer } = build(
      code,
      [{ name: 'x' }, { name: 'p' }, { unlocated: 'Return[f]' }, { text: 'f(x)', type: 'CallExpression' }, { name: 'r' }],
      [0, 1, 2, 3, 4],
      7,
    );
    expect(steps(layer)).toEqual([
      '1 x@1 --param:parameter binding--> p@3',
      '2 p@3 --method:·.trim()--> call-result@4',
      '3 call-result@4 --return:return from f(…)--> r@6',
      // The template IS the sink argument: its operation arrives on the sink node.
      '4 r@6 --template:`${·}/q`--> sink-arg@7',
    ]);
    const tpl = layer.edges.find((e) => on(e).op === 'template')!;
    expect(on(tpl).literals).toEqual(['"/q"']);
  });

  it('(f) a branch: both reaching definitions feed the read, flagged merged', () => {
    const code = [
      'declare const x: string;',
      'declare const c: boolean;',
      'declare function sink(v: unknown): void;',
      'let y = x;',
      'if (c) { y = y + "a"; }',
      'sink(y);',
      '',
    ].join('\n');
    const { layer } = build(code, [{ name: 'x' }, { name: 'y' }], [0, 1], 6);
    const s = steps(layer);
    expect(s).toContain('1 x@1 --assign:pass-through--> y#1@4');
    expect(s).toContain('2 y#1@4 --plus:· + "a"--> y#2@5');
    expect(s).toContain('3 y#1@4 --assign:pass-through MERGED--> sink-arg@6');
    expect(s).toContain('3 y#2@5 --assign:pass-through MERGED--> sink-arg@6');
    expect(s).toHaveLength(4);
    // The two merge edges are one operation.
    const merged = layer.edges.filter((e) => on(e).merged);
    expect(new Set(merged.map((e) => on(e).opId)).size).toBe(1);
  });
});

describe('definition layer — rules', () => {
  it('a loop-carried definition reads as a self edge, never a missing one', () => {
    const code = [
      'declare const x: string;',
      'declare function sink(v: unknown): void;',
      'let y = x;',
      'for (let i = 0; i < 3; i++) { y = y + "a"; }',
      'sink(y);',
      '',
    ].join('\n');
    const { layer } = build(code, [{ name: 'x' }, { name: 'y' }], [0, 1], 5);
    const plus = layer.edges.filter((e) => on(e).op === 'plus');
    // y#1 → y#2 (first iteration) and y#2 → y#2 (every later one).
    expect(plus.map((e) => `${nodeName(layer, e.from)}>${nodeName(layer, e.to)}`).sort()).toEqual(['y#1@3>y#2@4', 'y#2@4>y#2@4']);
    // The read after the loop may see either.
    const intoSink = layer.edges.filter((e) => nodeName(layer, e.to).startsWith('sink-arg'));
    expect(intoSink.every((e) => on(e).merged)).toBe(true);
    expect(intoSink).toHaveLength(2);
  });

  it('a transparent builtin is a call step naming the callee', () => {
    const code = `declare const x: string;\ndeclare function sink(v: unknown): void;\nconst d = decodeURIComponent(x);\nsink(d);\n`;
    const { layer } = build(code, [{ name: 'x' }, { name: 'd' }], [0, 1], 4);
    expect(steps(layer)[0]).toBe('1 x@1 --call:decodeURIComponent(·)--> d@3');
  });

  it('object property, member read and destructuring are named operations', () => {
    const code = [
      'declare const x: string;',
      'declare function sink(v: unknown): void;',
      'const cfg = { url: x, method: "GET" };',
      'const u = cfg.url;',
      'const { url } = cfg;',
      'sink(u);',
      '',
    ].join('\n');
    const { layer } = build(code, [{ name: 'x' }, { name: 'cfg' }, { name: 'u' }], [0, 1, 2], 6);
    const s = steps(layer);
    expect(s[0]).toBe('1 x@1 --property:{ url: ·, method: "GET" }--> cfg@3');
    expect(s[1]).toBe('2 cfg@3 --member:·.url--> u@4');
    // Full history: the destructuring consumer of `cfg` is drawn too, off the path.
    const de = layer.edges.find((e) => on(e).op === 'destructure')!;
    expect(de).toBeDefined();
    expect(on(de).label).toBe('{ url } = ·');
    expect(stepNo(layer, de)).toBeUndefined();
    expect(on(de).seq).toBeUndefined(); // the builder writes no number onto an edge
    expect(nodeName(layer, de.to)).toBe('url@5');
  });

  it('a constant definition is a leaf that shows its value', () => {
    const code = `declare function sink(v: unknown): void;\nconst k = "abc";\nconst y = k + "/x";\nsink(y);\n`;
    const { layer } = build(code, [{ name: 'k' }, { name: 'y' }], [0, 1], 4);
    const k = layer.nodes.find((n) => n.payload.name === 'k')!;
    expect(k.payload.init).toBe('"abc"');
    expect(layer.edges.filter((e) => e.to === k.id)).toHaveLength(0);
  });

  it('a step the text cannot explain is a `flow` edge, so the chain is never broken', () => {
    const code = `declare const x: string;\ndeclare function sink(v: unknown): void;\nconst y = somethingElse();\nsink(y);\n`;
    const { layer } = build(code, [{ name: 'x' }, { name: 'y' }], [0, 1], 4);
    const s = steps(layer);
    expect(s[0]).toBe('1 x@1 --flow:value flow (Jelly)--> y@3');
    expect(s[1]).toBe('2 y@3 --assign:pass-through--> sink-arg@4');
  });

  it('a node-less hop is kept as an `unlocated` node when it cannot be stepped over', () => {
    const code = `declare const x: string;\ndeclare function sink(v: unknown): void;\nconst y = x;\nsink(y);\n`;
    // The chain ENDS on a node-less variable: nothing to step over to.
    const { layer } = build(code, [{ name: 'x' }, { unlocated: 'Object[cfg].p', kind: 'ObjectPropertyVar' }], [0, 1], 4);
    const u = layer.nodes.find((n) => n.payload.kind === 'unlocated')!;
    expect(u.payload.repr).toBe('Object[cfg].p');
    expect(layer.edges.some((e) => e.to === u.id && on(e).op === 'flow')).toBe(true);
  });

  it('provenance: the step the engine took keeps its reason, history is attributed to the text', () => {
    const code = `declare const x: string;\ndeclare function sink(v: unknown): void;\nconst y = x + "a";\nconst other = y.length;\nsink(y);\n`;
    const { layer, techniques } = build(code, [{ name: 'x' }, { name: 'y' }], [0, 1], 5);
    const step = layer.edges.find((e) => on(e).op === 'plus')!;
    expect(step.provenance.map((p) => p.technique)).toEqual(['vf.jelly.subset']);
    const hist = layer.edges.find((e) => nodeName(layer, e.to).startsWith('other'))!;
    expect(hist.provenance.map((p) => p.technique)).toEqual(['vf.marabou.ast-definition']);
    expect((techniques as Record<string, { epistemics: string }>)['vf.marabou.ast-definition']!.epistemics).toBe('modeled');
  });

  it('a container mutation is an operation on the container, named by its method or property', () => {
    const code = [
      'declare const x: string;',
      'declare function sink(v: unknown): void;',
      'const values: string[] = [];',
      'values.push(x);',
      'const cfg: Record<string, unknown> = {};',
      'cfg.url = x;',
      'sink(values);',
      '',
    ].join('\n');
    // The engine bridges `x → values` and `x → cfg` (element-to-container,
    // property-assign-to-object): no text DEFINES either from x.
    const { layer } = build(code, [{ name: 'x' }, { name: 'values' }], [0, 1], 7);
    expect(steps(layer)[0]).toBe('1 x@1 --element:values.push(·)--> values@3');
    const { layer: l2 } = build(code, [{ name: 'x' }, { name: 'cfg' }], [0, 1], 7);
    expect(steps(l2)[0]).toBe('1 x@1 --property:cfg.url = ·--> cfg@5');
  });

  it('a `return` in some OTHER function never explains a step', () => {
    const code = [
      'declare const x: string;',
      'declare function sink(v: unknown): void;',
      'declare function setY(v: string): void;',
      'let y = "";',
      'function run() { setY(x); return [sink(x)]; }',
      'sink(y);',
      '',
    ].join('\n');
    // x reaches y through a modelled setter (a bridge, no text defines y from x);
    // the `return [sink(x)]` in `run` is a read of x inside a return, but `y` is
    // not the result of calling `run` — so it must NOT be drawn as a return.
    const { graph, dir } = mkGraph(code, [{ name: 'x' }, { name: 'y' }]);
    graph.bridgeKind.set('0->1', [{ technique: 'react-state', corroborated: false }]);
    const layer = buildDefinitionLayer(graph, [{ advisoryId: 'A', sink: { file: 'src/app.ts', line: 6 }, vars: [0, 1] }], dir, {});
    const first = steps(layer)[0]!;
    expect(first).not.toContain('return');
    expect(first).toMatch(/--bridge:react state/);
  });

  it('a second trace over the same chain carries every merge edge, not the first one found', () => {
    const code = [
      'declare const x: string;',
      'declare const c: boolean;',
      'declare function sink(v: unknown): void;',
      'function load(p: string) { sink(p); }',
      'let y = x;',
      'if (c) { y = y + "a"; }',
      'load(y);',
      '',
    ].join('\n');
    const { graph, dir } = mkGraph(code, [{ name: 'x' }, { name: 'y' }, { name: 'p' }]);
    const traces = [
      { advisoryId: 'A', sink: { file: 'src/app.ts', line: 4 }, vars: [0, 1, 2] },
      { advisoryId: 'B', sink: { file: 'src/app.ts', line: 4 }, vars: [0, 1, 2] },
    ];
    const layer = buildDefinitionLayer(graph, traces, dir, {});
    for (const t of layer.traces) {
      const intoP = t.edgeIds
        .map((id) => layer.edges.find((e) => e.id === id)!)
        .filter((e) => nodeName(layer, e.to).startsWith('p@'));
      expect(intoP.map((e) => nodeName(layer, e.from)).sort(), t.advisoryId).toEqual(['y#1@5', 'y#2@6']);
      expect(intoP.every((e) => on(e).merged)).toBe(true);
    }
  });

  it('step numbers belong to the trace: two traces over one sink each number their own edges 1..n', () => {
    const code = [
      'declare const x: string;',
      'declare const c: boolean;',
      'declare function sink(v: unknown): void;',
      'function load(p: string) { sink(p); }',
      'let y = x;',
      'if (c) { y = y + "a"; }',
      'load(y);',
      'const z = x;',
      'load(z);',
      '',
    ].join('\n');
    const { graph, dir } = mkGraph(code, [{ name: 'x' }, { name: 'y' }, { name: 'p' }, { name: 'z' }]);
    const A = { advisoryId: 'A', sink: { file: 'src/app.ts', line: 4 }, vars: [0, 1, 2] };
    const B = { advisoryId: 'B', sink: { file: 'src/app.ts', line: 4 }, vars: [0, 3, 2] };
    const alone = buildDefinitionLayer(graph, [A], dir, {});
    const both = buildDefinitionLayer(graph, [A, B], dir, {});
    const [tA, tB] = both.traces;
    // Edges are shared (one object per edge id) — `p → sink-arg` is on both traces.
    const shared = tA!.edgeIds.filter((id) => tB!.edgeIds.includes(id));
    expect(shared.length).toBeGreaterThan(0);
    for (const t of both.traces) {
      // Contiguous 1..n over the trace's own edges (one number per operation).
      const nums = [...new Set(t.edgeIds.map((id) => t.steps![id]))].sort((a, b) => a! - b!);
      expect(nums[0]).toBe(1);
      expect(nums).toEqual(nums.map((_, i) => i + 1));
      // Every edge of the trace is numbered; no edge carries a number itself.
      expect(t.edgeIds.every((id) => t.steps![id] !== undefined)).toBe(true);
    }
    expect(both.edges.every((e) => e.transform?.seq === undefined)).toBe(true);
    // Building B did not renumber A.
    expect(tA!.steps).toEqual(alone.traces[0]!.steps);
    // An edge exclusive to A (`y#1 → y#2`) has no number in B's view, and vice versa.
    const onlyA = tA!.edgeIds.filter((id) => !tB!.edgeIds.includes(id));
    const onlyB = tB!.edgeIds.filter((id) => !tA!.edgeIds.includes(id));
    expect(onlyA.length).toBeGreaterThan(0);
    expect(onlyB.length).toBeGreaterThan(0);
    for (const id of onlyA) expect(tB!.steps![id], id).toBeUndefined();
    for (const id of onlyB) expect(tA!.steps![id], id).toBeUndefined();
    // The shared last step is the LAST of each trace, whatever its number there.
    for (const t of both.traces) {
      const max = Math.max(...t.edgeIds.map((id) => t.steps![id]!));
      for (const id of shared) expect(t.steps![id]).toBe(max);
    }
  });

  it('a sink variable unified with another (a Jelly representative) is anchored where the SINK reads it', () => {
    const code = [
      'declare const x: string;',
      'declare function sink(v: unknown): void;',
      'function inner(v: string) { sink(v); }',
      'function outer(w: string) { inner(w); }',
      'outer(x);',
      '',
    ].join('\n');
    const { graph, dir } = mkGraph(code, [{ name: 'x' }, { name: 'w' }, { name: 'v' }]);
    // `v` and `w` always hold the same value: Jelly unifies them under `w`.
    const vars = graph.allVars;
    graph.rep = (v: any) => (v === vars[2] ? vars[1] : v);
    // The engine ends the chain at the sink's OWN variable (index 2), whose representative is 1.
    const layer = buildDefinitionLayer(graph, [{ advisoryId: 'A', sink: { file: 'src/app.ts', line: 3 }, vars: [0, 1, 2] }], dir, {}, {
      sinkVars: [{ index: 1, origin: 'spec-match', label: 'sink()' }],
    });
    const t = layer.traces[0]!;
    const last = t.edgeIds.map((id) => layer.edges.find((e) => e.id === id)!).sort((a, b) => t.steps![a.id]! - t.steps![b.id]!).at(-1)!;
    expect(nodeName(layer, last.to)).toBe('sink-arg@3');
    expect(nodeName(layer, last.from)).toBe('v@3'); // not `w` — where the sink reads it
    const sinkNode = layer.nodes.find((n) => n.id === last.to)!;
    expect(sinkNode.roles.some((r) => r.kind === 'sink' && r.label === 'sink()')).toBe(true); // looked up through the representative
    expect(layer.nodes.some((n) => n.payload.kind === 'unlocated')).toBe(false);
  });

  it('a compound sink argument that IS the last hop is one node, not an expression plus a copy', () => {
    const code = [
      'declare const term: string;',
      'declare function get(url: string, cfg: unknown): void;',
      "get('/search', { params: { q: term } });",
      '',
    ].join('\n');
    const { layer } = build(code, [{ name: 'term' }, { text: '{ q: term }' }, { text: '{ params: { q: term } }' }], [0, 1, 2], 3);
    const sinks = layer.nodes.filter((n) => n.payload.kind === 'sink-arg');
    expect(sinks).toHaveLength(1);
    expect(sinks[0]!.payload.site.text).toBe('{ params: { q: term } }');
    expect(sinks[0]!.roles.some((r) => r.kind === 'sink')).toBe(true);
    // One node per span: nothing else occupies the outer literal's span.
    const same = layer.nodes.filter((n) => n.payload.site.startCol === sinks[0]!.payload.site.startCol && n.payload.site.startLine === 3);
    expect(same).toHaveLength(1);
    expect(layer.edges.some((e) => on(e).op === 'flow')).toBe(false);
    expect(steps(layer)).toEqual(['1 term@1 --property:{ q: · }--> expression@3', '2 expression@3 --property:{ params: · }--> sink-arg@3']);
  });

  it('a sink argument that is itself a call: the trace ends at the OUTER call’s argument, through the inner call', () => {
    const code = [
      'declare const x: string;',
      'declare function sink(v: unknown): void;',
      'function resolve(candidate: string) { return candidate; }',
      'sink(resolve(x));',
      '',
    ].join('\n');
    // The engine's path went through `resolve`: x → candidate → (return) → the call `resolve(x)`.
    const { layer } = build(code, [{ name: 'x' }, { name: 'candidate' }, { text: 'resolve(x)' }], [0, 1, 2], 4);
    expect(steps(layer)).toEqual([
      '1 x@1 --param:parameter binding--> candidate@3',
      '2 candidate@3 --return:return from resolve(…)--> sink-arg@4',
    ]);
    // Not `x` handed to resolve: that would be a second, disconnected ending.
    const sinks = layer.nodes.filter((n) => n.payload.kind === 'sink-arg');
    expect(sinks).toHaveLength(1);
    expect(sinks[0]!.payload.site.text).toBe('resolve(x)');
  });

  it('a receiver-only sink (`child.normalize()`) ends the trace at the receiver, named as such', () => {
    const code = [
      'declare const input: { normalize(): void };',
      'const child = input;',
      'child.normalize();',
      '',
    ].join('\n');
    const { layer } = build(code, [{ name: 'input' }, { name: 'child' }], [0, 1], 3);
    const sinks = layer.nodes.filter((n) => n.payload.kind === 'sink-arg');
    expect(sinks).toHaveLength(1);
    expect(sinks[0]!.payload.site.text).toBe('child.normalize()');
    expect(steps(layer)).toEqual(['1 input@1 --assign:pass-through--> child@2', '2 child@2 --assign:pass-through--> sink-arg@3']);
    const last = layer.edges.find((e) => e.to === sinks[0]!.id)!;
    expect(on(last).role).toBe('receiver of child.normalize()');
  });

  it('a bare identifier hop handed to an inner call still ends at that inner call', () => {
    // The chain ends at `v` (the engine did NOT go through g): the innermost call taking `v` is right.
    const code = [
      'declare const v: string;',
      'declare function g(a: string): string;',
      'declare function sink(s: string): void;',
      'sink(g(v));',
      '',
    ].join('\n');
    const { layer } = build(code, [{ name: 'v' }], [0], 4);
    const sinks = layer.nodes.filter((n) => n.payload.kind === 'sink-arg');
    expect(sinks).toHaveLength(1);
    expect(sinks[0]!.payload.name).toBe('v');
    expect(layer.edges.find((e) => e.to === sinks[0]!.id)!.transform!.role).toBe('arg #0 of g(·)');
  });

  it('a property-assignment sink (`el.innerHTML = x`) ends the trace at the assigned value', () => {
    const code = [
      'declare const draft: string;',
      'declare const host: { innerHTML: string };',
      'host.innerHTML = draft;',
      '',
    ].join('\n');
    const { layer } = build(code, [{ name: 'draft' }], [0], 3);
    expect(steps(layer)).toEqual(['1 draft@1 --assign:pass-through--> sink-arg@3']);
    const sink = layer.nodes.find((n) => n.payload.kind === 'sink-arg')!;
    expect(sink.payload.name).toBe('draft');
    expect(sink.roles.some((r) => r.kind === 'sink')).toBe(true);
    expect(layer.edges.find((e) => e.to === sink.id)!.transform!.role).toBe('assigned to host.innerHTML');
  });

  it('a JSX `dangerouslySetInnerHTML={{ __html: x }}` sink ends the trace at the __html value', () => {
    const code = [
      'declare const html: string;',
      'export function Preview() {',
      '  return <div dangerouslySetInnerHTML={{ __html: html }} />;',
      '}',
      '',
    ].join('\n');
    const { layer } = build(code, [{ name: 'html' }], [0], 3);
    const sink = layer.nodes.find((n) => n.payload.kind === 'sink-arg')!;
    expect(sink).toBeDefined();
    expect(sink.payload.name).toBe('html');
    expect(sink.payload.site.startLine).toBe(3);
    expect(layer.edges.find((e) => e.to === sink.id)!.transform!.role).toBe('dangerouslySetInnerHTML __html');
  });

  it('a `for…of` iteration variable is an element step on the iterated collection, not a loop-shaped node', () => {
    const code = [
      'declare const dom: string[];',
      'declare function sink(v: unknown): void;',
      'for (const c of dom) {',
      '  sink(c);',
      '}',
      '',
    ].join('\n');
    // Jelly's variable for the statement (the element) sits between `dom` and `c`.
    const { layer } = build(code, [{ name: 'dom' }, { text: 'for (const c of dom) {\n  sink(c);\n}', type: 'ForOfStatement' }, { name: 'c' }], [0, 1, 2], 4);
    expect(steps(layer)).toEqual(['1 dom@1 --element:for (… of ·)--> c@3', '2 c@3 --assign:pass-through--> sink-arg@4']);
    // No EXPRESSION node stands for the loop (the `c` definition's own text is its loop head, as for any declarator).
    expect(layer.nodes.some((n) => n.payload.kind === 'expression' && (n.payload.site.text ?? '').startsWith('for ('))).toBe(false);
    expect(layer.edges.some((e) => on(e).op === 'flow')).toBe(false);
  });

  it('a sink anchored on a variable Jelly unified with the argument’s binding ends at the recorded argument, with the unification named', () => {
    const code = [
      'declare const x: string;',
      'declare function sink(v: unknown): void;',
      'function createError(value: string) { return value; }',
      'function match(value: string) { sink(value); }',
      'match(x); createError(x);',
      '',
    ].join('\n');
    // The engine's chain ends at createError's `value` (line 3) — the representative
    // of a set that also holds match's `value` — while the sink reads line 4's.
    const col = code.split('\n')[3]!.indexOf('sink(value)') + 'sink('.length + 1;
    const { layer } = build(code, [{ name: 'x' }, { name: 'value' }], [0, 1], 4, { line: 4, col, name: 'value' });
    expect(steps(layer)).toEqual([
      '1 x@1 --param:parameter binding--> value@3',
      '2 value@3 --flow:same value, unified by Jelly--> sink-arg@4',
    ]);
    const sink = layer.nodes.find((n) => n.payload.kind === 'sink-arg')!;
    expect(sink.payload.name).toBe('value');
    expect(sink.payload.site.startLine).toBe(4);
    expect(sink.roles.some((r) => r.kind === 'sink')).toBe(true);
    expect(layer.edges.find((e) => e.to === sink.id)!.transform!.role).toBe('arg #0 of sink(·)');
  });

  it('an unexplained Jelly edge into a field read names the field', () => {
    // A value stored by a constructor (`this.data = d`) and read by a method: Jelly
    // carries it through the object's property variable; the text cannot pair the
    // two, but the destination reads `this.data` and the label says so.
    const code = [
      'declare const input: string;',
      'declare function sink(v: unknown): void;',
      'class Buf {',
      '  data: string;',
      '  constructor(d: string) { this.data = d; }',
      '  head(count?: number) { return typeof count === "undefined" ? this.data.slice(0) : this.data.slice(0, count); }',
      '}',
      'const b = new Buf(input);',
      'sink(b.head());',
      '',
    ].join('\n');
    const { layer } = build(code, [{ name: 'd' }, { text: 'typeof count === "undefined" ? this.data.slice(0) : this.data.slice(0, count)' }], [0, 1], 9);
    const flow = layer.edges.find((e) => on(e).op === 'flow')!;
    expect(flow).toBeDefined();
    expect(on(flow).label).toBe('value flow (Jelly) into a read of this.data');
    expect(on(flow).role).toBe('field');
  });

  it('is empty WITH a reason when nothing reached a sink', () => {
    const { graph, dir } = mkGraph('const a = 1;\n', []);
    const layer = buildDefinitionLayer(graph, [], dir, {});
    expect(layer.nodes).toEqual([]);
    expect(layer.omittedReason).toBe('no-taint-run');
  });
});


describe('reaching definitions — evaluation order inside a statement, bare declarations', () => {
  it('the Babel `?.` lowering: the assignment in the test reaches the read in the alternate, alone', () => {
    const code = [
      'declare function sink(v: unknown): void;',
      'declare function wrap(f: () => void): void;',
      'function getAll(request: { fromDate?: string }) {',
      '  var _request$fromDate;',
      '  wrap(function step() {',
      "    const d = (_request$fromDate = request.fromDate) === null || _request$fromDate === void 0 ? void 0 : _request$fromDate.replace(/T.*/, '');",
      '    sink(d);',
      '  });',
      '}',
      '',
    ].join('\n');
    const { layer } = build(
      code,
      [{ name: '_request$fromDate' }, { text: "_request$fromDate.replace(/T.*/, '')" }, { name: 'd' }],
      [0, 1, 2],
      7,
    );
    const intoCall = layer.edges.filter((e) => nodeName(layer, e.to).startsWith('call-result@'));
    // Not `#1` (the bare hoisted `var`, in the OUTER function): the assignment in
    // the conditional's test completes before the alternate reads the binding.
    expect(intoCall.map((e) => nodeName(layer, e.from))).toEqual(['_request$fromDate#2@6']);
    expect(on(intoCall[0]!).merged).toBeUndefined();
  });

  it('a hoisted bare `var` in the outer function never joins the assignment that dominates the read', () => {
    const code = [
      'declare function sink(v: unknown): void;',
      'declare function gen(f: () => void): void;',
      'declare function mount(r: unknown): unknown;',
      'function execute(request: unknown) {',
      '  var mountedConfig;',
      '  gen(function () {',
      '    mountedConfig = mount(request);',
      '    sink(mountedConfig);',
      '  });',
      '}',
      '',
    ].join('\n');
    const { layer } = build(code, [{ name: 'request' }, { name: 'mountedConfig' }], [0, 1], 8);
    const intoSink = layer.edges.filter((e) => nodeName(layer, e.to).startsWith('sink-arg@'));
    expect(intoSink.map((e) => nodeName(layer, e.from))).toEqual(['mountedConfig#2@7']);
    expect(on(intoSink[0]!).merged).toBeUndefined();
  });

  it('a bare declaration still reaches a read that only a branch may have overwritten', () => {
    const code = [
      'declare const input: string;',
      'declare const c: boolean;',
      'declare function sink(v: unknown): void;',
      'let y;',
      'if (c) { y = input; }',
      'sink(y);',
      '',
    ].join('\n');
    const { layer } = build(code, [{ name: 'input' }, { name: 'y' }], [0, 1], 6);
    const intoSink = layer.edges.filter((e) => nodeName(layer, e.to).startsWith('sink-arg@'));
    expect(intoSink.map((e) => nodeName(layer, e.from)).sort()).toEqual(['y#1@4', 'y#2@5']);
    expect(intoSink.every((e) => on(e).merged)).toBe(true);
  });

  it('a definition after the read inside a loop holding both is still loop-carried', () => {
    const code = [
      'declare const input: string;',
      'declare function sink(v: unknown): void;',
      'let x = input;',
      'for (let i = 0; i < 2; i++) {',
      '  sink(x);',
      '  x = x + "a";',
      '}',
      '',
    ].join('\n');
    const { layer } = build(code, [{ name: 'input' }, { name: 'x' }], [0, 1], 5);
    const intoSink = layer.edges.filter((e) => nodeName(layer, e.to).startsWith('sink-arg@'));
    expect(intoSink.map((e) => nodeName(layer, e.from)).sort()).toEqual(['x#1@3', 'x#2@6']);
    expect(intoSink.every((e) => on(e).merged)).toBe(true);
  });

  it('a comma sequence: the read sees the assignment evaluated just before it', () => {
    const code = [
      'declare const input: number;',
      'declare function sink(v: unknown): void;',
      'let a = input;',
      'let b;',
      'a = 1;',
      'b = (a = 2, a);',
      'sink(b);',
      '',
    ].join('\n');
    const { layer } = build(code, [{ name: 'input' }, { name: 'a' }, { name: 'b' }], [0, 1, 2], 7);
    const intoB = layer.edges.filter((e) => nodeName(layer, e.to) === 'b#2@6');
    expect(intoB.map((e) => nodeName(layer, e.from))).toEqual(['a#3@6']);
    expect(on(intoB[0]!).merged).toBeUndefined();
  });
});
