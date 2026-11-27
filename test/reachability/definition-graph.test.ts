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
  const ast = parse(code, { sourceType: 'module', plugins: ['typescript'] });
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

/** The trace's edges in step order, rendered `from --op:label--> to`. */
function steps(layer: DefinitionFlowLayer, i = 0): string[] {
  const t = layer.traces[i]!;
  const es = t.edgeIds
    .map((id) => layer.edges.find((e) => e.id === id)!)
    .sort((a, b) => (a.transform!.seq ?? 0) - (b.transform!.seq ?? 0) || a.from.localeCompare(b.from));
  return es.map(
    (e) =>
      `${e.transform!.seq} ${nodeName(layer, e.from)} --${e.transform!.op}:${e.transform!.label}${e.transform!.merged ? ' MERGED' : ''}--> ${nodeName(layer, e.to)}`,
  );
}

function build(code: string, anchors: Anchor[], chain: number[], sinkLine: number) {
  const { graph, dir } = mkGraph(code, anchors);
  const techniques = {};
  const layer = buildDefinitionLayer(graph, [{ advisoryId: 'A', sink: { file: 'src/app.ts', line: sinkLine }, vars: chain }], dir, techniques, {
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
    const into = layer.edges.find((e) => on(e).seq === 2)!;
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
    expect(on(fromY).seq).toBe(1);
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
    expect(on(de).seq).toBeUndefined();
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

  it('is empty WITH a reason when nothing reached a sink', () => {
    const { graph, dir } = mkGraph('const a = 1;\n', []);
    const layer = buildDefinitionLayer(graph, [], dir, {});
    expect(layer.nodes).toEqual([]);
    expect(layer.omittedReason).toBe('no-taint-run');
  });
});
