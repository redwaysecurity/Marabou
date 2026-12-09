import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parse } from '@babel/parser';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { finalizeFlowGraph, resolveDomXssSites, resolveReturnedSinkSites, resolveSinkSites } from '../../src/reachability/taint/engine.js';

/**
 * A sink argument read by NAME resolves to the binding that GOVERNS it (Babel
 * scope), not to the nearest same-named binding before the line. The two differ
 * when another function's same-named parameter sits in between — joi's
 * `base.js` binds `value` in a dozen methods — and the heuristic then anchored
 * the sink on a parameter the value never flows through.
 */
const CODE = [
  'function outer(value) {',                 // 1: the governing binding of the read on line 4
  '  function helper(x) { return x; }',      // 2
  '  function other(value) { return 1; }',   // 3: a nearer, unrelated `value`
  '  const r = sink(value);',                // 4: reads outer's `value`
  '  const el = { innerHTML: "" };',         // 5
  '  el.innerHTML = value;',                 // 6: DOM-XSS sink reading outer's `value`
  '  return r;',
  '}',
  '',
].join('\n');

describe('sink argument resolution follows Babel scope', () => {
  let dir: string;
  let file: string;
  let vars: any[];
  let byLine: Map<string, any>;
  beforeAll(async () => {
    dir = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-sinkbind-')));
    file = path.join(dir, 'app.js');
    await fs.writeFile(file, CODE, 'utf8');
    const ast = parse(CODE, { sourceType: 'module' });
    // One variable per binding identifier and per call, as a backend would make them.
    const nodes: any[] = [];
    const visit = (n: any): void => {
      if (!n || typeof n.type !== 'string') return;
      if (n.type === 'FunctionDeclaration') for (const p of n.params) nodes.push(p);
      if (n.type === 'CallExpression') nodes.push(n);
      for (const k of Object.keys(n)) {
        if (k === 'loc') continue;
        const v = n[k];
        if (Array.isArray(v)) v.forEach(visit);
        else if (v && typeof v.type === 'string') visit(v);
      }
    };
    visit(ast.program);
    vars = nodes.map((node, index) => {
      node.loc.filename = file;
      return { index, node };
    });
    byLine = new Map(vars.map((v) => [`${v.node.type}:${v.node.loc.start.line}:${v.node.name ?? ''}`, v]));
  });
  afterAll(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  const graph = () => finalizeFlowGraph((v: any) => v, vars, new Map());

  it('a spec sink: `sink(value)` on line 4 anchors on outer’s parameter (line 1), not other’s (line 3)', () => {
    const g = graph();
    const sites = resolveSinkSites(g, [`${file}:4:13:4:24`]);
    expect(sites).toHaveLength(1);
    expect(sites[0]!.vars).toContain(byLine.get('Identifier:1:value'));
    expect(sites[0]!.vars).not.toContain(byLine.get('Identifier:3:value'));
    // …and records the argument's OWN location, so a trace can end where the sink reads it.
    expect(sites[0]!.args).toEqual([{ var: byLine.get('Identifier:1:value'), line: 4, col: 18, name: 'value' }]);
  });

  it('a DOM-XSS sink: `el.innerHTML = value` on line 6 anchors on the governing binding too', () => {
    const g = graph();
    const sites = resolveDomXssSites(g, [{ file, line: 6, col: 3, label: 'innerHTML =', arg: { line: 6, col: 18, name: 'value' } }]);
    expect(sites).toHaveLength(1);
    expect(sites[0]!.vars).toEqual([byLine.get('Identifier:1:value')]);
    expect(sites[0]!.args).toEqual([{ var: byLine.get('Identifier:1:value'), line: 6, col: 18, name: 'value' }]);
  });

  it('a returned-sink argument that is a member chain anchors on the chain’s root binding', () => {
    // `validate(value.body)` on line 4: the member read has no var; the hit carries `root: value`.
    const g = graph();
    const sites = resolveReturnedSinkSites(
      g,
      [{ file, line: 4, col: 13, factory: 'compile', args: [{ index: 0, line: 4, col: 18, root: 'value' }] }],
      [{ factory: 'compile', arg: 0 }],
    );
    expect(sites).toHaveLength(1);
    expect(sites[0]!.vars).toEqual([byLine.get('Identifier:1:value')]);
    expect(sites[0]!.origin).toBe('returned-callable');
  });

  it('falls back to the nearest same-named binding when the governing one has no variable', () => {
    // Drop outer's `value` from the graph: the read still anchors somewhere (recall first).
    const without = vars.filter((v) => v !== byLine.get('Identifier:1:value'));
    const g = finalizeFlowGraph((v: any) => v, without, new Map());
    const sites = resolveSinkSites(g, [`${file}:4:13:4:24`]);
    expect(sites[0]!.vars).toContain(byLine.get('Identifier:3:value'));
  });
});
