import { fileURLToPath } from 'node:url';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { analyzeTaint } from '../../src/reachability/taint/analyze.js';
import { detectEntryPoints } from '../../src/reachability/entrypoints/detect.js';
import { resolveAppModuleClosure } from '../../src/reachability/entrypoints/resolve.js';
import type { DefinitionFlowLayer, FlowEdge } from '../../src/core/flow-graph.js';

/**
 * The DEFINITION layer over a REAL solved value-flow graph.
 *
 * `definition-graph.test.ts` pins the shape on a synthetic graph; this one asks
 * the question that graph cannot: given the chains Jelly ACTUALLY reconstructs —
 * declaration-anchored, flow-insensitive, with node-less hops and bridges — does
 * every trace still come out as a continuous, labelled, ordered sequence of
 * definitions, and does the engine's own result stay byte-identical with the
 * layer on and off.
 */
const fixture = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures/taint-constructs');

async function run(flowGraph: boolean, scope?: 'app-only') {
  const entries = await detectEntryPoints(fixture);
  const appFiles = await resolveAppModuleClosure(entries, fixture);
  const appTsx = path.join(fixture, 'App.tsx');
  const lines = (await fs.readFile(appTsx, 'utf8')).split('\n');
  const cases = new Map<string, number>();
  lines.forEach((l, i) => {
    const m = /@case:([\w-]+)/.exec(l);
    if (m && l.includes('sink(')) cases.set(m[1]!, i + 1);
  });
  const advisories = [...cases].map(([name, line]) => ({
    advisoryId: name,
    matchLocs: [`${appTsx}:${line}:1:${line}:200`],
  }));
  return analyzeTaint({ projectPath: fixture, appFiles, advisories, flowGraph, ...(scope ? { scope } : {}) });
}

/** The step number of `e` along the advisory's trace (the TRACE's, never the edge's). */
function stepNo(layer: DefinitionFlowLayer, advisoryId: string, e: FlowEdge): number | undefined {
  return layer.traces.find((x) => x.advisoryId === advisoryId)!.steps?.[e.id];
}

function stepsOf(layer: DefinitionFlowLayer, advisoryId: string): FlowEdge[] {
  const t = layer.traces.find((x) => x.advisoryId === advisoryId);
  expect(t, `no trace for ${advisoryId}`).toBeDefined();
  return t!.edgeIds
    .map((id) => layer.edges.find((e) => e.id === id)!)
    .sort((a, b) => (stepNo(layer, advisoryId, a) ?? 0) - (stepNo(layer, advisoryId, b) ?? 0));
}

const name = (layer: DefinitionFlowLayer, id: string): string => {
  const p = layer.nodes.find((n) => n.id === id)!.payload;
  return p.kind === 'sink-arg' ? 'sink-arg' : p.name ? (p.versions > 1 ? `${p.name}#${p.version}` : p.name) : p.kind;
};

describe('enriched flow graph — definition layer (real Jelly)', () => {
  it('turns every reached trace into ordered, labelled transformations between definitions', async () => {
    const res = await run(true);
    expect(res.error).toBeUndefined();
    const layer = res.definitionLayer;
    expect(layer).toBeDefined();
    expect(layer!.nodes.length).toBeGreaterThan(0);
    expect(layer!.traces.length).toBeGreaterThan(0);

    for (const t of layer!.traces) {
      // Continuity: a trace is a chain — every edge is numbered, numbers are
      // monotone, and every node on it is a definition with a position or an
      // honestly unlocated one.
      const es = stepsOf(layer!, t.advisoryId);
      expect(es.length, `${t.advisoryId} has no steps`).toBeGreaterThan(0);
      let last = 0;
      for (const e of es) {
        expect(e.transform, `${e.id} has no transform`).toBeDefined();
        const n = stepNo(layer!, t.advisoryId, e);
        expect(n, `${e.id} has no step on ${t.advisoryId}`).toBeGreaterThanOrEqual(last);
        last = n!;
        expect(e.transform!.label.length).toBeGreaterThan(0);
        expect(e.transform!.seq).toBeUndefined(); // numbers live on the trace, not the edge
      }
      // The trace ends at the value handed to the sink.
      const lastEdge = es[es.length - 1]!;
      expect(layer!.nodes.find((n) => n.id === lastEdge.to)!.payload.kind).toBe('sink-arg');
    }

    // The brief's programs, as Jelly reconstructs them.
    const copy = stepsOf(layer!, 'def-copy').map((e) => `${e.transform!.op}:${e.transform!.label}`);
    expect(copy).toEqual(['assign:pass-through', 'assign:pass-through']);

    const lit = stepsOf(layer!, 'def-literal');
    expect(lit.map((e) => e.transform!.op)).toEqual(['plus', 'assign']);
    expect(lit[0]!.transform!.label).toBe("· + 'a'");
    expect(lit[0]!.transform!.literals).toEqual(["'a'"]);

    const re = stepsOf(layer!, 'def-reassign');
    expect(re.map((e) => `${name(layer!, e.from)}>${name(layer!, e.to)}`)).toEqual([
      'q>dReassign#1',
      'dReassign#1>dReassign#2',
      'dReassign#2>sink-arg',
    ]);

    const two = stepsOf(layer!, 'def-two-inputs');
    const plus = layer!.edges.filter((e) => e.transform!.opId === two[0]!.transform!.opId);
    expect(plus).toHaveLength(2); // q and dOther, one operation
    expect(new Set(plus.map((e) => stepNo(layer!, 'def-two-inputs', e))).size).toBe(1);

    const br = stepsOf(layer!, 'def-branch');
    const intoSink = br.filter((e) => name(layer!, e.to) === 'sink-arg');
    expect(intoSink.map((e) => name(layer!, e.from)).sort()).toEqual(['dBranch#1', 'dBranch#2']);
    expect(intoSink.every((e) => e.transform!.merged)).toBe(true);

    const retSteps = stepsOf(layer!, 'def-call-return');
    const ret = retSteps.map((e) => e.transform!.op);
    expect(ret).toContain('param');
    const bind = retSteps.find((e) => e.transform!.op === 'param')!.transform!;
    expect(bind.label).toBe('parameter binding');
    expect(bind.role).toBe('arg #0 → param #0 of defTrim(…)');
    expect(ret).toContain('return');
    expect(ret).toContain('template');

    // Provenance: a step the engine took keeps the engine's reason (Jelly's
    // subset edge or a bridge); a bridged step names its construct.
    const onPath = layer!.edges.filter((e) => e.onPath);
    expect(onPath.every((e) => e.provenance.length > 0)).toBe(true);
    const bridged = onPath.filter((e) => e.provenance.some((p) => p.technique.startsWith('vf.marabou.') && !p.technique.endsWith('ast-definition')));
    expect(bridged.length).toBeGreaterThan(0);
    for (const e of bridged) expect(e.transform!.label.length).toBeGreaterThan(0);
    // History off the trace is attributed to the text.
    const history = layer!.edges.filter((e) => !e.onPath);
    expect(history.length).toBeGreaterThan(0);
    expect(history.every((e) => e.provenance.some((p) => p.technique === 'vf.marabou.ast-definition'))).toBe(true);
    expect(res.techniques!['vf.marabou.ast-definition']!.epistemics).toBe('modeled');
  }, 180_000);

  it('is presentation only: the taint result is byte-identical with the layer on and off', async () => {
    const [off, on] = await Promise.all([run(false), run(true)]);
    expect(off.definitionLayer).toBeUndefined();
    expect(on.definitionLayer).toBeDefined();
    const strip = (r: typeof off) => JSON.stringify({ perAdvisory: r.perAdvisory, rnSinks: r.rnSinks, domXss: r.domXss });
    expect(strip(on)).toBe(strip(off));
  }, 240_000);

  it('is built on the in-house backend too, with its edges attributed to that engine', async () => {
    const res = await run(true, 'app-only');
    expect(res.backend).toBe('inhouse');
    const layer = res.definitionLayer!;
    expect(layer.traces.length).toBeGreaterThan(0);
    const onPath = layer.edges.filter((e) => e.onPath);
    expect(onPath.some((e) => e.provenance.some((p) => p.technique === 'vf.marabou.inhouse-def-use'))).toBe(true);
    expect(onPath.every((e) => !e.provenance.some((p) => p.technique === 'vf.jelly.subset'))).toBe(true);
  }, 120_000);
});
