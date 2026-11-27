import { fileURLToPath } from 'node:url';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { analyzeTaint } from '../../src/reachability/taint/analyze.js';
import { detectEntryPoints } from '../../src/reachability/entrypoints/detect.js';
import { resolveAppModuleClosure } from '../../src/reachability/entrypoints/resolve.js';
import { attachHopCalls, buildValueLayer } from '../../src/reachability/taint/flow-subgraph.js';

/**
 * The VALUE layer over a REAL solved value-flow graph, through the real taint
 * entry point.
 *
 * The call layer is covered synthetically (`flow-provenance.test.ts`); this one
 * cannot be. The whole question is whether Jelly's own `subset` edges and
 * Marabou's bridges are told apart correctly in a graph Jelly actually solved,
 * and a hand-built graph would answer a different question.
 */
const fixture = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures/taint-constructs');

async function run(flowGraph: boolean) {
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
  return analyzeTaint({ projectPath: fixture, appFiles, advisories, flowGraph });
}

describe('enriched flow graph — value layer (real Jelly)', () => {
  it('separates Jelly subset edges from Marabou bridges, and explains each bridge', async () => {
    const res = await run(true);
    expect(res.error).toBeUndefined();

    const layer = res.flowLayer;
    const techniques = res.techniques ?? {};
    expect(layer).toBeDefined();
    expect(layer!.nodes.length).toBeGreaterThan(0);

    // BOTH origins present — a graph that were all one or all the other would
    // mean the separation is not actually happening.
    const origins = new Set(layer!.edges.map((e) => e.origin));
    expect(origins.has('jelly')).toBe(true);
    expect(origins.has('marabou')).toBe(true);

    // Every Marabou edge names a construct AND explains what Jelly does not do.
    const bridged = layer!.edges.filter((e) => e.origin === 'marabou');
    expect(bridged.length).toBeGreaterThan(0);
    for (const e of bridged) {
      const p = e.provenance.find((x) => x.origin === 'marabou');
      expect(p, `edge ${e.id} has marabou origin but no marabou provenance`).toBeDefined();
      const d = techniques[p!.technique];
      expect(d, `no descriptor for ${p!.technique}`).toBeDefined();
      expect(d!.epistemics).toBe('modeled');
      // Not a generic string — the actual limitation being worked around.
      expect(d!.guarantee!.length).toBeGreaterThan(40);
    }

    // This fixture exercises JSON.parse and template literals specifically.
    const ids = Object.keys(techniques);
    expect(ids).toContain('vf.marabou.member-transparent');
    expect(ids).toContain('vf.marabou.template-literal');

    // Jelly's own technique is registered too, so a legend can render both sides.
    expect(techniques['vf.jelly.subset']!.epistemics).toBe('observed');

    // Sinks are ROLES on ordinary Jelly variables, not invented nodes.
    const sinkNodes = layer!.nodes.filter((n) => n.roles.some((r) => r.kind === 'sink'));
    expect(sinkNodes.length).toBeGreaterThan(0);
    for (const n of sinkNodes.filter((x) => x.roles.some((r) => r.kind === 'sink' && r.origin === 'spec-match'))) {
      expect(n.origin).toBe('jelly');
    }

    // Unlocated variables are never given a fake position — absence is the signal.
    for (const n of layer!.nodes) {
      if (n.payload.openable) expect(n.payload.loc!.line).toBeGreaterThan(0);
      else expect(n.payload.loc).toBeUndefined();
    }

    // Separability: dropping Marabou's edges must leave a graph that is exactly
    // Jelly's, or the artifact cannot be used to validate the analysis.
    const jellyOnly = layer!.edges.filter((e) => e.origin === 'jelly');
    expect(jellyOnly.length).toBeGreaterThan(0);
    expect(jellyOnly.every((e) => e.provenance.some((p) => p.technique === 'vf.jelly.subset'))).toBe(true);
  }, 120_000);

  it('is OPT-IN and does not change the taint result', async () => {
    const [off, on] = await Promise.all([run(false), run(true)]);
    expect(off.flowLayer).toBeUndefined();
    expect(on.flowLayer).toBeDefined();
    // The whole feature is presentation: asking for the graph must not move a verdict.
    const strip = (r: typeof off) => JSON.stringify({ perAdvisory: r.perAdvisory, rnSinks: r.rnSinks });
    expect(strip(on)).toBe(strip(off));
  }, 180_000);

  it('OMITS the layer on the in-house backend, which has no edge provenance', async () => {
    const entries = await detectEntryPoints(fixture);
    const appFiles = await resolveAppModuleClosure(entries, fixture);
    // `app-only` is the only scope the in-house engine can serve, so it is how a
    // caller ends up on that backend.
    const res = await analyzeTaint({
      projectPath: fixture,
      appFiles,
      advisories: [],
      flowGraph: true,
      scope: 'app-only',
    });

    expect(res.backend).toBe('inhouse');
    // The in-house engine builds every edge itself: Jelly solved nothing, so
    // there is no `subset` relation to attribute to. Serializing anyway would
    // label Marabou's own def-use edges as Jelly's — the exact mis-attribution
    // this graph exists to prevent.
    expect(res.flowLayer!.nodes).toEqual([]);
    expect(res.flowLayer!.edges).toEqual([]);
    expect(res.flowLayer!.omittedReason).toBe('backend-has-no-edge-provenance');
  }, 120_000);

  it('returns an empty layer WITH A REASON when nothing reached a sink', () => {
    const graph = {
      allVars: [],
      fwd: new Map(),
      locCache: new Map(),
      bridgeKind: new Map(),
      rep: (v: unknown) => v,
    } as never;
    const layer = buildValueLayer(graph, [], '/proj', {});
    // A blank canvas with no explanation reads as a failure; this must say why.
    expect(layer.nodes).toEqual([]);
    expect(layer.omittedReason).toBe('no-taint-run');
  });
});

describe('attachHopCalls', () => {
  it('copies the hop call onto the value node at the same location, and nothing else', () => {
    const layer = {
      kind: 'value',
      nodes: [
        { id: 'v:1', layer: 'value', origin: 'jelly', provenance: [], roles: [], payload: { index: 1, label: 'CallExpression', loc: { file: 'src/A.jsx', line: 23, col: 52 }, openable: true } },
        { id: 'v:2', layer: 'value', origin: 'jelly', provenance: [], roles: [], payload: { index: 2, label: "'cfg'", loc: { file: 'src/A.jsx', line: 9, col: 9 }, openable: true } },
        { id: 'v:3', layer: 'value', origin: 'jelly', provenance: [], roles: [], payload: { index: 3, label: 'Object', repr: 'Object[x].p', openable: false } },
      ],
      edges: [],
      budget: { hops: 1, nodeCap: 1, edgeCap: 1, truncated: false, omitted: { capped: 0, unlocated: 0, danglingEdges: 0, cappedEdges: 0 } },
    } as never as import('../../src/core/flow-graph.js').ValueFlowLayer;
    attachHopCalls(layer, [
      { file: 'src/A.jsx', line: 23, col: 52, call: 'setRawConfig(e.target.value)', callLine: 23 },
      { file: 'src/A.jsx', line: 9, col: 9, call: 'load(cfg)', callLine: 16, callCol: 5 },
      { file: 'src/A.jsx', line: 99, col: 1, call: 'unrelated()' },
    ]);
    expect(layer.nodes[0]!.payload.call).toBe('setRawConfig(e.target.value)');
    expect(layer.nodes[0]!.payload.callLine).toBe(23);
    expect(layer.nodes[1]!.payload.call).toBe('load(cfg)');
    expect(layer.nodes[1]!.payload.callLine).toBe(16);
    expect(layer.nodes[1]!.payload.callCol).toBe(5);
    expect(layer.nodes[2]!.payload.call).toBeUndefined(); // no location: nothing to join on
  });
});
