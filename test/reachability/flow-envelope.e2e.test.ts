import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * The enriched flow graph as `runReachability` actually assembles it.
 *
 * The fixture is the canonical React Native shape, and it is the clearest
 * possible demonstration of what the graph is FOR: the entry→handler chain is
 * broken at three points — the `registerComponent` provider and two JSX
 * attributes — and NOTHING in the JavaScript expresses any of them. Jelly's call
 * graph therefore contains one edge; the other three exist only because React
 * Native's own documented contract says so, and until now that fact reached no
 * surface at all.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/rn-framework-callback',
);

const run = (flowGraph: boolean) =>
  runReachability({
    projectPath: fixture,
    specsPath: path.join(fixture, 'spec.yaml'),
    taint: true,
    platform: 'react-native',
    flowGraph,
  });

const importsFixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/rn-vulnerable-app',
);

describe('dependency layer (end-to-end with Jelly)', () => {
  it('moves every import out of the call layer and into the dependency layer', async () => {
    const r = await runReachability({
      projectPath: importsFixture,
      specsPath: path.join(importsFixture, 'specs.yaml'),
      fullMode: true,
      flowGraph: true,
    });
    const g = r.flowGraph!;
    const byId = new Map(g.call!.nodes.map((n) => [n.id, n]));

    // No call edge lands on a module's top level: that is what an import is.
    for (const e of g.call!.edges) expect(byId.get(e.to)?.payload.name).not.toBe('<module>');

    // index.js -> src/app.js -> src/greeting.js, each with the require as written.
    const dep = g.dependency!;
    const file = new Map(dep.nodes.map((n) => [n.id, n.payload.file]));
    const pairs = dep.edges.map((e) => `${file.get(e.from)} -> ${file.get(e.to)}`);
    expect(pairs).toEqual(
      expect.arrayContaining(['index.js -> src/app.js', 'src/app.js -> src/greeting.js']),
    );
    const appImport = dep.edges.find((e) => file.get(e.to) === 'src/app.js')!;
    expect(appImport.sites![0]).toMatchObject({ startLine: 3, text: "require('./src/app')" });
    // Each file-level edge names the function-level import edges it stands for.
    expect(appImport.via!.length).toBeGreaterThan(0);
    expect(appImport.via!.every((v) => v.from.startsWith('c:') && v.to.startsWith('c:'))).toBe(true);
    // A dependency is attributed to its package.
    expect(dep.nodes.find((n) => n.payload.package === 'lodash')?.payload.inApp).toBe(false);
  }, 180_000);
});

describe('enriched flow graph envelope (end-to-end with Jelly)', () => {
  it('is OPT-IN — absent unless asked for', async () => {
    expect((await run(false)).flowGraph).toBeUndefined();
  }, 180_000);

  it('attributes every framework-mediated edge to its contract', async () => {
    const g = (await run(true)).flowGraph!;
    expect(g.version).toBe(1);
    expect(g.idScope.epoch).toMatch(/^[0-9a-f-]{36}$/);

    // All three broken points are restored, and the canary agrees. `inView` is a
    // separate question — how many landed in this bounded window — and here the
    // whole app fits, so all three are visible too.
    expect(g.call!.frameworkEdges).toEqual({ requested: 3, resolved: 3, edges: 3, inView: 3 });

    const marabou = g.call!.edges.filter((e) => e.origin === 'marabou');
    expect(marabou).toHaveLength(3);

    const techs = marabou.map((e) => e.provenance.find((p) => p.origin === 'marabou')!.technique).sort();
    expect(techs).toEqual([
      'cg.marabou.fw:react-native:call-arg:AppRegistry.registerComponent#1',
      'cg.marabou.fw:react-native:jsx-attr:onChangeText',
      'cg.marabou.fw:react-native:jsx-attr:onPress',
    ]);

    // Each one carries a citation a reviewer can check, not a generic label.
    for (const t of techs) {
      const d = g.techniques[t]!;
      expect(d.epistemics).toBe('modeled');
      expect(d.framework).toBe('react-native');
      expect(d.guarantee).toMatch(/reactnative\.dev/);
    }

    // And Jelly's own edges stay Jelly's — the graph remains separable.
    const jelly = g.call!.edges.filter((e) => e.origin === 'jelly');
    expect(jelly.length).toBeGreaterThan(0);
    expect(jelly.every((e) => e.provenance.every((p) => p.origin === 'jelly'))).toBe(true);

    expect(g.stats.marabouEdges).toBe(3);

    // Every node is named from Jelly's REAL spans (1-based columns, whole span),
    // and carries its body's extent so the viewer can mark the whole function.
    const byName = new Map(g.call!.nodes.map((n) => [n.payload.name, n.payload]));
    expect([...byName.keys()].sort()).toEqual([
      '<module>',
      'App',
      'AppRegistry.registerComponent(…) callback',
      'handleInput',
      'login',
    ]);
    expect(byName.get('handleInput')).toMatchObject({
      identity: { line: 14 },
      signature: 'handleInput(text)',
      span: { startLine: 14, startCol: 1, endLine: 16, endCol: 2 },
    });

    // Each call edge carries the call as written, located by a full span.
    const handleInput = g.call!.nodes.find((n) => n.payload.name === 'handleInput')!;
    const fromIndex = g.call!.nodes.find((n) => n.payload.name === '<module>')!;
    const reg = g.call!.edges.find((e) => e.from === fromIndex.id)!;
    expect(reg.sites![0]).toMatchObject({ startLine: 6, startCol: 1, endLine: 6 });
    expect(reg.sites![0]!.text).toMatch(/^AppRegistry\.registerComponent\(/);
    const intoHandler = g.call!.edges.find((e) => e.to === handleInput.id)!;
    // A modelled edge's site is the construct that asserts it.
    expect(intoHandler.sites![0]!.text).toBe('onChangeText={handleInput}');
  }, 180_000);

  it('does not change a single verdict', async () => {
    const [off, on] = await Promise.all([run(false), run(true)]);
    const strip = (r: Awaited<ReturnType<typeof run>>) =>
      JSON.stringify({ findings: r.findings, summary: r.summary, confirmedCount: r.confirmedCount });
    // The whole feature is presentation. If asking for the graph moves a verdict,
    // that is a bug in the graph, not an improvement in the analysis.
    expect(strip(on)).toBe(strip(off));
  }, 240_000);
});
