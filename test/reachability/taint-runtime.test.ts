import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  classifySinkRuntimes,
  compatible,
  sourceRuntime,
} from '../../src/reachability/taint/runtime.js';
import { taintToAllSinks, type FlowGraph, type SinkSite } from '../../src/reachability/taint/engine.js';

describe('runtime classification', () => {
  it('maps source taxonomies to a runtime', () => {
    expect(sourceRuntime('web-client:dom-input')).toBe('client');
    expect(sourceRuntime('web-server:request')).toBe('server');
    expect(sourceRuntime('react-native:text-input')).toBe('unknown');
  });

  it('a source only pairs with a same/unknown-runtime sink', () => {
    expect(compatible('server', 'client')).toBe(false);
    expect(compatible('client', 'client')).toBe(true);
    expect(compatible('server', 'unknown')).toBe(true);
    expect(compatible('unknown', 'server')).toBe(true);
  });
});

describe('classifySinkRuntimes', () => {
  let dir: string;
  beforeAll(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-rt-'));
    await fs.writeFile(path.join(dir, 'package.json'), JSON.stringify({ dependencies: { next: '15.0.0' } }));
    // A Next.js page: getServerSideProps (server) + default component (client).
    await fs.writeFile(
      path.join(dir, 'page.tsx'),
      [
        'import _ from "lodash";',
        'export function getServerSideProps(ctx) {',
        '  _.template(ctx.query.q);', // line 3 — server
        '  return { props: {} };',
        '}',
        'export default function Page() {',
        '  return _.template(location.search);', // line 7 — client
        '}',
      ].join('\n'),
      'utf8',
    );
    // An app-router route handler file — server by convention.
    await fs.mkdir(path.join(dir, 'api'), { recursive: true });
    await fs.writeFile(
      path.join(dir, 'api', 'route.ts'),
      ['import _ from "lodash";', 'export async function POST(request) {', '  _.template(await request.text());', '}'].join('\n'),
      'utf8',
    );
  });
  afterAll(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  it('classifies a sink by its enclosing route export / default component', async () => {
    const rt = await classifySinkRuntimes(
      [
        { file: 'page.tsx', line: 3 },
        { file: 'page.tsx', line: 7 },
      ],
      dir,
    );
    expect(rt).toEqual(['server', 'client']);
  });

  it('classifies a route.ts handler file as server', async () => {
    const rt = await classifySinkRuntimes([{ file: path.join('api', 'route.ts'), line: 3 }], dir);
    expect(rt).toEqual(['server']);
  });

  it('classifies a pages/api DEFAULT-export handler as server (not client)', async () => {
    // Regression: the default export is normally the client component, but in a
    // server-convention file (pages/api) it is the request handler. Mis-tagging
    // it client made the runtime scope drop every server request→sink flow.
    const apiDir = path.join(dir, 'pages', 'api');
    await fs.mkdir(apiDir, { recursive: true });
    await fs.writeFile(
      path.join(apiDir, 'render.ts'),
      ['import _ from "lodash";', 'export default function handler(req, res) {', '  _.template(req.query.tpl);', '}'].join('\n'),
      'utf8',
    );
    const rt = await classifySinkRuntimes([{ file: path.join('pages', 'api', 'render.ts'), line: 3 }], dir);
    expect(rt).toEqual(['server']);
  });
});

describe('classifySinkRuntimes: a server convention is read from the PROJECT-RELATIVE path, per framework', () => {
  const roots: string[] = [];
  afterAll(async () => {
    for (const r of roots) await fs.rm(r, { recursive: true, force: true });
  });
  const component = ['import _ from "lodash";', 'export default function View() {', '  return _.template(location.hash);', '}'].join('\n');
  const helper = ['import _ from "lodash";', 'export function render(x) {', '  return _.template(x);', '}'].join('\n');
  async function project(under: string, deps: Record<string, string>, files: Record<string, string>): Promise<string> {
    const tmp = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-rtp-')));
    roots.push(tmp);
    const root = path.join(tmp, under);
    for (const [f, c] of Object.entries({ ...files, 'package.json': JSON.stringify({ dependencies: deps }) })) {
      await fs.mkdir(path.dirname(path.join(root, f)), { recursive: true });
      await fs.writeFile(path.join(root, f), c);
    }
    return root;
  }

  it('a checkout under a directory named "server" does not make every file server code', async () => {
    const root = await project('server/shop', { 'react-dom': '18.0.0' }, { 'src/View.tsx': component });
    expect(await classifySinkRuntimes([{ file: 'src/View.tsx', line: 3 }], root)).toEqual(['client']);
  });

  it('…nor does a checkout under pages/api', async () => {
    const root = await project('pages/api/shop', { 'react-dom': '18.0.0' }, { 'src/View.tsx': component });
    expect(await classifySinkRuntimes([{ file: 'src/View.tsx', line: 3 }], root)).toEqual(['client']);
  });

  it('a folder named server/ in a plain SPA is not a convention: the runtime is not decided', async () => {
    const root = await project('shop', { 'react-dom': '18.0.0' }, { 'src/server/client.ts': helper, 'src/server/View.tsx': component });
    expect(await classifySinkRuntimes([{ file: 'src/server/client.ts', line: 3 }, { file: 'src/server/View.tsx', line: 3 }], root)).toEqual(['unknown', 'client']);
  });

  it('a Remix folder route (routes/x/route.tsx) keeps its default export a client component', async () => {
    const root = await project('shop', { '@remix-run/react': '2.0.0' }, { 'app/routes/dash/route.tsx': component });
    expect(await classifySinkRuntimes([{ file: 'app/routes/dash/route.tsx', line: 3 }], root)).toEqual(['client']);
  });

  it('Nuxt server/ and SvelteKit lib/server are server code', async () => {
    const nuxt = await project('shop', { nuxt: '3.0.0' }, { 'server/api/x.ts': component });
    expect(await classifySinkRuntimes([{ file: 'server/api/x.ts', line: 3 }], nuxt)).toEqual(['server']);
    const kit = await project('shop', { '@sveltejs/kit': '2.0.0' }, { 'src/lib/server/db.ts': helper });
    expect(await classifySinkRuntimes([{ file: 'src/lib/server/db.ts', line: 3 }], kit)).toEqual(['server']);
  });

  it('Next.js proxy.ts and instrumentation.ts are server code, through the shared matcher', async () => {
    const root = await project('shop', { next: '16.0.0' }, { 'proxy.ts': helper, 'src/instrumentation.ts': helper, 'src/store/middleware.ts': helper });
    expect(await classifySinkRuntimes([{ file: 'proxy.ts', line: 3 }, { file: 'src/instrumentation.ts', line: 3 }, { file: 'src/store/middleware.ts', line: 3 }], root)).toEqual(['server', 'server', 'unknown']);
  });
});

/** Minimal FlowGraph over integer-indexed vars with explicit forward edges. */
function mkGraph(vars: { index: number }[], edges: [number, { index: number }][]): FlowGraph {
  const fwd = new Map<number, Set<any>>();
  for (const [from, to] of edges) {
    if (!fwd.has(from)) fwd.set(from, new Set());
    fwd.get(from)!.add(to);
  }
  return {
    fragmentState: {},
    fwd,
    allVars: vars,
    byNode: new Map(),
    rep: (v: any) => v,
    bridgeKind: new Map(),
  } as FlowGraph;
}

describe('taintToAllSinks — a unified sink variable ends the path at the sink, not at its representative', () => {
  it('returns the sink’s OWN variable as the last hop and chain index', () => {
    // Jelly's cycle elimination: `member` (the sink's argument) and `rep` (a
    // parameter elsewhere) hold the same values and share one representative.
    const source = { index: 1 };
    const rep = { index: 3 };
    const member = { index: 2 };
    const graph = { ...mkGraph([source, rep, member], [[1, rep]]), rep: (v: any) => (v === member ? rep : v) } as FlowGraph;
    const chains: number[][] = [];
    const sinkArgs: ({ line: number; col: number; name?: string } | undefined)[] = [];
    const site = { file: 'a.ts', line: 7, label: 'sink()', vars: [member], args: [{ var: member, line: 7, col: 6, name: 'm' }] };
    const hits = taintToAllSinks(graph, [source], [site], '/proj', undefined, chains, sinkArgs);
    expect(hits).toHaveLength(1);
    expect(hits[0]!.path).toHaveLength(2);
    expect(chains).toEqual([[1, 2]]); // source rep, then the sink's own var — not its representative 3
    expect(sinkArgs).toEqual([{ line: 7, col: 6, name: 'm' }]); // the argument's own location rides along
  });
});

describe('taintToAllSinks — runtime scoping', () => {
  const clientVar = { index: 1 };
  const serverVar = { index: 2 };
  const cSinkVar = { index: 4 };
  const sSinkVar = { index: 5 };
  // The server source flows (statically) into BOTH a client and a server sink.
  const graph = mkGraph(
    [clientVar, serverVar, cSinkVar, sSinkVar],
    [
      [2, cSinkVar],
      [2, sSinkVar],
    ],
  );
  const sources = [clientVar, serverVar];
  const sinkSites: SinkSite[] = [
    { file: 'a.tsx', line: 1, label: 'client sink', vars: [cSinkVar] },
    { file: 'a.tsx', line: 2, label: 'server sink', vars: [sSinkVar] },
  ];

  it('without scoping, the server source reaches BOTH sinks (the client one is a false flow)', () => {
    const hits = taintToAllSinks(graph, sources, sinkSites, '/proj');
    expect(hits.map((h) => h.label).sort()).toEqual(['client sink', 'server sink']);
  });

  it('with scoping, the server source cannot reach the client sink → dropped', () => {
    const hits = taintToAllSinks(graph, sources, sinkSites, '/proj', {
      sourceRuntimes: ['client', 'server'],
      sinkRuntimes: ['client', 'server'],
    });
    expect(hits.map((h) => h.label)).toEqual(['server sink']);
  });

  it('an unknown-runtime source still reaches any sink (no false drop)', () => {
    const hits = taintToAllSinks(graph, sources, sinkSites, '/proj', {
      sourceRuntimes: ['client', 'unknown'], // serverVar now unknown
      sinkRuntimes: ['client', 'server'],
    });
    expect(hits.map((h) => h.label).sort()).toEqual(['client sink', 'server sink']);
  });
});
