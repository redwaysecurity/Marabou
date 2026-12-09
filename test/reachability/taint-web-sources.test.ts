import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { detectSources } from '../../src/reachability/taint/sources.js';

const SRC = [
  "import { useSearchParams } from 'react-router-dom';",
  'export function C() {',
  '  const q = location.search;', // web-client:url
  '  const h = window.location.hash;', // web-client:url (nested under window)
  '  const c = document.cookie;', // web-client:document
  '  const st = history.state;', // web-client:history
  '  const sp = useSearchParams();', // web-client:url (hook)
  "  window.addEventListener('message', (e) => sink(e.data));", // web-client:message
  '  return <input onChange={(e) => setX(e.currentTarget.value)} />;', // web-client:dom-input
  '}',
].join('\n');

describe('web taint source taxonomy', () => {
  let dir: string;
  let file: string;
  beforeAll(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-websrc-'));
    file = path.join(dir, 'C.tsx');
    await fs.writeFile(file, SRC, 'utf8');
  });
  afterAll(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  it('detects the browser user-input sources for platform web', async () => {
    const { hits } = await detectSources([file], { platform: 'web' });
    const taxonomies = new Set(hits.map((h) => h.taxonomy));
    expect(taxonomies).toContain('web-client:url');
    expect(taxonomies).toContain('web-client:document');
    expect(taxonomies).toContain('web-client:history');
    expect(taxonomies).toContain('web-client:message');
    expect(taxonomies).toContain('web-client:dom-input');
    // location.search AND window.location.hash both resolve.
    const urlLabels = hits.filter((h) => h.taxonomy === 'web-client:url').map((h) => h.label);
    expect(urlLabels).toEqual(expect.arrayContaining(['location.search', 'location.hash']));
    // The DOM input source anchors on the event property, not the whole param.
    expect(hits.some((h) => /currentTarget\.value/.test(h.label))).toBe(true);
  });

  it('detects web file input: e.target.files + FileReader content', async () => {
    const f = path.join(dir, 'Upload.tsx');
    await fs.writeFile(
      f,
      `export function U() {
         const reader = new FileReader();
         reader.onload = () => { const t = reader.result; use(t); };
         return (
           <div onDrop={(e) => dropUpload(e.dataTransfer.files)}>
             <input type="file" onChange={(e) => { readerLoad(e.target.files[0]); readB(e.target.result); }} />
           </div>
         );
       }`,
      'utf8',
    );
    const { hits } = await detectSources([f], { platform: 'web' });
    const fi = hits.filter((h) => h.taxonomy === 'web-client:file-input');
    expect(fi.some((h) => /target\.files/.test(h.label))).toBe(true); // the picked File(List)
    expect(fi.some((h) => /FileReader/.test(h.label))).toBe(true); // reader.result / e.target.result
    expect(fi.some((h) => /dataTransfer\.files/.test(h.label))).toBe(true); // drag-and-drop
  });

  it('resolves NAMED / extracted onChange handlers (const + class field)', async () => {
    const f = path.join(dir, 'Named.tsx');
    await fs.writeFile(
      f,
      `export function Fn() {
         const handleChange = (e) => setX(e.target.value);              // extracted const handler
         const memoized = useCallback((e) => setY(e.target.value), []); // useCallback (pervasive)
         return <><input onChange={handleChange} /><input onChange={memoized} /></>;
       }
       class Cls extends React.Component {
         constructor() { super(); this.change = (ev) => this.props.on(ev.target.value); } // class field
         render() { return <input onChange={this.change} />; }
       }`,
      'utf8',
    );
    const { hits } = await detectSources([f], { platform: 'web' });
    // const-handler + useCallback handler + class-field handler, all on target.value.
    expect(hits.filter((h) => h.taxonomy === 'web-client:dom-input').length).toBe(3);
  });

  it('finds NONE of these under the react-native taxonomy (platform isolation)', async () => {
    const { hits } = await detectSources([file], { platform: 'react-native' });
    expect(hits.every((h) => !h.taxonomy.startsWith('web-client:'))).toBe(true);
    // The web constructs (location.search, onChange, addEventListener('message'))
    // are not RN sources, so nothing is detected here.
    expect(hits.length).toBe(0);
  });
});

const SERVER_SRC = [
  'export default function handler(req, res) {', // Next.js pages API
  '  const q = req.query.tpl;',
  '  const b = req.body;',
  '  const c = req.cookies;',
  '}',
  'export async function POST(request) {', // Next.js app route / Remix
  '  const sp = request.nextUrl.searchParams;',
  '  const body = await request.text();',
  '  const url = request.url;',
  '}',
  'export function getServerSideProps(context) {', // Next.js SSR
  '  const cq = context.query;',
  '  const cp = context.params;',
  '}',
].join('\n');

describe('web SERVER (Next.js/Remix) taint source taxonomy', () => {
  let dir: string;
  let file: string;
  beforeAll(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-websrv-'));
    file = path.join(dir, 'route.ts');
    await fs.writeFile(file, SERVER_SRC, 'utf8');
  });
  afterAll(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  it('detects HTTP request reads as web-server:request sources', async () => {
    const { hits } = await detectSources([file], { platform: 'web' });
    const labels = hits.filter((h) => h.taxonomy === 'web-server:request').map((h) => h.label);
    expect(labels).toEqual(
      expect.arrayContaining([
        'req.query',
        'req.body',
        'req.cookies',
        'request.nextUrl.searchParams',
        'request.url',
        'request.text() (body)',
        'context.query',
        'context.params',
      ]),
    );
  });

  it('finds none of the server request reads under the react-native taxonomy', async () => {
    const { hits } = await detectSources([file], { platform: 'react-native' });
    expect(hits.every((h) => !h.taxonomy.startsWith('web-server:'))).toBe(true);
  });
});

const REMIX_SRC = [
  'export async function loader({ request, params }) {', // Remix loader (server)
  "  const q = new URL(request.url).searchParams.get('q');",
  '  return { q, id: params.id };',
  '}',
  'export async function action({ request }) {',
  '  const form = await request.formData();',
  '  return form;',
  '}',
  'function helper(params) {', // a plain `params` param — NOT a route export
  '  return params.whatever;',
  '}',
].join('\n');

describe('Remix route-export request sources', () => {
  let dir: string;
  let file: string;
  beforeAll(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-remix-'));
    file = path.join(dir, 'route.tsx');
    await fs.writeFile(file, REMIX_SRC, 'utf8');
  });
  afterAll(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  it('taints destructured loader/action request + params bindings', async () => {
    const { hits } = await detectSources([file], { platform: 'web' });
    const labels = hits.map((h) => h.label);
    expect(labels).toEqual(
      expect.arrayContaining([
        'loader() request',
        'loader() params',
        'action() request',
        'request.url',
      ]),
    );
    expect(labels.some((l) => /formData/.test(l))).toBe(true);
  });

  it('does NOT treat a plain `params` param of a non-route function as a source', async () => {
    const { hits } = await detectSources([file], { platform: 'web' });
    // `helper(params)` is not a route export, so its `params` is not a source.
    expect(hits.some((h) => h.label === 'helper() params')).toBe(false);
  });
});

const ACTIONS_SRC = [
  "'use server';", // file-level → every export is a server action
  'export async function submit(formData) {',
  '  return formData.get("name");',
  '}',
  'import { cookies, headers } from "next/headers";',
  'export async function GET(request) {',
  '  const c = cookies().get("session");',
  '  const h = headers().get("x-user");',
  '  const a = request.headers.get("authorization");',
  '  return { c, h, a };',
  '}',
].join('\n');

describe('server actions + next/headers producers', () => {
  let dir: string;
  let file: string;
  beforeAll(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-actions-'));
    file = path.join(dir, 'actions.ts');
    await fs.writeFile(file, ACTIONS_SRC, 'utf8');
  });
  afterAll(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  it('taints a file-level "use server" action formData param + cookies()/headers()', async () => {
    const { hits } = await detectSources([file], { platform: 'web' });
    const labels = hits.map((h) => h.label);
    expect(labels).toEqual(
      expect.arrayContaining([
        'submit() formData',
        'cookies() (server)',
        'headers() (server)',
        'request.headers',
      ]),
    );
  });

  it('does not treat these as sources under react-native', async () => {
    const { hits } = await detectSources([file], { platform: 'react-native' });
    expect(hits.every((h) => !h.taxonomy.startsWith('web-server:'))).toBe(true);
  });
});

// --- A1/A2: request-derived NAMED bindings (the anchor Jelly can actually
// resolve; anchoring the `req.query` object read never reaches a sink) --------
describe('request-derived binding sources (A1/A2)', () => {
  let dir: string;
  beforeAll(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-reqderiv-'));
  });
  afterAll(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  /** Names of the `request-derived '<name>'` hits for a pages/api handler body. */
  async function derivedNames(body: string, base = 'pages/api/h.ts'): Promise<Set<string>> {
    const file = path.join(dir, base.replace(/\//g, '__'));
    // Encode the server convention (pages/api) in a real path segment.
    const apiDir = path.join(dir, 'pages', 'api');
    await fs.mkdir(apiDir, { recursive: true });
    const real = path.join(apiDir, path.basename(file));
    await fs.writeFile(real, body, 'utf8');
    const { hits } = await detectSources([real], { platform: 'web' });
    return new Set(
      hits.filter((h) => h.label.startsWith('request-derived')).map((h) => (h as { name?: string }).name!),
    );
  }

  it('anchors an intermediate binding, destructuring, alias, optional and computed reads', async () => {
    expect(await derivedNames('export default function h(req,res){ const t = req.query.tpl; }')).toContain('t');
    expect(await derivedNames('export default function h(req,res){ const { tpl } = req.query; }')).toContain('tpl');
    expect(await derivedNames('export default function h(req,res){ const { query } = req; const t = query.tpl; }'))
      .toEqual(new Set(['query', 't']));
    expect(await derivedNames('export default function h(req,res){ const q = req.query; const t = q.tpl; }'))
      .toEqual(new Set(['q', 't']));
    expect(await derivedNames('export default function h(req,res){ const t = req?.query?.tpl; }')).toContain('t');
    expect(await derivedNames("export default function h(req,res){ const t = req['query']['tpl']; }")).toContain('t');
  });

  it('resolves the request via the FIRST positional param even when renamed (A2)', async () => {
    expect(await derivedNames('export default function h(httpReq,res){ const t = httpReq.query.tpl; }')).toContain('t');
  });

  it('follows a body producer binding (await request.json())', async () => {
    expect(await derivedNames('export async function POST(request){ const b = await request.json(); const t = b.tpl; }'))
      .toEqual(new Set(['b', 't']));
  });

  it('does NOT taint a non-request field of the raw request object', async () => {
    const names = await derivedNames('export default function h(req,res){ const s = req.socket; const t = s.foo; }');
    expect(names.has('s')).toBe(false);
    expect(names.has('t')).toBe(false);
  });

  /** Derived-binding names for an arbitrary file (path-agnostic; handler detection
   *  keys on the call shape, not the file location). */
  async function derivedNamesFor(body: string, name: string): Promise<Set<string>> {
    const real = path.join(dir, name);
    await fs.writeFile(real, body, 'utf8');
    const { hits } = await detectSources([real], { platform: 'web' });
    return new Set(
      hits.filter((h) => h.label.startsWith('request-derived')).map((h) => (h as { name?: string }).name!),
    );
  }

  it('A3: taints Express/Connect handler request params (incl. renamed)', async () => {
    const n = await derivedNamesFor(
      [
        'const app = express();',
        "app.get('/x', (req, res) => { const t = req.query.tpl; res.send(t); });",
        "app.post('/y', (r, res) => { const b = r.body.v; res.send(b); });", // renamed param
      ].join('\n'),
      'express.ts',
    );
    expect(n).toEqual(new Set(['t', 'b']));
  });

  it('A3: taints Koa ctx (ctx.query + ctx.request.body) and Fastify request', async () => {
    const koa = await derivedNamesFor(
      "router.get('/z', (ctx) => { const t = ctx.query.tpl; const b = ctx.request.body; ctx.body = t; });",
      'koa.ts',
    );
    expect(koa).toEqual(new Set(['t', 'b']));
    const fastify = await derivedNamesFor(
      "app.get('/w', (request, reply) => { const t = request.query.tpl; reply.send(t); });",
      'fastify.ts',
    );
    expect(fastify).toContain('t');
  });

  it('A3: taints a hapi route object handler param', async () => {
    const n = await derivedNamesFor(
      "server.route({ method: 'GET', path: '/h', handler: (request, h) => { const t = request.query.tpl; return t; } });",
      'hapi.ts',
    );
    expect(n).toContain('t');
  });
});

// --- A4: destructured DOM input-event params ---------------------------------
describe('destructured DOM input event params (A4)', () => {
  let dir: string;
  beforeAll(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-a4-'));
  });
  afterAll(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });
  async function labels(jsx: string): Promise<string[]> {
    const file = path.join(dir, 'C.tsx');
    await fs.writeFile(file, `export function C(){ return (${jsx}); }`, 'utf8');
    const { hits } = await detectSources([file], { platform: 'web' });
    return hits.filter((h) => h.taxonomy === 'web-client:dom-input').map((h) => h.label);
  }
  it('handles ({ target }) => target.value and ({ currentTarget }) => …', async () => {
    expect(await labels('<input onChange={({ target }) => setX(target.value)} />')).toEqual([
      'onChange handler (target.value)',
    ]);
    expect(await labels('<input onInput={({ currentTarget }) => setX(currentTarget.value)} />')).toEqual([
      'onInput handler (currentTarget.value)',
    ]);
  });
  it('handles the nested ({ target: { value } }) => value form', async () => {
    expect(await labels('<input onChange={({ target: { value } }) => setX(value)} />')).toEqual([
      'onChange handler (target.value destructured)',
    ]);
  });
});

// --- A5: DOM-XSS sink variants + remaining Nuxt/h3 producers -----------------
describe('DOM-XSS sink variants + Nuxt/h3 producers (A5)', () => {
  let dir: string;
  beforeAll(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-a5-'));
  });
  afterAll(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  it('locates every DOM-XSS sink kind (not just innerHTML)', async () => {
    const file = path.join(dir, 'sinks.tsx');
    await fs.writeFile(
      file,
      `export function C(el: any, s: string) {
         el.innerHTML = s; el.outerHTML = s; eval(s);
         document.write(s); document.writeln(s);
         el.insertAdjacentHTML('beforeend', s);
         const f = new Function(s); return f;
       }`,
      'utf8',
    );
    const { domXssHits } = await detectSources([file], { platform: 'web' });
    const labels = new Set(domXssHits.map((h) => h.label));
    expect(labels).toEqual(
      new Set(['innerHTML =', 'outerHTML =', 'eval()', 'document.write()', 'document.writeln()', 'insertAdjacentHTML()', 'new Function()']),
    );
  });

  it('detects the remaining Nuxt/h3 request producers (getRouterParam/getHeader/getCookie)', async () => {
    const file = path.join(dir, 'nuxt.ts');
    await fs.writeFile(
      file,
      `export default defineEventHandler((event) => {
         const q = getRouterParam(event, 'id');
         const h = getHeader(event, 'x');
         const c = getCookie(event, 's');
         return { q, h, c };
       });`,
      'utf8',
    );
    const { hits } = await detectSources([file], { platform: 'web' });
    const labels = hits.filter((h) => h.taxonomy === 'web-server:request').map((h) => h.label);
    expect(labels).toEqual(
      expect.arrayContaining(['getRouterParam() (server)', 'getHeader() (server)', 'getCookie() (server)']),
    );
  });
});

describe('G1 middleware-set custom request properties: server-handler context only', () => {
  let dir: string;
  beforeAll(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-g1-'));
  });
  afterAll(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  async function labels(rel: string, body: string): Promise<string[]> {
    const file = path.join(dir, rel);
    await fs.mkdir(path.dirname(file), { recursive: true });
    await fs.writeFile(file, body, 'utf8');
    const { hits } = await detectSources([file], { platform: 'web' });
    return hits.map((h) => h.label);
  }
  const middlewareSet = (ls: string[]) => ls.filter((l) => l.includes('(middleware-set)'));

  it('a client helper whose parameter is called `request` is not a server request', async () => {
    // The Babel `?.` lowering writes `request.fromDate` back onto the object it read
    // it from: self-referential, and `request` is a UI query object.
    const ls = await labels(
      'src/utils/apiFileUpload.js',
      [
        "import { GetFilesApi } from './apis';",
        'const getFilesApi = new GetFilesApi();',
        'export async function getAllFiles(request) {',
        '  var _request$fromDate;',
        '  if (request !== null && request !== void 0 && request.fromDate) {',
        "    request.fromDate = (_request$fromDate = request.fromDate) === null || _request$fromDate === void 0 ? void 0 : _request$fromDate.replace(/T.*/, '');",
        '  }',
        '  return getFilesApi.execute(request);',
        '}',
        'export function Accordion({ filterListSelected }) {',
        '  const load = () => getAllFiles({ ...filterListSelected, page: 1 });',
        '  return <button onClick={load} />;',
        '}',
        '',
      ].join('\n'),
    );
    expect(middlewareSet(ls)).toEqual([]);
    expect(ls.filter((l) => l.includes('request.fromDate'))).toEqual([]);
  });

  it('a self-referential write in a REAL middleware is not request-derived either', async () => {
    const ls = await labels(
      'server/app.js',
      [
        "const express = require('express');",
        'const app = express();',
        'app.use((req, res, next) => { req.q = req.q.trim(); next(); });',
        "app.get('/s', (req, res) => { res.send(req.q); });",
        '',
      ].join('\n'),
    );
    expect(middlewareSet(ls)).toEqual([]);
  });

  it('Express middleware enriching `req` from a header is still a source at the later read', async () => {
    const ls = await labels(
      'server/app.js',
      [
        "const express = require('express');",
        'const app = express();',
        "app.use((req, res, next) => { req.tenant = req.headers['x-tenant']; next(); });",
        "app.get('/t', (req, res) => { res.send(req.tenant); });",
        '',
      ].join('\n'),
    );
    expect(middlewareSet(ls)).toEqual(['req.tenant (middleware-set)']);
  });

  it('a handler registered BY NAME counts too', async () => {
    const ls = await labels(
      'server/app.js',
      [
        "const express = require('express');",
        'const app = express();',
        'function enrich(req, res, next) { req.tenant = req.query.t; next(); }',
        'const show = (req, res) => res.send(req.tenant);',
        'app.use(enrich);',
        "app.get('/t', show);",
        '',
      ].join('\n'),
    );
    expect(middlewareSet(ls)).toEqual(['req.tenant (middleware-set)']);
  });

  it('a Next.js pages API route handler is a server context', async () => {
    const ls = await labels(
      'pages/api/t.ts',
      [
        'export default function handler(req, res) {',
        '  req.tenant = req.query.t;',
        '  res.send(req.tenant);',
        '}',
        '',
      ].join('\n'),
    );
    expect(middlewareSet(ls)).toEqual(['req.tenant (middleware-set)']);
  });

  it('a route export and a wrapped default export are server contexts', async () => {
    const ls = await labels(
      'pages/api/w.ts',
      [
        "import { withAuth } from '../../lib/auth';",
        'const handler = (req, res) => { req.tenant = req.headers.host; res.send(req.tenant); };',
        'export default withAuth(handler);',
        '',
      ].join('\n'),
    );
    expect(middlewareSet(ls)).toEqual(['req.tenant (middleware-set)']);
    const ls2 = await labels(
      'app/routes/x.ts',
      [
        'export async function loader({ request }) {',
        "  request.tenant = request.headers.get('x-tenant');",
        '  return request.tenant;',
        '}',
        '',
      ].join('\n'),
    );
    expect(middlewareSet(ls2)).toEqual(['request.tenant (middleware-set)']);
  });

  it('the same write in an ordinary function of a server file is not a middleware', async () => {
    const ls = await labels(
      'pages/api/u.ts',
      [
        'function normalize(request) { request.fromDate = request.fromDate.replace(/T.*/, ""); return request; }',
        'function other(request) { request.tag = request.query.tag; return request.tag; }',
        'export default function handler(req, res) { res.send(normalize({ fromDate: req.query.d })); }',
        '',
      ].join('\n'),
    );
    expect(middlewareSet(ls)).toEqual([]);
  });
});
