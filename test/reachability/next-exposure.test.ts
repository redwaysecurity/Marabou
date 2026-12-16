import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import semver from 'semver';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { loadSpecsFromPath } from '../../src/reachability/spec/loader.js';
import { vulnerableFunctionSpecSchema } from '../../src/reachability/spec/schema.js';
import { VERSION_DEPENDENT_FEATURES, VERSION_FACTS, versionFactsFor, type ExposureWhen } from '../../src/reachability/analysis/exposure-version-facts.js';
import { parseNextConfig } from '../../src/reachability/analysis/next-config.js';
import { segmentRuntime } from '../../src/reachability/analysis/next-segment-runtime.js';
import {
  attachExposure,
  collectNextFacts,
  evaluateExposure,
  evaluateFeature,
  fetchWithBody,
  EXPOSURE_FEATURES,
  type ExposureFeature,
  type ExposureOptions,
} from '../../src/reachability/analysis/next-exposure.js';

/**
 * Next.js exposure detectors (Part 1, 2026-12-07): one fixture per detector, in
 * its exposed, not-exposed and unknown variants. Fixtures are written to a temp
 * directory per variant — a detector reads files and a parsed next.config, never
 * anything that runs.
 */
const dirs: string[] = [];
afterAll(async () => {
  for (const d of dirs) await fs.rm(d, { recursive: true, force: true });
});

type Files = Record<string, string>;
const PKG = (scripts: Record<string, string> = { build: 'next build', start: 'next start' }) => JSON.stringify({ name: 'app', scripts });
const BASE: Files = { 'package.json': PKG(), 'node_modules/next/package.json': JSON.stringify({ name: 'next', version: '16.1.6' }), 'app/page.jsx': 'export default () => null;\n' };
const cfg = (body: string): Files => ({ 'next.config.mjs': `export default ${body};\n` });
const FN_CONFIG: Files = { 'next.config.mjs': 'export default async (phase) => ({ images: { unoptimized: phase === "x" } });\n' };

async function project(files: Files, base: Files = BASE): Promise<string> {
  const dir = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-nx-')));
  dirs.push(dir);
  for (const [rel, text] of Object.entries({ ...base, ...files })) {
    await fs.mkdir(path.dirname(path.join(dir, rel)), { recursive: true });
    await fs.writeFile(path.join(dir, rel), text);
  }
  return dir;
}
// The version facts come from SPEC data. The tests use the bundled specs' own
// `exposure.when`, merged per feature, so they exercise the data that ships.
const WHEN: ExposureWhen = {};
beforeAll(async () => {
  const loaded = await loadSpecsFromPath(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../examples'));
  for (const s of loaded) for (const [k, v] of Object.entries(s.exposure?.when ?? {})) WHEN[k] ??= v as ExposureWhen[string];
});
async function outcome(id: ExposureFeature, files: Files, opts: ExposureOptions = {}, base: Files = BASE) {
  return evaluateFeature(id, await collectNextFacts(await project(files, base), opts), WHEN);
}

interface Variants {
  exposed: Files;
  notExposed: Files;
  /** A detector-specific unknown; every detector also has the generic one (several Next apps under the root). */
  unknown?: Files;
  opts?: { exposed?: ExposureOptions; notExposed?: ExposureOptions; unknown?: ExposureOptions };
  base?: Files;
}

const NO_APP: Files = { 'package.json': PKG(), 'node_modules/next/package.json': JSON.stringify({ name: 'next', version: '16.1.6' }), 'pages/index.jsx': 'export default () => null;\n' };
const MW = "import { NextResponse } from 'next/server';\nexport function middleware(req) { return NextResponse.next(); }\n";

const CASES: Record<ExposureFeature, Variants> = {
  'image-optimizer': { exposed: cfg('{}'), notExposed: cfg('{ images: { unoptimized: true } }'), unknown: FN_CONFIG },
  'remote-images': {
    exposed: cfg("{ images: { remotePatterns: [{ protocol: 'https', hostname: 'img.example.test' }] } }"),
    notExposed: cfg('{ images: {} }'),
    unknown: cfg('{ images: { remotePatterns: JSON.parse(process.env.PATTERNS) } }'),
  },
  middleware: { exposed: { 'middleware.ts': MW }, notExposed: {} },
  'middleware-redirect': {
    exposed: { 'middleware.js': "import { NextResponse } from 'next/server';\nexport function middleware(req) { return NextResponse.redirect(new URL('/login', req.url)); }\n" },
    notExposed: { 'middleware.js': MW },
    unknown: { 'middleware.js': "import { guard } from './lib/guard';\nexport function middleware(req) { return guard(req); }\n", 'lib/guard.js': 'export const guard = () => null;\n' },
  },
  'middleware-dynamic-route': {
    exposed: { 'middleware.js': MW, 'app/users/[id]/page.jsx': 'export default () => null;\n' },
    notExposed: { 'middleware.js': MW },
    unknown: { 'middleware.js': `${MW}export const config = { matcher: PROTECTED_PATHS };\n`, 'app/users/[id]/page.jsx': 'export default () => null;\n' },
  },
  'server-actions': { exposed: { 'app/actions.js': "'use server';\nexport async function save() {}\n" }, notExposed: {} },
  'edge-server-action': {
    exposed: { 'app/actions.js': "'use server';\nexport async function save() {}\n", 'app/page.jsx': "export const runtime = 'edge';\nexport default () => null;\n" },
    notExposed: { 'app/actions.js': "'use server';\nexport async function save() {}\n" },
    unknown: { 'app/actions.js': "'use server';\nexport async function save() {}\n", 'app/page.jsx': 'export const runtime = process.env.RT;\nexport default () => null;\n' },
  },
  'unpinned-host': {
    exposed: { 'server.js': "const next = require('next');\nconst app = next({ dev: false });\nconst handle = app.getRequestHandler();\n" },
    notExposed: {},
    unknown: {},
    base: { 'package.json': PKG(), 'app/page.jsx': 'export default () => null;\n' }, // unknown: no installed next to read a version from
  },
  'app-router': { exposed: {}, notExposed: {}, base: NO_APP },
  'pages-router': { exposed: { 'pages/index.jsx': 'export default () => null;\n' }, notExposed: {} },
  ppr: { exposed: cfg('{ cacheComponents: true }'), notExposed: cfg('{}'), unknown: cfg('{ experimental: { ppr: process.env.PPR === "1" } }') },
  'use-cache': { exposed: { 'app/data.js': "'use cache';\nexport async function load() {}\n" }, notExposed: {} },
  'root-params': { exposed: { 'app/x.js': "import { lang } from 'next/root-params';\nexport const l = lang;\n" }, notExposed: {} },
  'rewrite-external': {
    exposed: cfg("{ async rewrites() { return [{ source: '/api/:path*', destination: 'https://backend.example.test/:path*' }]; } }"),
    notExposed: cfg("{ async rewrites() { return [{ source: '/old', destination: '/new' }]; } }"),
    unknown: cfg('{ async rewrites() { const rules = await load(); return rules; } }'),
  },
  'rewrite-dynamic-host': {
    exposed: cfg("{ async rewrites() { return [{ source: '/:tenant', destination: 'https://:tenant.api.example.test' }]; } }"),
    notExposed: cfg("{ async redirects() { return [{ source: '/a', destination: 'https://fixed.example.test/a', permanent: false }]; } }"),
    unknown: cfg('{ redirects: makeRedirects }'),
  },
  'dev-server-in-production': {
    exposed: { 'package.json': PKG({ build: 'next build', start: 'next dev -p 3000' }) },
    notExposed: {},
    unknown: { 'package.json': PKG({ build: 'next build' }) },
  },
  'allowed-dev-origins': { exposed: cfg("{ allowedDevOrigins: ['dev.example.test'] }"), notExposed: cfg('{}'), unknown: FN_CONFIG },
  'self-hosted-node-server': { exposed: cfg('{}'), notExposed: cfg("{ output: 'export' }"), unknown: cfg('{ output: process.env.OUTPUT }') },
  'csp-nonce': {
    exposed: { 'app/layout.jsx': "import { headers } from 'next/headers';\nexport default async function L({ children }) { const nonce = (await headers()).get('x-nonce'); return <html><body>{children}</body></html>; }\n" },
    notExposed: cfg('{}'),
    unknown: cfg('{ headers: buildHeaders }'),
  },
  'metadata-image-dynamic-params': {
    exposed: { 'app/[slug]/opengraph-image.tsx': 'export default function Image() {}\n', 'app/[slug]/page.tsx': 'export const dynamicParams = false;\nexport default () => null;\n' },
    notExposed: { 'app/[slug]/opengraph-image.tsx': 'export default function Image() {}\n' },
  },
  'webpack-build': { exposed: { 'package.json': PKG({ build: 'next build --webpack' }) }, notExposed: {}, unknown: { 'package.json': PKG({ build: 'node scripts/build.js' }) } },
  'turbopack-build': { exposed: {}, notExposed: { 'package.json': PKG({ build: 'next build --webpack' }) }, unknown: { 'package.json': PKG({ start: 'next start' }) } },
  'before-interactive-script': {
    exposed: { 'app/layout.jsx': "import Script from 'next/script';\nexport default ({ boot }) => <Script id=\"b\" strategy=\"beforeInteractive\">{`window.__BOOT__ = ${boot}`}</Script>;\n" },
    notExposed: { 'app/layout.jsx': "import Script from 'next/script';\nexport default () => <Script src=\"/a.js\" strategy=\"beforeInteractive\" />;\n" },
    unknown: { 'app/layout.jsx': "import Script from 'next/script';\nexport default (props) => <Script {...props} strategy=\"beforeInteractive\" />;\n" },
  },
  'server-fetch-with-body': {
    exposed: { 'app/api/x/route.js': "export async function POST(req) { const r = await fetch('https://u.example.test', { method: 'POST', body: await req.text() }); return Response.json(await r.json()); }\n" },
    notExposed: { 'app/api/x/route.js': "export async function GET() { const r = await fetch('https://u.example.test'); return Response.json(await r.json()); }\n" },
    unknown: { 'app/api/x/route.js': "import ky from 'ky';\nexport async function POST(req) { return Response.json(await ky.post('https://u.example.test').json()); }\n" },
  },
  'pages-ssg': { exposed: { 'pages/post.jsx': 'export async function getStaticProps() { return { props: {}, revalidate: 60 }; }\nexport default () => null;\n' }, notExposed: {} },
  'root-catch-all': { exposed: { 'pages/[...slug].jsx': 'export default () => null;\n' }, notExposed: { 'pages/blog/[...slug].jsx': 'export default () => null;\n' } },
  i18n: { exposed: cfg("{ i18n: { locales: ['en', 'pt'], defaultLocale: 'en' } }"), notExposed: cfg('{}'), unknown: FN_CONFIG },
  'i18n-single-locale': {
    exposed: cfg("{ i18n: { locales: ['en'], defaultLocale: 'en' } }"),
    notExposed: cfg("{ i18n: { locales: ['en', 'pt'], defaultLocale: 'en' } }"),
    unknown: cfg('{ i18n: { locales: LOCALES, defaultLocale: "en" } }'),
  },
  'edge-cookies': {
    exposed: { 'app/api/s/route.js': "import { NextResponse } from 'next/server';\nexport const runtime = 'edge';\nexport function GET() { const r = NextResponse.json({}); r.cookies.set('sid', 'x', { httpOnly: true }); return r; }\n" },
    notExposed: { 'app/api/s/route.js': "import { NextResponse } from 'next/server';\nexport function GET() { const r = NextResponse.json({}); r.cookies.set('sid', 'x'); return r; }\n" },
    unknown: { 'app/api/s/route.js': "import { withSession } from './session';\nexport const runtime = 'edge';\nexport const GET = withSession();\n", 'app/api/s/session.js': 'export const withSession = () => () => null;\n' },
  },
  'route-forwards-fetch': {
    exposed: { 'app/api/p/route.js': "export async function GET(req) { return fetch('https://upstream.example.test/data'); }\n" },
    notExposed: { 'app/api/p/route.js': "export async function GET() { const r = await fetch('https://upstream.example.test'); return Response.json(await r.json()); }\n" },
  },
  'node-image-response': {
    exposed: { 'app/og/route.jsx': "import { ImageResponse } from 'next/og';\nexport async function GET() { return new ImageResponse(<div />); }\n" },
    notExposed: { 'app/og/route.jsx': "import { ImageResponse } from 'next/og';\nexport const runtime = 'edge';\nexport async function GET() { return new ImageResponse(<div />); }\n" },
    unknown: { 'app/og/route.jsx': "import { ImageResponse } from 'next/og';\nexport const runtime = pick();\nexport async function GET() { return new ImageResponse(<div />); }\n" },
  },
  'babel-plugin-uses-evaluate': {
    exposed: {
      'babel.config.json': JSON.stringify({ plugins: ['./tools/fold.cjs'] }),
      'tools/fold.cjs': 'module.exports = () => ({ visitor: { IfStatement(path) { if (path.get("test").evaluateTruthy()) path.remove(); } } });\n',
    },
    notExposed: {
      'babel.config.json': JSON.stringify({ plugins: ['./tools/noop.cjs', 'macros'], presets: ['@babel/env'] }),
      'tools/noop.cjs': 'module.exports = () => ({ visitor: {} });\n',
      'node_modules/babel-plugin-macros/package.json': '{"name":"babel-plugin-macros"}',
      'node_modules/babel-plugin-macros/index.js': 'module.exports = () => ({ visitor: {} });\n',
      'node_modules/@babel/preset-env/package.json': JSON.stringify({ name: '@babel/preset-env', dependencies: { '@babel/plugin-transform-arrow-functions': '7.0.0' } }),
      'node_modules/@babel/preset-env/lib/index.js': 'module.exports = () => ({ plugins: [] });\n',
      'node_modules/@babel/plugin-transform-arrow-functions/package.json': '{"name":"@babel/plugin-transform-arrow-functions"}',
      'node_modules/@babel/plugin-transform-arrow-functions/lib/index.js': 'module.exports = () => ({ visitor: {} });\n',
    },
    unknown: { 'babel.config.js': 'module.exports = (api) => ({ plugins: api.env("production") ? [] : ["x"] });\n' },
  },
  'windows-host': { exposed: {}, notExposed: {}, unknown: {}, opts: { exposed: { hostOs: 'windows' }, notExposed: { hostOs: 'linux' }, unknown: {} } },
};

describe('next.config static reader', () => {
  it('reads CJS, ESM, a named const, a single-argument wrapper and TS; a literal survives a non-literal sibling', () => {
    expect(parseNextConfig("module.exports = { images: { unoptimized: true } };").get('images.unoptimized')).toMatchObject({ kind: 'literal', value: true });
    expect(parseNextConfig("const nextConfig = { output: 'export' };\nexport default nextConfig;").get('output')).toMatchObject({ kind: 'literal', value: 'export' });
    expect(parseNextConfig("module.exports = withBundleAnalyzer({ output: 'standalone', env: { K: process.env.K } });").get('output')).toMatchObject({ value: 'standalone' });
    expect(parseNextConfig("import type { NextConfig } from 'next';\nconst c: NextConfig = { cacheComponents: true };\nexport default c;", 'next.config.ts').get('cacheComponents')).toMatchObject({ value: true });
    expect(parseNextConfig('export default {};').get('images.unoptimized')).toEqual({ kind: 'absent' });
  });

  it('says non-literal for an env value, a spread and a function export — never a default', () => {
    expect(parseNextConfig('export default { images: { unoptimized: process.env.U === "1" } };').get('images.unoptimized').kind).toBe('non-literal');
    expect(parseNextConfig('export default { ...base, output: "export" };').get('images').kind).toBe('non-literal');
    const fn = parseNextConfig('module.exports = (phase) => ({ output: "export" });');
    expect(fn.status).toBe('unreadable');
    expect(fn.get('output').kind).toBe('non-literal');
  });

  it('evaluates rewrites() returning a literal list, and refuses one that computes', () => {
    const ok = parseNextConfig("export default { async rewrites() { return { beforeFiles: [{ source: '/a', destination: '/b' }] }; } };").get('rewrites');
    expect(ok).toMatchObject({ kind: 'literal', value: { beforeFiles: [{ source: '/a', destination: '/b' }] } });
    expect(parseNextConfig('export default { async rewrites() { return rules.map(f); } };').get('rewrites').kind).toBe('non-literal');
  });
});

describe('exposure detectors: exposed / not-exposed / unknown', () => {
  it('every feature has a fixture', () => {
    expect(Object.keys(CASES).sort()).toEqual([...EXPOSURE_FEATURES].sort());
  });

  for (const id of EXPOSURE_FEATURES) {
    const c = CASES[id];
    it(`${id}: exposed, with evidence`, async () => {
      const r = await outcome(id, c.exposed, c.opts?.exposed, id === 'app-router' ? BASE : (id === 'unpinned-host' ? BASE : (c.base ?? BASE)));
      expect(r.outcome, JSON.stringify(r.evidence)).toBe('exposed');
      expect(r.evidence.length).toBeGreaterThan(0);
    });
    it(`${id}: not-exposed`, async () => {
      const base = id === 'unpinned-host' ? BASE : (c.base ?? BASE);
      const r = await outcome(id, c.notExposed, c.opts?.notExposed, base);
      expect(r.outcome, JSON.stringify(r.evidence)).toBe('not-exposed');
    });
    it(`${id}: unknown`, async () => {
      // Detector-specific unknown when there is one; else the generic one: the root
      // holds no next.config but two sub-directories do (several Next apps).
      const r = c.unknown
        ? await outcome(id, c.unknown, c.opts?.unknown, c.base ?? BASE)
        : await outcome(id, { 'apps/a/next.config.mjs': 'export default {};\n', 'apps/b/next.config.mjs': 'export default {};\n' });
      expect(r.outcome, JSON.stringify(r.evidence)).toBe('unknown');
    });
  }
});

describe('evaluateExposure: combining features', () => {
  const facts = async (files: Files, opts: ExposureOptions = {}) => collectNextFacts(await project(files), opts);

  it('all: one not-exposed feature decides, citing its evidence', async () => {
    const e = evaluateExposure({ all: ['app-router', 'server-actions'] }, await facts({}));
    expect(e.outcome).toBe('not-exposed');
    expect(e.reason).toContain("server-actions: no 'use server' directive");
  });

  it('all exposed → exposed, and host conditions are listed, never decided', async () => {
    const e = evaluateExposure({ all: ['image-optimizer'], host: ['self-hosted'] }, await facts(cfg('{}')));
    expect(e.outcome).toBe('exposed');
    expect(e.hostConditions).toEqual(['self-hosted']);
    expect(e.reason).toContain('Also depends on the deployment: self-hosted');
  });

  it('a declared managed deployment makes a self-hosted-only advisory not-exposed; the default (self-hosted) does not', async () => {
    const spec = { all: ['image-optimizer' as const], host: ['self-hosted' as const] };
    expect(evaluateExposure(spec, await facts(cfg('{}'), { deployment: 'managed' })).outcome).toBe('not-exposed');
    expect(evaluateExposure(spec, await facts(cfg('{}'), { deployment: 'self-hosted' })).outcome).toBe('exposed');
    expect(evaluateExposure(spec, await facts(cfg('{}'))).outcome).toBe('exposed');
  });

  it('an unknown feature keeps the whole exposure unknown unless another one already proves absence', async () => {
    expect(evaluateExposure({ all: ['image-optimizer', 'app-router'] }, await facts(FN_CONFIG)).outcome).toBe('unknown');
    expect(evaluateExposure({ all: ['image-optimizer', 'server-actions'] }, await facts(FN_CONFIG)).outcome).toBe('not-exposed');
  });

  it('any: exposed when one alternative is, not-exposed only when all are absent', async () => {
    const f = await facts({ 'app/data.js': "'use cache';\nexport async function load() {}\n" });
    expect(evaluateExposure({ all: ['app-router'], any: ['server-actions', 'use-cache'] }, f).outcome).toBe('exposed');
    expect(evaluateExposure({ any: ['server-actions', 'root-params'] }, f).outcome).toBe('not-exposed');
  });
});

describe('babel-plugin-uses-evaluate: what the Babel config names', () => {
  it('finds evaluate in a plugin package and in a plugin of a preset; an unresolvable entry is unknown', async () => {
    const pkgPlugin = {
      'package.json': JSON.stringify({ name: 'app', babel: { plugins: ['fold-constants'] } }),
      'node_modules/babel-plugin-fold-constants/package.json': '{"name":"babel-plugin-fold-constants"}',
      'node_modules/babel-plugin-fold-constants/lib/index.js': 'exports.default = () => ({ visitor: { BinaryExpression(p) { const r = p.evaluate(); } } });\n',
    };
    expect((await outcome('babel-plugin-uses-evaluate', pkgPlugin)).outcome).toBe('exposed');
    const viaPreset = {
      '.babelrc': JSON.stringify({ presets: [['@babel/preset-env', { targets: 'defaults' }]] }),
      'node_modules/@babel/preset-env/package.json': JSON.stringify({ name: '@babel/preset-env', dependencies: { '@babel/plugin-transform-x': '7.0.0' } }),
      'node_modules/@babel/preset-env/lib/index.js': 'module.exports = {};\n',
      'node_modules/@babel/plugin-transform-x/package.json': '{"name":"@babel/plugin-transform-x"}',
      'node_modules/@babel/plugin-transform-x/lib/index.js': 'exports.default = () => ({ visitor: { X(path) { path.evaluateTruthy(); } } });\n',
    };
    const r = await outcome('babel-plugin-uses-evaluate', viaPreset);
    expect(r.outcome).toBe('exposed');
    expect(r.evidence[0]!.note).toContain('a plugin of the configured preset');
    expect((await outcome('babel-plugin-uses-evaluate', { 'babel.config.json': JSON.stringify({ plugins: ['not-installed'] }) })).outcome).toBe('unknown');
    expect((await outcome('babel-plugin-uses-evaluate', {})).outcome).toBe('unknown'); // no Babel config at all
  });
});

describe('server fetch with a body: the whole argument list is read', () => {
  it('finds a shorthand body on its own line past a nested call, a variable options object, and new Request', () => {
    // The corpus shape that read not-exposed (CVE-2026-64647): multi-line options, `headers.get(…)` before `body`.
    expect(fetchWithBody("const r = await fetch('https://u.test', {\n  method: 'POST',\n  headers: { 'Content-Type': request.headers.get('content-type') ?? 'text/plain' },\n  body\n});")).toBeDefined();
    expect(fetchWithBody("fetch(url, { method: 'POST', body: JSON.stringify(x) })")).toBeDefined();
    expect(fetchWithBody("const init = { method: 'POST', body: data };\nawait fetch(url, init);")).toBeDefined();
    expect(fetchWithBody("await fetch(new Request(url, init), other);")).toBeDefined();
  });
  it('does not fire on a GET fetch, nor on a `body` that belongs to something else', () => {
    expect(fetchWithBody("const r = await fetch('https://u.test');\nreturn Response.json(await r.json());")).toBeUndefined();
    expect(fetchWithBody("const r = await fetch('https://u.test', { cache: 'no-store' });\nconst page = { body: 'x' };")).toBeUndefined();
  });
});

describe('middleware matcher coverage of dynamic routes', () => {
  const mw = (matcher: string) => ({ 'middleware.js': `${MW}export const config = { matcher: ${matcher} };\n`, 'app/admin/[section]/page.jsx': 'export default () => null;\n' });
  it('a literal matcher sharing a static prefix with a dynamic route is exposed; one that does not is not-exposed', async () => {
    expect((await outcome('middleware-dynamic-route', mw("['/admin/:path*']"))).outcome).toBe('exposed');
    expect((await outcome('middleware-dynamic-route', mw("'/((?!_next).*)'"))).outcome).toBe('exposed'); // prefix '/' covers everything
    expect((await outcome('middleware-dynamic-route', mw("['/billing/:path*', '/api/private']"))).outcome).toBe('not-exposed');
  });
});

describe('directives are statements, not mentions', () => {
  it("a comment or string mentioning 'use server' / 'use cache' is not a directive; a function-body directive is", async () => {
    const mention = { 'app/page.jsx': "// No `'use server'` file exists here, and no 'use cache' either.\nconst s = \"say 'use server'\";\nexport default () => null;\n" };
    expect((await outcome('server-actions', mention)).outcome).toBe('not-exposed');
    expect((await outcome('use-cache', mention)).outcome).toBe('not-exposed');
    const inline = { 'app/page.jsx': "export default function P() {\n  async function save() {\n    'use server';\n  }\n  return null;\n}\n" };
    expect((await outcome('server-actions', inline)).outcome).toBe('exposed');
    expect((await outcome('server-actions', { 'app/a.js': 'async function f() { "use server"; }\n' })).outcome).toBe('exposed');
  });
});

describe('attachExposure: additive, only where the spec declares it', () => {
  it('sets exposure on matching findings, leaves verdicts and other findings alone, and returns a summary', async () => {
    const dir = await project({ 'next.config.mjs': 'export default { images: { unoptimized: true } };\n' });
    const report = {
      findings: [
        { package: 'next', advisoryId: 'IMG', verdict: 'unknown' },
        { package: 'next', advisoryId: 'RSC', verdict: 'reachable' },
        { package: 'lodash', advisoryId: 'OTHER', verdict: 'reachable' },
      ],
    } as { findings: { package: string; advisoryId: string; verdict: string; exposure?: { outcome: string } }[]; exposure?: unknown };
    await attachExposure(report, [
      { package: 'next', advisoryId: 'IMG', exposure: { all: ['image-optimizer'], host: ['self-hosted'], when: { 'image-optimizer': WHEN['image-optimizer']! } } },
      { package: 'next', advisoryId: 'RSC', exposure: { all: ['app-router'] } },
      { package: 'lodash', advisoryId: 'OTHER' },
    ], dir);
    expect(report.findings.map((f) => [f.advisoryId, f.verdict, f.exposure?.outcome])).toEqual([
      ['IMG', 'unknown', 'not-exposed'],
      ['RSC', 'reachable', 'exposed'],
      ['OTHER', 'reachable', undefined],
    ]);
    expect(report.exposure).toEqual({ exposed: 1, notExposed: 1, unknown: 0 });
  });

  it('every bundled next spec declares an exposure with known features', async () => {
    const { loadSpecsFromPath } = await import('../../src/reachability/spec/loader.js');
    const specs = (await loadSpecsFromPath(path.resolve(__dirname, '../../examples'))).filter((s) => s.package === 'next');
    expect(specs.length).toBeGreaterThanOrEqual(50);
    expect(specs.filter((s) => !s.exposure).map((s) => s.advisoryId)).toEqual([]);
  });
});

describe('exposure: version-dependent facts, at their boundaries', () => {
  const at = (version: string, files: Files, scripts?: Record<string, string>): Files => ({
    'package.json': PKG(scripts),
    'node_modules/next/package.json': JSON.stringify({ name: 'next', version }),
    'app/page.jsx': 'export default () => null;\n',
    ...files,
  });
  const run = async (id: ExposureFeature, files: Files, when: ExposureWhen | undefined = WHEN) => (await evaluateFeature(id, await collectNextFacts(await project({}, files)), when)).outcome;

  it('images.unoptimized turns the endpoint off only from 13.1.0', async () => {
    const c = cfg('{ images: { unoptimized: true } }');
    expect(await run('image-optimizer', at('13.0.7', c))).toBe('exposed');
    expect(await run('image-optimizer', at('12.3.4', c))).toBe('exposed');
    expect(await run('image-optimizer', at('13.1.0', c))).toBe('not-exposed');
    expect(await run('image-optimizer', at('13.1.0-canary.4', c))).toBe('unknown'); // a pre-release of the boundary: no condition covers it
    expect(await run('image-optimizer', at('16.1.6', c))).toBe('not-exposed');
  });

  it("output: 'export' turns the endpoint off only from 13.2.4", async () => {
    const c = cfg("{ output: 'export' }");
    expect(await run('image-optimizer', at('13.2.3', c))).toBe('exposed');
    expect(await run('image-optimizer', at('13.2.4', c))).toBe('not-exposed');
  });

  it('a custom image loader gates the endpoint at every version; an unreadable version is unknown, never not-exposed', async () => {
    expect(await run('image-optimizer', at('10.0.0', cfg("{ images: { loader: 'imgix' } }")))).toBe('not-exposed');
    const noVersion: Files = { 'package.json': PKG(), 'app/page.jsx': 'export default () => null;\n', ...cfg('{ images: { unoptimized: true } }') };
    expect(await run('image-optimizer', noVersion)).toBe('unknown');
  });

  it('the bundler: TURBOPACK in the environment and --experimental-turbo select Turbopack; Rspack is unknown', async () => {
    const s = (build: string) => ({ build, start: 'next start' });
    expect(await run('turbopack-build', at('15.5.0', {}, s('next build')))).toBe('not-exposed');
    expect(await run('turbopack-build', at('15.5.0', {}, s('TURBOPACK=1 next build')))).toBe('exposed');
    expect(await run('turbopack-build', at('15.5.0', {}, s('cross-env TURBOPACK=1 next build')))).toBe('exposed');
    expect(await run('turbopack-build', at('15.2.0', {}, s('next build --experimental-turbo')))).toBe('exposed');
    expect(await run('webpack-build', at('15.5.0', {}, s('TURBOPACK=1 next build')))).toBe('not-exposed');
    expect(await run('turbopack-build', at('15.5.0', { Dockerfile: 'ENV TURBOPACK=1\nRUN npm run build\n' }, s('next build')))).toBe('exposed');
    expect(await run('turbopack-build', at('15.5.20', {}, s('next build')))).toBe('not-exposed');
    expect(await run('turbopack-build', at('15.9.9', {}, s('next build')))).toBe('unknown'); // past the last 15.x line the data states
    expect(await run('turbopack-build', at('16.0.0', {}, s('next build')))).toBe('exposed');
    expect(await run('webpack-build', at('16.0.0', {}, s('NEXT_RSPACK=1 next build')))).toBe('unknown');
    expect(await run('turbopack-build', at('16.0.0', { 'next.config.js': "const withRspack = require('next-rspack');\nmodule.exports = withRspack({});\n" }, s('next build')))).toBe('unknown');
  });

  it('next start pins the host from 14.2.0', async () => {
    expect(await run('unpinned-host', at('14.1.4', {}))).toBe('exposed');
    expect(await run('unpinned-host', at('14.2.0', {}))).toBe('not-exposed');
  });

  it('middleware in any page extension is middleware', async () => {
    for (const name of ['middleware.tsx', 'middleware.jsx', 'src/middleware.tsx', 'middleware.page.ts', 'proxy.tsx'])
      expect(await run('middleware', at('16.1.6', { [name]: MW })), name).toBe('exposed');
    expect(await run('middleware', at('16.1.6', { 'lib/middleware.ts': MW }))).toBe('not-exposed');
    expect(await run('middleware-redirect', at('16.1.6', { 'middleware.tsx': "import { NextResponse } from 'next/server';\nexport function middleware(req) { return NextResponse.redirect(new URL('/login', req.url)); }\n" }))).toBe('exposed');
  });

  it('a workspace member reads the hoisted next version', async () => {
    const dir = await project({}, {
      'package.json': JSON.stringify({ name: 'root', private: true, workspaces: ['apps/*'] }),
      'node_modules/next/package.json': JSON.stringify({ name: 'next', version: '14.1.4' }),
      'apps/web/package.json': PKG(),
      'apps/web/app/page.jsx': 'export default () => null;\n',
    });
    expect((await collectNextFacts(path.join(dir, 'apps/web'))).nextVersion).toBe('14.1.4');
  });

  it('CONSERVATIVE FALLBACK: no version data, or a version no condition covers, is unknown — never not-exposed', async () => {
    const unopt = cfg('{ images: { unoptimized: true } }');
    const s = { build: 'next build', start: 'next start' };
    // No `when` at all.
    expect(await run('image-optimizer', at('16.1.6', unopt), {})).toBe('unknown');
    expect(await run('unpinned-host', at('16.1.6', {}), {})).toBe('unknown');
    expect(await run('turbopack-build', at('16.1.6', {}, s), {})).toBe('unknown');
    expect(await run('webpack-build', at('16.1.6', {}, s), {})).toBe('unknown');
    // Data that does not cover the installed version.
    const only16: ExposureWhen = { 'turbopack-build': [{ versions: '>=16.0.0', facts: { 'default-bundler': 'turbopack' } }] };
    expect(await run('turbopack-build', at('15.5.0', {}, s), only16)).toBe('unknown');
    expect(await run('turbopack-build', at('16.0.0-beta.1', {}, s))).toBe('unknown'); // the bundled data leaves the 16.0.0 pre-releases uncovered
    // A condition that covers the version but does not state the fact asked for.
    expect(await run('image-optimizer', at('16.1.6', unopt), { 'image-optimizer': [{ versions: '*', facts: { 'export-disables-optimizer': true } }] })).toBe('unknown');
    // No version fact is consulted when the project decides on its own.
    expect(await run('image-optimizer', at('16.1.6', {}), {})).toBe('exposed');
    expect(await run('webpack-build', at('16.1.6', {}, { build: 'next build --webpack' }), {})).toBe('exposed');
  });

  it('the spec states the facts: the same project flips with the data, not with the code', async () => {
    const unopt = cfg('{ images: { unoptimized: true } }');
    const yes: ExposureWhen = { 'image-optimizer': [{ versions: '*', facts: { 'unoptimized-disables-optimizer': true } }] };
    const no: ExposureWhen = { 'image-optimizer': [{ versions: '*', facts: { 'unoptimized-disables-optimizer': false } }] };
    expect(await run('image-optimizer', at('16.1.6', unopt), yes)).toBe('not-exposed');
    expect(await run('image-optimizer', at('16.1.6', unopt), no)).toBe('exposed');
  });
});

describe('exposure.when: schema, bundled data, and no version comparison in the detectors', () => {
  const base = { advisoryId: 'GHSA-xxxx-xxxx-xxxx', package: 'next', versionRange: '<99.0.0', vulnerableSymbol: 'x', apiPattern: ['import <next/*>'] };
  const parse = (exposure: unknown) => vulnerableFunctionSpecSchema.safeParse({ ...base, exposure });

  it('accepts a valid block and rejects an unknown fact, a wrong value, a bad range, and a feature that is not listed or has no version fact', () => {
    expect(parse({ all: ['unpinned-host'], when: { 'unpinned-host': [{ versions: '>=14.2.0', facts: { 'start-pins-host': true }, note: 'x' }] } }).success).toBe(true);
    const bad = (e: unknown) => parse(e).error?.issues.map((i) => i.message).join(' | ') ?? 'VALID';
    expect(bad({ all: ['unpinned-host'], when: { 'unpinned-host': [{ versions: '>=14.2.0', facts: { 'pins-host': true } }] } })).toMatch(/unknown fact "pins-host"/);
    expect(bad({ all: ['webpack-build'], when: { 'webpack-build': [{ versions: '>=16.0.0', facts: { 'default-bundler': 'rollup' } }] } })).toMatch(/expected webpack \| turbopack/);
    expect(bad({ all: ['unpinned-host'], when: { 'unpinned-host': [{ versions: 'sixteen', facts: { 'start-pins-host': true } }] } })).toMatch(/not a semver range/);
    expect(bad({ all: ['app-router'], when: { 'unpinned-host': [{ versions: '*', facts: { 'start-pins-host': true } }] } })).toMatch(/not in exposure.all/);
    expect(bad({ all: ['app-router'], when: { 'app-router': [{ versions: '*', facts: {} }] } })).toMatch(/no version-dependent fact/);
    expect(bad({ all: ['unpinned-host'], when: { 'unpinned-host': [{ versions: '*', facts: { 'start-pins-host': true }, extra: 1 }] } })).not.toBe('VALID');
  });

  it('every bundled spec that lists a version-dependent feature carries data for it, covering every release line it affects', async () => {
    const loaded = await loadSpecsFromPath(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../examples'));
    const SAMPLES = ['10.0.0', '12.3.4', '13.0.7', '13.1.0', '13.2.3', '13.2.4', '14.1.4', '14.2.0', '15.2.0', '15.5.20', '16.0.0', '16.2.4', '16.4.4'];
    let checked = 0;
    for (const s of loaded) {
      for (const feature of [...(s.exposure?.all ?? []), ...(s.exposure?.any ?? [])]) {
        if (!VERSION_DEPENDENT_FEATURES.includes(feature)) continue;
        const conditions = s.exposure?.when?.[feature];
        expect(conditions, `${s.advisoryId} lists ${feature} without exposure.when`).toBeDefined();
        for (const v of SAMPLES) {
          if (!semver.satisfies(v, s.versionRange)) continue; // only the releases the advisory affects
          const facts = versionFactsFor(conditions, v);
          for (const name of Object.keys(VERSION_FACTS[feature]!)) expect(facts.get(name), `${s.advisoryId} ${feature}.${name} at ${v}`).toBeDefined();
          checked++;
        }
      }
    }
    expect(checked).toBeGreaterThan(40);
  });

  it('LINT: the detectors contain no version comparison — no semver, no version literal, no read of the installed version', async () => {
    const src = await fs.readFile(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../src/reachability/analysis/next-exposure.ts'), 'utf8');
    const code = src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
    expect(code).not.toMatch(/\bsemver\b/);
    // A dotted version number anywhere in code (strings included): '14.2.0', 16.0, `13.1`.
    expect(code.match(/(?<![\w.])\d{1,2}\.\d{1,3}(\.\d+)?(?![\w.])/g) ?? []).toEqual([]);
    // The installed version is read once (collected) and handed to the spec data once; no detector touches it.
    const detectors = code.slice(code.indexOf('const DETECTORS'));
    expect(detectors.match(/nextVersion/g) ?? []).toEqual(['nextVersion']);
    expect(detectors).toMatch(/versionFactsFor\(when\?\.\[id\], facts\.nextVersion\)/);
    expect(detectors).not.toMatch(/\b(major|minor|gte|lte|satisfies|atLeast)\s*\(/);
  });
});

describe('the runtime a file selects is read from its EXPORTS (AST), never from text', () => {
  const OG = "import { ImageResponse } from 'next/og';\n";
  const GET = 'export async function GET() { return new ImageResponse(<div />); }\n';
  const ACTION = { 'app/actions.js': "'use server';\nexport async function save() {}\n" };
  const run = async (id: ExposureFeature, files: Files) => (await evaluateFeature(id, await collectNextFacts(await project(files)), WHEN)).outcome;

  it('segmentRuntime: the export, in its forms — and nothing else', () => {
    const k = (code: string) => segmentRuntime(code).kind;
    expect(k("export const runtime = 'edge';")).toBe('edge');
    expect(k("export const runtime = 'experimental-edge' as const;")).toBe('edge');
    expect(k("export const runtime = 'nodejs';")).toBe('node');
    expect(k("export const config = { runtime: 'edge' };")).toBe('edge'); // Pages API route
    expect(k("const runtime = 'edge';\nexport { runtime };")).toBe('edge');
    expect(k('export const runtime = process.env.RT;')).toBe('non-literal');
    expect(k("export { runtime } from './segment-config';")).toBe('non-literal');
    // None of these is an export of the file:
    expect(k("// No `runtime = 'edge'`: this handler runs on the default Node.js runtime\nexport const x = 1;")).toBe('absent');
    expect(k("/* export const runtime = 'edge'; */\nexport const x = 1;")).toBe('absent');
    expect(k("const help = \"set export const runtime = 'edge' to opt in\";\nexport default help;")).toBe('absent');
    expect(k("const runtime = 'edge';\nexport const x = runtime;")).toBe('absent');
    expect(k("export const options = { runtime: 'edge' };")).toBe('absent');
    expect(k("function f() { const runtime = 'edge'; return runtime; }\nexport default f;")).toBe('absent');
    expect(k('export const runtime = ;;; <<< not javascript')).toBe('unparsed');
  });

  it('node-image-response: a COMMENT naming the Edge runtime does not make the route Edge (GHSA-vcvr-r3jv-pc5j)', async () => {
    const comment = "// No `runtime = 'edge'`: this handler runs on the default Node.js runtime,\n// i.e. the Node ImageResponse implementation.\n";
    expect(await run('node-image-response', { 'app/api/badge/route.jsx': OG + comment + GET })).toBe('exposed');
    expect(await run('node-image-response', { 'app/api/badge/route.jsx': OG + "export const runtime = 'edge';\n" + GET })).toBe('not-exposed');
    expect(await run('node-image-response', { 'app/api/badge/route.jsx': OG + "export const runtime = 'nodejs';\n" + GET })).toBe('exposed');
    expect(await run('node-image-response', { 'app/api/badge/route.jsx': OG + 'export const runtime = process.env.RT;\n' + GET })).toBe('unknown');
  });

  it('edge-cookies and edge-server-action: a comment or a string is not an Edge segment either', async () => {
    const cookies = "import { NextResponse } from 'next/server';\nexport async function GET() { const r = NextResponse.next(); r.cookies.set('a', 'b'); return r; }\n";
    expect(await run('edge-cookies', { 'app/api/c/route.js': "// runtime = 'edge' was removed here\n" + cookies })).toBe('not-exposed');
    expect(await run('edge-cookies', { 'app/api/c/route.js': "export const runtime = 'edge';\n" + cookies })).toBe('exposed');
    expect(await run('edge-cookies', { 'pages/api/c.js': "export const config = { runtime: 'edge' };\n" + cookies })).toBe('exposed');
    expect(await run('edge-cookies', { 'app/api/c/route.js': 'export const runtime = RT;\n' + cookies })).toBe('unknown');
    expect(await run('edge-server-action', { ...ACTION, 'app/page.jsx': "const doc = \"runtime = 'edge'\";\nexport default () => doc;\n" })).toBe('not-exposed');
    expect(await run('edge-server-action', { ...ACTION, 'app/page.jsx': "export const runtime = 'edge';\nexport default () => null;\n" })).toBe('exposed');
  });
});


describe('what a text match missed is read from the AST; what the AST cannot decide is unknown (text-detection audit, item 3)', () => {
  const run = async (id: ExposureFeature, files: Files, opts: ExposureOptions = {}) => (await evaluateFeature(id, await collectNextFacts(await project(files), opts), WHEN)).outcome;
  const EDGE = "export const runtime = 'edge';\n";

  it('a directive is a directive whatever follows it on the line or precedes it in the file', async () => {
    const body = 'export async function save() {}\n';
    expect(await run('server-actions', { 'app/a.js': `'use server' // actions of the form\n${body}` })).toBe('exposed');
    expect(await run('server-actions', { 'app/a.js': `﻿'use server';\n${body}` })).toBe('exposed');
    expect(await run('server-actions', { 'app/a.js': `/* generated */ "use server"\n${body}` })).toBe('exposed');
    expect(await run('use-cache', { 'app/a.js': `'use cache' // one hour\n${body}` })).toBe('exposed');
    expect(await run('use-cache', { 'app/a.js': `export async function load() { /* c */ 'use cache: remote'\n return 1; }\n` })).toBe('exposed');
    expect(await run('edge-server-action', { 'app/a.js': `'use server' // x\n${body}`, 'app/page.jsx': `${EDGE}export default () => null;\n` })).toBe('exposed');
    // A string that is not a directive stays out; a file that does not parse and spells it decides nothing.
    expect(await run('server-actions', { 'app/a.js': "const s = 'use server';\nexport default s;\n" })).toBe('not-exposed');
    expect(await run('server-actions', { 'app/a.js': "'use server'\nexport async function ( {\n" })).not.toBe('not-exposed');
  });

  it('dev-server-in-production: an exec-form command is a command', async () => {
    const scripts = PKG({ build: 'next build', start: 'next start', dev: 'next dev' });
    expect(await run('dev-server-in-production', { 'package.json': scripts, Dockerfile: 'FROM node:22\nCMD ["npm", "run", "dev"]\n' })).toBe('exposed');
    expect(await run('dev-server-in-production', { 'package.json': scripts, Dockerfile: 'FROM node:22\nENTRYPOINT ["npx","next","dev","-p","80"]\n' })).toBe('exposed');
    expect(await run('dev-server-in-production', { 'package.json': scripts, 'compose.yml': "services:\n  web:\n    command: ['yarn', 'dev']\n" })).toBe('exposed');
    expect(await run('dev-server-in-production', { 'package.json': scripts, Dockerfile: 'FROM node:22\nCMD ["npm", "run", "start"]\n' })).toBe('not-exposed');
  });

  it('middleware-redirect: any import that could issue the redirect leaves it unknown', async () => {
    const mw = (head: string, body = 'return NextResponse.next();') => ({ 'middleware.ts': `import { NextResponse } from 'next/server';\n${head}\nexport function middleware(req) { ${body} }\n` });
    expect(await run('middleware-redirect', mw("import { guard } from '@/lib/guard';", 'return guard(req);'))).toBe('unknown');
    expect(await run('middleware-redirect', mw("import { withAuth } from 'next-auth/middleware';", 'return withAuth(req);'))).toBe('unknown');
    expect(await run('middleware-redirect', mw("const guard = require('~/guard');", 'return guard(req);'))).toBe('unknown');
    expect(await run('middleware-redirect', mw("export { middleware as inner } from 'acme-edge';"))).toBe('unknown');
    expect(await run('middleware-redirect', mw('', 'return (await import(req.nextUrl.pathname)).default(req);'))).toBe('unknown');
    // Nothing but Next itself, types and builtins: the file is the whole story.
    expect(await run('middleware-redirect', mw("import type { Session } from '@/lib/session';\nimport { Buffer } from 'node:buffer';"))).toBe('not-exposed');
    expect(await run('middleware-redirect', mw('// return NextResponse.redirect(url) was removed'))).toBe('not-exposed');
    expect(await run('middleware-redirect', mw('', "return Response['redirect'](new URL('/login', req.url));"))).toBe('exposed');
    expect(await run('middleware-redirect', mw('', "return new Response(null, { status: 307, headers: { Location: '/login' } });"))).toBe('exposed');
  });

  it('edge-cookies: cookies() from next/headers counts, and an import that could set one leaves it unknown', async () => {
    expect(await run('edge-cookies', { 'app/api/s/route.js': `import { cookies } from 'next/headers';\n${EDGE}export async function GET() { (await cookies()).set('sid', 'x'); return Response.json({}); }\n` })).toBe('exposed');
    expect(await run('edge-cookies', { 'app/api/s/route.js': `import { cookies } from 'next/headers';\n${EDGE}export async function GET() { cookies().delete('sid'); return Response.json({}); }\n` })).toBe('exposed');
    expect(await run('edge-cookies', { 'app/api/s/route.js': `import { cookies } from 'next/headers';\n${EDGE}export async function GET() { const jar = await cookies(); jar.set('sid', 'x'); return Response.json({}); }\n` })).toBe('unknown');
    expect(await run('edge-cookies', { 'app/api/s/route.js': `import { login } from '@/lib/session';\n${EDGE}export async function GET() { return login(); }\n` })).toBe('unknown');
    expect(await run('edge-cookies', { 'app/api/s/route.js': `import { serialize } from 'cookie';\n${EDGE}export async function GET() { return Response.json({}); }\n` })).toBe('unknown');
    expect(await run('edge-cookies', { 'app/api/s/route.js': `import { NextResponse } from 'next/server';\n${EDGE}export async function GET() { return NextResponse.json({}); }\n` })).toBe('not-exposed');
  });

  it('server-fetch-with-body: a helper outside app/, or a package that may fetch, leaves it unknown', async () => {
    const page = (head: string) => ({ 'app/page.jsx': `${head}\nexport default async function P() { return null; }\n` });
    const helper = "export const save = (x) => fetch('https://u.example.test', { method: 'POST', body: JSON.stringify(x) });\n";
    expect(await run('server-fetch-with-body', { ...page("import { save } from '@/lib/api';"), 'lib/api.js': helper })).toBe('unknown');
    expect(await run('server-fetch-with-body', { ...page("import { save } from '../lib/api';"), 'src/lib/api.ts': helper })).toBe('unknown');
    expect(await run('server-fetch-with-body', page("import { createClient } from '@supabase/supabase-js';"))).toBe('unknown');
    expect(await run('server-fetch-with-body', { ...page("import { db } from '@/lib/db';"), 'lib/db.js': "import { createClient } from '@supabase/supabase-js';\nexport const db = createClient();\n" })).toBe('unknown');
    // A client module, a test and a root config file are not server code of the app.
    expect(await run('server-fetch-with-body', { ...page(''), 'components/form.jsx': `'use client';\n${helper}`, 'lib/api.test.js': helper, 'tailwind.config.js': "module.exports = require('tailwindcss/defaultConfig');\n" })).toBe('not-exposed');
    expect(await run('server-fetch-with-body', page("import Link from 'next/link';\nimport { cache } from 'react';\nimport './globals.css';\nimport type { User } from 'acme-types';"))).toBe('not-exposed');
  });

  it('route-forwards-fetch: every way a handler returns a fetched response, and unknown when the response comes from elsewhere', async () => {
    const route = (text: string) => ({ 'app/api/p/route.js': text });
    expect(await run('route-forwards-fetch', route("export const GET = () => fetch('https://up.example.test');\n"))).toBe('exposed');
    expect(await run('route-forwards-fetch', route("export const GET = async (req) => await fetch(new URL(req.url).searchParams.get('u'));\n"))).toBe('exposed');
    expect(await run('route-forwards-fetch', route("export async function GET() { const upstream = await fetch('https://up.example.test');\n  return upstream\n}\n"))).toBe('exposed');
    expect(await run('route-forwards-fetch', route("export async function GET(req) { return req.headers.get('x') ? fetch('https://a.example.test') : new Response('no'); }\n"))).toBe('exposed');
    expect(await run('route-forwards-fetch', route("export { GET } from '@/lib/proxy';\n"))).toBe('unknown');
    expect(await run('route-forwards-fetch', route("import { proxy } from '@/lib/proxy';\nexport async function GET(req) { return proxy(req); }\n"))).toBe('unknown');
    expect(await run('route-forwards-fetch', route("import { handlers } from 'acme-auth';\nexport const { GET, POST } = handlers;\n"))).toBe('unknown');
    expect(await run('route-forwards-fetch', route("import { wrap } from '../../../lib/wrap';\nexport const GET = wrap(async () => new Response('ok'));\n"))).toBe('unknown');
    expect(await run('route-forwards-fetch', route("export async function GET() { const r = await fetch('https://up.example.test'); return relay(r); }\nfunction relay(x) { return x; }\n"))).toBe('unknown');
    // A response rebuilt from the upstream's data is not the upstream's response.
    expect(await run('route-forwards-fetch', route("import { NextResponse } from 'next/server';\nimport { db } from '@/lib/db';\nexport async function GET() { const r = await fetch('https://up.example.test'); const rows = await db.all(); return NextResponse.json({ up: await r.json(), rows }); }\n"))).toBe('not-exposed');
  });
});
