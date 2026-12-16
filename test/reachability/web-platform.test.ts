import { fileURLToPath } from 'node:url';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { detectPlatform } from '../../src/reachability/platform.js';
import { detectEntryPoints } from '../../src/reachability/entrypoints/detect.js';
import {
  detectWebFramework,
  enumerateNextRoutes,
  enumerateRemixRoutes,
  enumerateSvelteKitRoutes,
  enumerateNuxtRoutes,
} from '../../src/reachability/entrypoints/web-routes.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const webFixture = path.resolve(here, '../../fixtures/web-spa-vulnerable-app');
const nextFixture = path.resolve(here, '../../fixtures/web-next-vulnerable-app');
const remixFixture = path.resolve(here, '../../fixtures/web-remix-vulnerable-app');
const sveltekitFixture = path.resolve(here, '../../fixtures/web-sveltekit-vulnerable-app');
const nuxtFixture = path.resolve(here, '../../fixtures/web-nuxt-vulnerable-app');
const rnFixture = path.resolve(here, '../../fixtures/rn-vulnerable-app');

/** Temp projects written by the framework-detection tests. */
const tmpRoots: string[] = [];
afterAll(async () => {
  for (const r of tmpRoots) await fs.rm(r, { recursive: true, force: true });
});

describe('platform auto-detection', () => {
  it('detects web from react-dom (no react-native)', async () => {
    expect(await detectPlatform(webFixture)).toBe('web');
  });

  it('detects react-native — and it takes precedence over web signals', async () => {
    expect(await detectPlatform(rnFixture)).toBe('react-native');
  });

  it('detects a standalone Node server framework (express/koa/fastify) as web', async () => {
    const { promises: fs } = await import('node:fs');
    const os = await import('node:os');
    for (const dep of ['express', 'koa', 'fastify', '@hapi/hapi']) {
      const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-plat-'));
      await fs.writeFile(
        path.join(dir, 'package.json'),
        JSON.stringify({ dependencies: { [dep]: '1.0.0' } }),
        'utf8',
      );
      expect(await detectPlatform(dir)).toBe('web');
      await fs.rm(dir, { recursive: true, force: true });
    }
  });
});

describe('web entry-point detection', () => {
  it('finds the createRoot() mount file for platform web', async () => {
    const entries = await detectEntryPoints(webFixture, { platform: 'web' });
    expect(entries.map((e) => path.basename(e))).toContain('main.tsx');
  });

  it('the RN detector does NOT treat a createRoot file as an entry', async () => {
    // No AppRegistry registration and no root index.js/App.tsx → RN detection
    // finds nothing (throws), so the web mount file is never picked up as RN.
    const entries = await detectEntryPoints(webFixture, { platform: 'react-native' }).catch(() => []);
    expect(entries.map((e) => path.basename(e))).not.toContain('main.tsx');
  });
});

describe('Next.js route discovery', () => {
  it('detects the next framework (SPA is not next)', async () => {
    expect(await detectWebFramework(nextFixture)).toBe('next');
    expect(await detectWebFramework(webFixture)).toBe('spa');
  });

  it('enumerates pages/ and app/ route files as entries', async () => {
    const routes = (await enumerateNextRoutes(nextFixture)).map((r) => path.relative(nextFixture, r));
    expect(routes).toContain(path.join('pages', 'api', 'render.ts'));
    expect(routes).toContain(path.join('app', 'api', 'echo', 'route.ts'));
  });

  it('detectEntryPoints roots at the route files for a next web app', async () => {
    const entries = (await detectEntryPoints(nextFixture, { platform: 'web' })).map((e) =>
      path.basename(e),
    );
    expect(entries).toEqual(expect.arrayContaining(['render.ts', 'route.ts']));
  });
});

describe('Next.js root files that run without being imported', () => {
  // Next resolves these by NAME at the project root or in src/: the request
  // interceptor (middleware, renamed proxy in Next 16) and the startup hook.
  for (const name of ['proxy.ts', 'middleware.mjs', 'middleware.tsx', 'src/proxy.js', 'instrumentation.ts', 'src/instrumentation.ts', 'instrumentation-client.ts']) {
    it(`${name} is an entry`, async () => {
      const dir = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-nextroot-')));
      tmpRoots.push(dir);
      await fs.mkdir(path.join(dir, 'app'), { recursive: true });
      await fs.mkdir(path.join(dir, 'src'), { recursive: true });
      await fs.writeFile(path.join(dir, 'app', 'page.tsx'), 'export default function P() { return null; }\n');
      await fs.writeFile(path.join(dir, name), 'export function proxy() {}\n');
      const routes = (await enumerateNextRoutes(dir)).map((r) => path.relative(dir, r));
      expect(routes).toContain(path.normalize(name));
    });
  }
});

describe('Remix route discovery', () => {
  it('detects the remix framework', async () => {
    expect(await detectWebFramework(remixFixture)).toBe('remix');
  });

  it('detects React Router v7 in FRAMEWORK mode as file-system routing', async () => {
    // RR7 is the direct successor of Remix and ships the same `app/` routing,
    // but declares none of the @remix-run packages. Measured on a real app:
    // it fell through to the SPA fallback and resolved a 2-file closure instead
    // of 511 files, hiding the entire application from the analysis.
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-rr7-'));
    tmpRoots.push(dir);
    await fs.writeFile(
      path.join(dir, 'package.json'),
      JSON.stringify({ dependencies: { 'react-router': '^7.12.0', '@react-router/node': '^7.1.0' } }),
    );
    expect(await detectWebFramework(dir)).toBe('remix');
  });

  it('detects framework mode from react-router.config.ts alone', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-rr7-'));
    tmpRoots.push(dir);
    await fs.writeFile(path.join(dir, 'package.json'), JSON.stringify({ dependencies: {} }));
    await fs.writeFile(path.join(dir, 'react-router.config.ts'), 'export default {};');
    expect(await detectWebFramework(dir)).toBe('remix');
  });

  it('does NOT treat plain react-router-dom (SPA routing) as file-system routing', async () => {
    // The other half of the rule. `react-router-dom` is the routing LIBRARY used
    // inside ordinary SPAs; rooting such an app at every file under `app/` would
    // describe a completely different application shape.
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-rr6-'));
    tmpRoots.push(dir);
    await fs.writeFile(
      path.join(dir, 'package.json'),
      JSON.stringify({ dependencies: { 'react-router-dom': '^6.20.0', 'react-dom': '^18.2.0' } }),
    );
    expect(await detectWebFramework(dir)).toBe('spa');
  });

  it('enumerates app/routes files as entries', async () => {
    const routes = (await enumerateRemixRoutes(remixFixture)).map((r) =>
      path.relative(remixFixture, r),
    );
    expect(routes).toContain(path.join('app', 'routes', 'search.tsx'));
  });

  it('detectEntryPoints roots at the Remix route files', async () => {
    const entries = (await detectEntryPoints(remixFixture, { platform: 'web' })).map((e) =>
      path.basename(e),
    );
    expect(entries).toContain('search.tsx');
  });
});

describe('SvelteKit / Nuxt route discovery', () => {
  it('auto-detects SvelteKit and Nuxt as web platforms', async () => {
    expect(await detectPlatform(sveltekitFixture)).toBe('web');
    expect(await detectPlatform(nuxtFixture)).toBe('web');
  });

  it('detects the frameworks', async () => {
    expect(await detectWebFramework(sveltekitFixture)).toBe('sveltekit');
    expect(await detectWebFramework(nuxtFixture)).toBe('nuxt');
  });

  it('enumerates SvelteKit src/routes .ts and Nuxt server/ .ts as entries', async () => {
    const sk = (await enumerateSvelteKitRoutes(sveltekitFixture)).map((r) => path.relative(sveltekitFixture, r));
    expect(sk).toContain(path.join('src', 'routes', 'search', '+server.ts'));
    const nx = (await enumerateNuxtRoutes(nuxtFixture)).map((r) => path.relative(nuxtFixture, r));
    expect(nx).toContain(path.join('server', 'api', 'render.ts'));
  });

  it('detectEntryPoints roots at the server route files', async () => {
    const sk = (await detectEntryPoints(sveltekitFixture, { platform: 'web' })).map((e) => path.basename(e));
    expect(sk).toContain('+server.ts');
    const nx = (await detectEntryPoints(nuxtFixture, { platform: 'web' })).map((e) => path.basename(e));
    expect(nx).toContain('render.ts');
  });
});
