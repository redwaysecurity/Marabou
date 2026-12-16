import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { detectProjectFeatures, featureGatedOut } from '../../src/reachability/analysis/project-features.js';

describe('detectProjectFeatures', () => {
  let dir: string;
  beforeEach(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-pf-'));
  });
  afterEach(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  const write = async (rel: string, body: string) => {
    const p = path.join(dir, rel);
    await fs.mkdir(path.dirname(p), { recursive: true });
    await fs.writeFile(p, body);
  };

  it('detects middleware.ts, app/ dir, use-server and getServerSideProps', async () => {
    await write('middleware.ts', 'export function middleware() {}');
    await write('src/app/page.tsx', 'export default function P() {}');
    await write('src/actions.ts', "'use server'\nexport async function a(fd) {}");
    const pf = await detectProjectFeatures(dir);
    expect(pf.scanned).toBe(true);
    expect([...pf.features].sort()).toEqual(['app-router', 'middleware', 'server-actions']);
    expect(featureGatedOut('ssr', pf)).toBe(true); // no getServerSideProps → gated
    expect(featureGatedOut('middleware', pf)).toBe(false);
    expect(featureGatedOut('server-actions', pf)).toBe(false);
  });

  for (const name of ['proxy.ts', 'middleware.mjs', 'middleware.tsx', 'src/proxy.js', 'middleware.page.ts']) {
    it(`${name} is the middleware feature (a requiresFeature: middleware advisory stays applicable)`, async () => {
      await write(name, 'export function proxy() {}');
      const pf = await detectProjectFeatures(dir);
      expect(featureGatedOut('middleware', pf)).toBe(false);
    });
  }

  it('instrumentation.ts is not middleware', async () => {
    await write('instrumentation.ts', 'export function register() {}');
    expect(featureGatedOut('middleware', await detectProjectFeatures(dir))).toBe(true);
  });

  it('a pages-router app with getServerSideProps has ssr but not middleware', async () => {
    await write('pages/index.tsx', 'export async function getServerSideProps(){return {props:{}}}\nexport default function P(){}');
    const pf = await detectProjectFeatures(dir);
    expect(pf.features.has('ssr')).toBe(true);
    expect(pf.features.has('middleware')).toBe(false);
    expect(featureGatedOut('middleware', pf)).toBe(true); // confidently absent → gated
    expect(featureGatedOut('ssr', pf)).toBe(false);
  });

  it('gates every feature for a project that uses none', async () => {
    await write('src/util.ts', 'export const x = 1;');
    const pf = await detectProjectFeatures(dir);
    expect(pf.scanned).toBe(true);
    expect(pf.features.size).toBe(0);
    for (const f of ['middleware', 'server-actions', 'ssr', 'app-router'] as const) {
      expect(featureGatedOut(f, pf)).toBe(true);
    }
  });

  it('never gates when a spec has no requiresFeature', async () => {
    const pf = await detectProjectFeatures(dir);
    expect(featureGatedOut(undefined, pf)).toBe(false);
  });

  it('scans the provided appFiles closure when given', async () => {
    await write('deep/nested/action.ts', "'use server'\nexport function a() {}");
    const pf = await detectProjectFeatures(dir, [path.join(dir, 'deep/nested/action.ts')]);
    expect(pf.features.has('server-actions')).toBe(true);
  });
});
