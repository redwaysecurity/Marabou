import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * End-to-end Stage 2 + taint for SvelteKit and Nuxt (the REAL Jelly on the
 * hermetic fixtures). Proves server-route discovery + the server request taxonomy
 * for both: a SvelteKit endpoint's `url`/`cookies` and a Nuxt/h3
 * `getQuery`/`readBody` reach a vulnerable `lodash.template` call. `.svelte`/`.vue`
 * SFC components are NOT analyzed (Jelly limitation) — the server side is.
 */
const here = path.dirname(fileURLToPath(import.meta.url));

function fixture(name: string): { projectPath: string; specsPath: string } {
  const projectPath = path.resolve(here, `../../fixtures/${name}`);
  return { projectPath, specsPath: path.join(projectPath, 'specs.yaml') };
}

describe('SvelteKit / Nuxt reachability + taint (end-to-end with Jelly)', () => {
  it(
    'SvelteKit endpoint: url/cookies reach lodash.template (server)',
    async () => {
      const { projectPath, specsPath } = fixture('web-sveltekit-vulnerable-app');
      const report = await runReachability({ projectPath, specsPath, taint: true });
      expect(report.entryPoints.map((e) => path.basename(e))).toContain('+server.ts');
      const f = report.findings.find((x) => x.advisoryId === 'GHSA-35jh-r3h4-6jhm');
      expect(f?.taint?.status).toBe('reaches');
      expect(f?.confirmed).toBe(true);
      expect(f?.taint?.sinks?.some((s) => s.runtime === 'server')).toBe(true);
    },
    120_000,
  );

  it(
    'Nuxt server route: getQuery/readBody reach lodash.template (server)',
    async () => {
      const { projectPath, specsPath } = fixture('web-nuxt-vulnerable-app');
      const report = await runReachability({ projectPath, specsPath, taint: true });
      expect(report.entryPoints.map((e) => path.basename(e))).toContain('render.ts');
      const f = report.findings.find((x) => x.advisoryId === 'GHSA-35jh-r3h4-6jhm');
      expect(f?.taint?.status).toBe('reaches');
      expect(f?.confirmed).toBe(true);
      expect(f?.taint?.sources.some((s) => /getQuery|readBody/.test(s))).toBe(true);
    },
    120_000,
  );
});
