import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * End-to-end Stage 2 + taint for a Remix app: the REAL Jelly on the hermetic
 * Remix fixture. Proves route discovery (`app/routes/**`), the server request
 * taxonomy, AND the `new URL(request.url).searchParams.get()` bridge — a loader's
 * request (URL query / form body) reaches a vulnerable `lodash.template` call.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/web-remix-vulnerable-app',
);
const specs = path.join(fixture, 'specs.yaml');

describe('Remix reachability + taint (end-to-end with Jelly)', () => {
  it(
    'discovers routes and a loader/action request reaches lodash.template',
    async () => {
      const report = await runReachability({ projectPath: fixture, specsPath: specs, taint: true });

      expect(report.entryPoints.map((e) => path.basename(e))).toContain('search.tsx');

      const f = report.findings.find((x) => x.advisoryId === 'GHSA-35jh-r3h4-6jhm');
      expect(f).toBeDefined();
      expect(['reachable', 'used-in-app']).toContain(f!.verdict);
      expect(f!.taint?.status).toBe('reaches');
      expect(f!.confirmed).toBe(true);
      // The URL-parsing bridge means the query flows through; the form body too.
      expect(f!.taint?.sources.some((s) => /request\.url|formData|params/.test(s))).toBe(true);
    },
    120_000,
  );
});
