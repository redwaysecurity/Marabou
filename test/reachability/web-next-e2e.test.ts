import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * End-to-end Stage 2 + taint for a Next.js app: the REAL Jelly on the hermetic
 * Next fixture. Proves file-system route discovery (every pages/app route is an
 * entry) and the SERVER request taxonomy — an HTTP request (`req.query`,
 * `request.text()`) reaches a vulnerable `lodash.template` call. App-only default
 * mode, so no node_modules is needed.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/web-next-vulnerable-app',
);
const specs = path.join(fixture, 'specs.yaml');

describe('Next.js reachability + taint (end-to-end with Jelly)', () => {
  it(
    'discovers route entries and HTTP request input reaches lodash.template',
    async () => {
      const report = await runReachability({ projectPath: fixture, specsPath: specs, taint: true });

      // File-system routing: both the pages API and the app route are entries.
      const entries = report.entryPoints.map((e) => path.basename(e));
      expect(entries).toEqual(expect.arrayContaining(['render.ts', 'route.ts']));

      const f = report.findings.find((x) => x.advisoryId === 'GHSA-35jh-r3h4-6jhm');
      expect(f).toBeDefined();
      expect(['reachable', 'used-in-app']).toContain(f!.verdict);
      // The HTTP request reaches the sink → confirmed-exploitable.
      expect(f!.taint?.status).toBe('reaches');
      expect(f!.confirmed).toBe(true);
      // A server request source is credited — either the raw request base
      // (`req.query` / `request.text()`, as the Jelly backend surfaces it) OR the
      // request-derived binding (`request-derived 'tpl'`, as the in-house backend
      // surfaces it). Both name the same HTTP-request-driven input; assert
      // backend-agnostically.
      expect(
        f!.taint?.sources.some((s) => /req\.query|request\.text|request-derived/.test(s)),
      ).toBe(true);
      // The sink is labeled as server-runtime code.
      expect(f!.taint?.sinks?.some((s) => s.runtime === 'server')).toBe(true);
      // BOTH server routes reach: the app-router body read (route.ts) AND the
      // pages/api `const tpl = req.query.tpl` handler (render.ts) — the latter is
      // a default-export handler whose request-derived binding + server-runtime
      // classification only resolve after the A1/A2 request-source work.
      const sinkFiles = (f!.taint?.sinks ?? []).map((s) => path.basename(s.file));
      expect(sinkFiles).toEqual(expect.arrayContaining(['render.ts', 'route.ts']));
    },
    120_000,
  );
});
