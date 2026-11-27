import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * End-to-end Stage 2 + taint for a WEB app: the REAL Jelly on the hermetic web
 * SPA fixture. Proves the web platform is auto-detected, the `createRoot` entry
 * is found, and browser user input (URL query / DOM input) reaches the vulnerable
 * `lodash.template` call — confirmed-exploitable. App-only default mode, so no
 * node_modules is needed.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/web-spa-vulnerable-app',
);
const specs = path.join(fixture, 'specs.yaml');

describe('web app reachability + taint (end-to-end with Jelly)', () => {
  it(
    'auto-detects web, finds the createRoot entry, and browser input reaches lodash.template',
    async () => {
      const report = await runReachability({ projectPath: fixture, specsPath: specs, taint: true });

      // Web entry detected via createRoot() (not an RN AppRegistry registration).
      expect(report.entryPoints.map((e) => path.basename(e))).toEqual(['main.tsx']);

      const f = report.findings.find((x) => x.advisoryId === 'GHSA-35jh-r3h4-6jhm');
      expect(f).toBeDefined();
      // The vulnerable call ships and runs (reachable, or framework-mediated used-in-app).
      expect(['reachable', 'used-in-app']).toContain(f!.verdict);
      // Browser user input reaches the sink argument → confirmed-exploitable.
      expect(f!.taint?.status).toBe('reaches');
      expect(f!.taint?.sources).toContain('location.search');
      expect(f!.confirmed).toBe(true);
    },
    120_000,
  );
});
