import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * Next.js App Router ROUTE HANDLER taint — server-side app code is in scope.
 *
 * `app/api/parse/route.ts` exports `POST(request)`; the request body
 * (`await request.text()`) is attacker-controlled and flows into js-yaml's
 * `load()` (prototype-pollution sink, CVE-2025-64718). Pins that (a) route
 * handlers under `app/` are detected as entries and (b) the request-body source
 * reaches the sink on the server side.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/web-next-route',
);

describe('Next route-handler taint (end-to-end with Jelly)', () => {
  it(
    'await request.text() in a POST route handler reaches yaml.load',
    async () => {
      const report = await runReachability({
        projectPath: fixture,
        specsPath: path.join(fixture, 'spec.yaml'),
        taint: true,
        platform: 'web',
      });
      const f = report.findings.find((x) => x.package === 'js-yaml');
      expect(f).toBeDefined();
      expect(['reachable', 'used-in-app']).toContain(f!.verdict);
      expect(f!.taint?.status).toBe('reaches');
      expect(f!.confirmed).toBe(true);
    },
    120_000,
  );
});
