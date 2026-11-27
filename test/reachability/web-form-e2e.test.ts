import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * End-to-end taint for react-hook-form user input (the dominant input pattern in
 * real admin apps). The form data delivered by `handleSubmit(cb)` — both a NAMED
 * handler reading `data.<field>` and an INLINE handler destructuring it — must
 * reach the vulnerable `lodash.template` call and confirm.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/web-form-vulnerable-app',
);
const specs = path.join(fixture, 'specs.yaml');

describe('react-hook-form taint (end-to-end with Jelly)', () => {
  it(
    'form data from handleSubmit (named + inline) reaches lodash.template',
    async () => {
      const report = await runReachability({ projectPath: fixture, specsPath: specs, taint: true });

      const f = report.findings.find((x) => x.advisoryId === 'GHSA-35jh-r3h4-6jhm');
      expect(f).toBeDefined();
      expect(['reachable', 'used-in-app']).toContain(f!.verdict);
      // Form-submitted user input reaches the sink argument → confirmed.
      expect(f!.taint?.status).toBe('reaches');
      expect(f!.confirmed).toBe(true);
      // A form-derived source was the origin (not just a generic DOM input).
      expect(f!.taint?.sources.some((s) => /tpl|name/.test(s))).toBe(true);
    },
    120_000,
  );
});
