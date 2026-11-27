import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * User input crossing a spec'd library's OWN transform on the way to its sink —
 * `const der = forge.util.decode64(userInput); forge.asn1.fromDer(der)`.
 *
 * Jelly does not model `forge.util.decode64` as taint-transparent, so `der` looks
 * clean and the vulnerable `fromDer`/`validate` call is not confirmed. The
 * transform-inside-a-vulnerable-library bridge carries the argument's taint to the
 * call result, RESTRICTED to packages that carry a spec in this run — so it only
 * fires for a known-vulnerable library, never for an arbitrary call.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/web-library-transform',
);

describe('library-transform taint (end-to-end with Jelly)', () => {
  it(
    'user input through forge.util.decode64 reaches forge.asn1.fromDer',
    async () => {
      const report = await runReachability({
        projectPath: fixture,
        specsPath: path.join(fixture, 'spec.yaml'),
        taint: true,
        platform: 'web',
      });
      const f = report.findings.find((x) => x.package === 'node-forge');
      expect(f).toBeDefined();
      expect(['reachable', 'used-in-app']).toContain(f!.verdict);
      expect(f!.taint?.status).toBe('reaches');
      expect(f!.confirmed).toBe(true);
    },
    120_000,
  );
});
