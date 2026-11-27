import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * Generic, sound auto sink-alias: an app wrapper with DETACHED lowercase methods
 * returned from a factory (`Client(base).get(url)` / `const c = Client(base);
 * c.post(url)`) forwards user input to axios. The spec carries NO manual
 * `sinkAliases`, so a confirmation can only come from auto-detection. Sound: the
 * receiver must PROVABLY route through the wrapper (an unrelated `.get` is not a
 * sink), verified in unit-level fixtures separately.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/auto-sink-alias',
);
const specs = path.join(fixture, 'spec.yaml');

describe('auto sink-alias taint (end-to-end with Jelly)', () => {
  it(
    'user input reaches axios through an auto-detected app wrapper (no manual sinkAlias)',
    async () => {
      const report = await runReachability({
        projectPath: fixture,
        specsPath: specs,
        taint: true,
        platform: 'react-native',
      });
      const f = report.findings.find((x) => x.package === 'axios');
      expect(f).toBeDefined();
      expect(['reachable', 'used-in-app']).toContain(f!.verdict);
      expect(f!.taint?.status).toBe('reaches');
      expect(f!.confirmed).toBe(true);
      // The confirmation came through the auto-wrapper path (not an apiPattern match).
      const labels = (f!.taint?.sinks ?? []).map((s) => s.label).join(' | ');
      expect(labels).toMatch(/auto-wrapper/);
    },
    120_000,
  );
});
