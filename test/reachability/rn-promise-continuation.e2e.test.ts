import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * Promise continuation → sink: `Promise.resolve(source).then(renderTemplate)`,
 * with the sink in ANOTHER file.
 *
 * Jelly fulfils a promise with a non-promise value token-wise
 * (`addTokenConstraint`), so no subset edge records `source → the promise` and a
 * walk over the value-flow edges stops at `source`. The engine's promise bridge
 * restores that edge; the outgoing half (fulfilled values → the `.then`
 * callback's parameter) is already Jelly's, which is why one edge is enough to
 * reconnect a chain that crosses a file boundary.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/rn-promise-continuation',
);

describe('promise-continuation taint (end-to-end with Jelly)', () => {
  it(
    'user input survives Promise.resolve(...).then(sink) into another module',
    async () => {
      const report = await runReachability({
        projectPath: fixture,
        specsPath: path.join(fixture, 'spec.yaml'),
        taint: true,
        platform: 'react-native',
      });
      const f = report.findings.find((x) => x.package === 'lodash');
      expect(f).toBeDefined();
      expect(f!.taint?.status).toBe('reaches');
      expect(f!.confirmed).toBe(true);

      // Pin that the PROMISE bridge is what carried it — otherwise this test
      // would still pass if some unrelated route happened to connect the two,
      // and the regression it guards would go unnoticed.
      const sink = f!.taint!.sinks!.find((s) => s.file.endsWith('renderer.ts'));
      expect(sink).toBeDefined();
      expect(sink!.path.some((n) => n.bridge === 'promise')).toBe(true);
    },
    120_000,
  );
});
