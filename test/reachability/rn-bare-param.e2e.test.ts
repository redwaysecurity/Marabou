import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * Bare RN handler param → sink: `onChangeText={(text) => _.template(text)}`. The
 * param carries the typed string directly (no event property), and Jelly gives an
 * uncalled arrow's param no value-flow var — so the source is anchored on the
 * RESULT of the call that takes the param directly, and the flow must confirm.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/rn-bare-param',
);

describe('bare RN handler param taint (end-to-end with Jelly)', () => {
  it(
    'a direct onChangeText param reaches lodash.template',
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
    },
    120_000,
  );
});
