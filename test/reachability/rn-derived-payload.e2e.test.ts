import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * v3 derived-binding pass: a DEEP chain off an RN callback payload — `const url =
 * data.url` (data = JSON.parse(e.nativeEvent.data)) and `const cmd = m.data.command`
 * — must reach the vulnerable `_.template` and confirm.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/rn-derived-payload',
);

describe('RN derived-payload taint (end-to-end with Jelly)', () => {
  it(
    'a deep chain off a WebView/push payload reaches lodash.template',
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
      expect((f!.taint?.sources ?? []).join(' ')).toMatch(/derived/);
    },
    120_000,
  );
});
