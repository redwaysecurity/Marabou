import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * RN callback payload sources: a deep link (`e.url`) and an FCM push (`m.data`)
 * are properties of the callback param; both must reach the vulnerable
 * `_.template` and confirm.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/rn-deep-link-push',
);

describe('RN deep-link + push callback taint (end-to-end with Jelly)', () => {
  it(
    'deep-link e.url and push m.data reach lodash.template',
    async () => {
      const report = await runReachability({
        projectPath: fixture,
        specsPath: path.join(fixture, 'spec.yaml'),
        taint: true,
        platform: 'react-native',
      });
      const f = report.findings.find((x) => x.package === 'lodash');
      expect(f).toBeDefined();
      expect(['reachable', 'used-in-app']).toContain(f!.verdict);
      expect(f!.taint?.status).toBe('reaches');
      expect(f!.confirmed).toBe(true);
      const src = (f!.taint?.sources ?? []).join(' ');
      expect(src).toMatch(/e\.url|url event/);
      expect(src).toMatch(/m\.data|onMessage/);
    },
    120_000,
  );
});
