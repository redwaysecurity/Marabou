import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * Promise-based document picker: an awaited `const doc = await pick()` binding —
 * its `.uri` field is a user-selected file path and must reach the vulnerable
 * `_.template` call and confirm.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/rn-document-picker',
);

describe('RN document-picker taint (end-to-end with Jelly)', () => {
  it(
    'awaited pick() result field reaches lodash.template',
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
      expect((f!.taint?.sources ?? []).join(' ')).toMatch(/picked document|uri/);
    },
    120_000,
  );
});
