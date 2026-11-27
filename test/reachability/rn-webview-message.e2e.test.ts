import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * WebView bridge: the untrusted payload from the embedded web content arrives as
 * `event.nativeEvent.data` (a property of the handler's event param — the bare
 * param of an uncalled JSX handler does not materialize). It must reach the
 * vulnerable `_.template` call and confirm.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/rn-webview-message',
);

describe('WebView onMessage payload taint (end-to-end with Jelly)', () => {
  it(
    'event.nativeEvent.data reaches lodash.template',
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
      // The source is the WebView payload path, not the bare event param.
      expect((f!.taint?.sources ?? []).join(' ')).toMatch(/nativeEvent\.data/);
    },
    120_000,
  );
});
