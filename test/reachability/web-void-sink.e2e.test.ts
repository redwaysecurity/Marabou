import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * Void/side-effect sink call: `_.set(obj, userPath, value);` (result DISCARDED) is
 * the canonical lodash prototype-pollution shape. Jelly makes no value-flow var for
 * a call whose result is unused, so `findCallExprAt` returns nothing and the sink
 * was skipped entirely — a genuinely-reached vulnerable call never confirmed. The
 * fix recovers the call by re-parsing the source and resolving its argument vars by
 * name; the same class also covers callback parsers (`parseString(xml, cb)`).
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/web-void-sink',
);

describe('void side-effect sink (result discarded) taint (end-to-end with Jelly)', () => {
  it(
    'a cross-file void _.set with a user-controlled path is confirmed',
    async () => {
      const report = await runReachability({
        projectPath: fixture,
        specsPath: path.join(fixture, 'spec.yaml'),
        taint: true,
        platform: 'web',
      });
      const f = report.findings.find((x) => x.package === 'lodash');
      expect(f).toBeDefined();
      expect(f!.verdict === 'reachable' || f!.verdict === 'used-in-app').toBe(true);
      expect(f!.taint?.status).toBe('reaches');
      expect(f!.confirmed).toBe(true);
    },
    120_000,
  );
});
