import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * Web file upload with a typed-array WRAP between the read and the sink —
 * `file.arrayBuffer().then(buf => parse(new Uint8Array(buf)))`.
 *
 * This is the corpus image-size shape (CVE-2025-71329). It is a step harder than
 * `web-file-arraybuffer`: Jelly materializes NO value-flow var for the callback
 * parameter when its ONLY use is the argument of a native constructor, so there is
 * nothing for a param-anchored bridge to carry. The `new Uint8Array(buf)`
 * expression DOES have a var (it flows to its consumer), so the file receiver is
 * bridged straight to that wrap.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/web-file-typedarray',
);

describe('web file-input typed-array wrap taint (end-to-end with Jelly)', () => {
  it(
    'file.arrayBuffer().then(buf => sink(new Uint8Array(buf))) reaches imageSize',
    async () => {
      const report = await runReachability({
        projectPath: fixture,
        specsPath: path.join(fixture, 'spec.yaml'),
        taint: true,
        platform: 'web',
      });
      const f = report.findings.find((x) => x.package === 'image-size');
      expect(f).toBeDefined();
      expect(['reachable', 'used-in-app']).toContain(f!.verdict);
      expect(f!.taint?.status).toBe('reaches');
      expect(f!.confirmed).toBe(true);
      expect((f!.taint?.sources ?? []).join(' ')).toMatch(/file/i);
    },
    120_000,
  );
});
