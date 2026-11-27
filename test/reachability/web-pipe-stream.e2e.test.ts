import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * Streamed request body → sink: `req.pipe(tar.x({cwd}))`. The untrusted request
 * stream reaches the vulnerable extractor via `.pipe()`, not as a call argument,
 * so Jelly leaves no value-flow var into any argument. The fix recognizes the
 * request stream as a source and adds the piped-into call's RESULT var as a sink
 * candidate (source == sink → reaches), covering the idiomatic streamed extraction
 * an earlier version could only report as `reachable`/`no-path`.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/web-pipe-stream',
);

describe('streamed request body → sink (req.pipe) taint (end-to-end with Jelly)', () => {
  it(
    'a request stream piped into tar.x is confirmed exploitable',
    async () => {
      const report = await runReachability({
        projectPath: fixture,
        specsPath: path.join(fixture, 'spec.yaml'),
        taint: true,
        platform: 'web',
      });
      const f = report.findings.find((x) => x.package === 'tar');
      expect(f).toBeDefined();
      // The vulnerable call is reachable AND user input reaches it via the pipe.
      expect(f!.verdict === 'reachable' || f!.verdict === 'used-in-app').toBe(true);
      expect(f!.taint?.status).toBe('reaches');
      expect(f!.confirmed).toBe(true);
      // The request stream is the recognized source (not merely the network default).
      expect(f!.taint?.sources?.some((s) => /request stream/.test(s))).toBe(true);
    },
    120_000,
  );
});
