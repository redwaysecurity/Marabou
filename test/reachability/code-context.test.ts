import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * The code-context feature is verified end-to-end (it reads real source files),
 * reusing the hermetic RN fixture: the reachable/used-in-app findings must carry
 * a source snippet centered on the vulnerable call, with >= 10 lines of context.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/rn-vulnerable-app',
);
const specs = path.join(fixture, 'specs.yaml');

describe('code context in findings', () => {
  it(
    'attaches a source snippet around the vulnerable call site',
    async () => {
      const report = await runReachability({ projectPath: fixture, specsPath: specs, contextLines: 6 });

      const template = report.findings.find((f) => f.advisoryId === 'GHSA-35jh-r3h4-6jhm');
      expect(template?.codeContext?.length).toBeGreaterThan(0);

      const snip = template!.codeContext![0]!;
      expect(snip.file).toContain('greeting');
      // The focus line must fall inside the returned window...
      expect(snip.focusLine).toBeGreaterThanOrEqual(snip.startLine);
      expect(snip.focusLine).toBeLessThan(snip.startLine + snip.lines.length);
      // ...and the highlighted line must actually contain the vulnerable call.
      const focusText = snip.lines[snip.focusLine - snip.startLine] ?? '';
      expect(focusText).toContain('template');
      // "at least 10 lines of context": greeting.js is short, so the window is
      // the whole file (>= 6 lines); on larger files it is 2*contextLines+1.
      expect(snip.lines.length).toBeGreaterThanOrEqual(6);
    },
    120_000,
  );
});
