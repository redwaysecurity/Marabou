import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * End-to-end DOM-XSS (the REAL Jelly on the hermetic fixture). The built-in
 * DOM-XSS check is spec-less: it runs on web apps with taint on, even with NO
 * vulnerable dependency, and reports a synthetic finding when user input reaches a
 * DOM sink (innerHTML / dangerouslySetInnerHTML / eval / document.write).
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/web-domxss-vulnerable-app',
);

describe('DOM-XSS built-in check (end-to-end with Jelly)', () => {
  it(
    'reports DOM-XSS when URL input reaches innerHTML / dangerouslySetInnerHTML',
    async () => {
      // No SCA specs — the DOM-XSS check still runs for a web app.
      const report = await runReachability({ projectPath: fixture, specs: [], taint: true });

      const f = report.findings.find((x) => x.advisoryId === 'MARABOU-DOM-XSS');
      expect(f).toBeDefined();
      expect(f!.verdict).toBe('used-in-app');
      expect(f!.confirmed).toBe(true);
      expect(f!.taint?.status).toBe('reaches');
      expect(f!.taint?.sinks?.some((s) => /innerHTML/.test(s.label))).toBe(true);
      expect(f!.taint?.sinks?.some((s) => s.label === 'dangerouslySetInnerHTML')).toBe(true);
      expect(report.confirmedCount).toBeGreaterThan(0);
    },
    120_000,
  );
});
