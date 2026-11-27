import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability, type ReachabilityFindingFull } from '../../src/reachability/index.js';

/**
 * End-to-end Stage 2 test: runs the REAL Jelly (a devDependency) against the
 * hermetic RN-like fixture (which vendors tiny lodash/react-native stand-ins in
 * node_modules, so no install/network is needed). Validates the three verdicts.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/rn-vulnerable-app',
);
const specs = path.join(fixture, 'specs.yaml');

function byAdvisory(findings: ReachabilityFindingFull[], id: string): ReachabilityFindingFull {
  const f = findings.find((x) => x.advisoryId === id);
  if (!f) throw new Error(`finding ${id} not found`);
  return f;
}

describe('Stage 2 reachability (end-to-end with Jelly, --full-mode)', () => {
  it(
    'classifies template=reachable, merge=used-in-app, cloneDeep=unknown',
    async () => {
      // Full mode analyzes the fixture's stand-in dependencies (node_modules present).
      const report = await runReachability({ projectPath: fixture, specsPath: specs, fullMode: true });

      expect(report.scopeMode).toBe('full');
      expect(report.applicableSpecCount).toBe(3);
      expect(report.entryPoints.map((e) => path.basename(e))).toEqual(['index.js']);

      // Reachable: lodash.template is used by renderGreeting, called at startup.
      const template = byAdvisory(report.findings, 'GHSA-35jh-r3h4-6jhm');
      expect(template.verdict).toBe('reachable');
      expect(template.evidencePath?.some((fi) => fi.file.includes('greeting'))).toBe(true);
      // targets = the app functions that USE the vulnerable API (the call sites).
      expect(template.targets.some((t) => t.file.includes('greeting'))).toBe(true);

      // Used-in-app: lodash.merge is called in the app's own source (unusedDangerous)
      // but no path from the entry is traced -> app usage, not a proven path.
      const merge = byAdvisory(report.findings, 'GHSA-p6mc-m468-83gw');
      expect(merge.verdict).toBe('used-in-app');
      expect(merge.evidencePath?.[0]?.file).toMatch(/unused|app/);

      // Unknown: package is loaded but cloneDeep is never used -> not "safe".
      const cloneDeep = byAdvisory(report.findings, 'MARABOU-DEMO-CLONEDEEP');
      expect(cloneDeep.verdict).toBe('unknown');

      expect(report.summary).toEqual({
        reachable: 1,
        'used-in-app': 1,
        unknown: 1,
        'not-reachable': 0,
      });
    },
    120_000,
  );
});
