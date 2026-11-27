import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * The per-package server path scopes each analysis to a single package via
 * `includePackages`. That is a REDUCED analysis, so Jelly's own "no path" can
 * never emit `not-reachable` (it collapses to `unknown`). Only the two static
 * proofs can: the load-closure proof (a package the app CANNOT load — not the
 * case here, the fixture app genuinely USES lodash) and the API-absence proof
 * (a loaded package whose vulnerable member is spelled nowhere outside the
 * package). So every `not-reachable` this scope yields must carry an
 * `apiAbsenceProof`, and the findings Jelly DID match stay as they are. This
 * locks that with the real Jelly on the hermetic fixture — exactly what
 * `analyze-one-package.ts` does per package.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/rn-vulnerable-app',
);
const specs = path.join(fixture, 'specs.yaml');

describe('per-package scope (include-packages): not-reachable only by static proof', () => {
  it(
    'runs scoped to a single package with a reduced analysis',
    async () => {
      const report = await runReachability({
        projectPath: fixture,
        specsPath: specs,
        includePackages: ['lodash'],
      });

      expect(report.scopeMode).toBe('include-packages');
      expect(report.analysisReduced).toBe(true);
      expect(report.includedPackages).toEqual(['lodash']);
      // lodash is loaded by the app, so the load-closure proof does NOT apply and
      // reduced Jelly analysis cannot PROVE unreachability. The only
      // not-reachable left is the API-absence proof: `cloneDeep` is spelled
      // nowhere in the fixture outside lodash itself.
      const byId = Object.fromEntries(report.findings.map((f) => [f.advisoryId, f]));
      expect(byId['GHSA-35jh-r3h4-6jhm']!.verdict).toBe('reachable');
      expect(byId['GHSA-p6mc-m468-83gw']!.verdict).toBe('used-in-app');
      expect(byId['MARABOU-DEMO-CLONEDEEP']!.verdict).toBe('not-reachable');
      expect(byId['MARABOU-DEMO-CLONEDEEP']!.apiAbsenceProof?.names).toEqual(['cloneDeep']);
      expect(report.summary['not-reachable']).toBe(1);
      for (const f of report.findings) {
        if (f.verdict === 'not-reachable') expect(f.apiAbsenceProof).toBeDefined();
      }
    },
    120_000,
  );
});
