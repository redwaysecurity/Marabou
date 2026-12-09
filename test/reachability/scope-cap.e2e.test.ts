import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

const fixture = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures/taint-transitive');

/**
 * A capped scope is a REDUCED analysis, and the report says so on both surfaces:
 * `scope` carries size/cap/dropped, `reducedReason` is `caller-closure-capped`,
 * and a `no path` that would have been `not-reachable` reads `unknown` with the
 * cap named in its reason. Here lodash's only caller (wrapper-lib) is what the
 * app actually calls through, so analysing lodash alone cannot see the call.
 */
describe('scope cap inside runReachability (end-to-end with Jelly)', () => {
  it('reports the capped scope and keeps the verdict on the safe side', async () => {
    const report = await runReachability({
      projectPath: fixture,
      specsPath: path.join(fixture, 'specs.yaml'),
      includePackages: ['lodash'],
      scopeCap: { cap: 1, size: 1, dropped: 1 },
      maxIndirections: 3,
    });
    expect(report.scope).toEqual({ size: 1, cap: 1, capped: true, dropped: 1 });
    expect(report.reducedReason).toBe('caller-closure-capped');
    expect(report.analysisReduced).toBe(true);
    const f = report.findings.find((x) => x.package === 'lodash')!;
    expect(f.verdict).not.toBe('not-reachable');
    if (f.verdict === 'unknown') expect(f.reason).toMatch(/scope was capped at 1/);
  }, 120_000);
});
