import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * `--taint-scope` — the deep (dependency-descending) taint mode.
 *
 * The fixture is the transitive-dependency shape the app-only scope structurally
 * cannot confirm: `req.body.tpl → wrapper.render(tpl) → _.template(x)` where the
 * vulnerable `_.template` call lives INSIDE `wrapper-lib` (a dependency), not in
 * app code. `app-only` sees the vulnerable call is used (`used-in-app`) but can't
 * trace the data flow through the dependency, so it does NOT confirm.
 * `include-packages` descends into `wrapper-lib` and confirms the flow.
 *
 * `--full-mode` is used so the call-graph pass finds the dep-internal match; the
 * two runs then differ ONLY in the taint value-flow scope.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/taint-transitive',
);
const specs = path.join(fixture, 'specs.yaml');

async function lodashFinding(taintScope?: 'app-only' | 'include-packages' | 'full') {
  const report = await runReachability({
    projectPath: fixture,
    specsPath: specs,
    taint: true,
    fullMode: true,
    ...(taintScope ? { taintScope } : {}),
  });
  return report.findings.find((f) => f.package === 'lodash');
}

describe('--taint-scope (deep taint through a transitive dependency)', () => {
  it(
    'app-only does NOT confirm a flow into a dep-internal vulnerable call',
    async () => {
      const f = await lodashFinding('app-only');
      expect(f).toBeDefined();
      // The call is seen (used-in-app), but app-only can't trace the data flow
      // through the dependency, so it is NOT confirmed.
      expect(f!.taint?.status).not.toBe('reaches');
      expect(f!.confirmed).toBe(false);
    },
    120_000,
  );

  it(
    'include-packages DOES confirm it, anchoring the sink inside the dependency',
    async () => {
      const f = await lodashFinding('include-packages');
      expect(f).toBeDefined();
      expect(f!.taint?.status).toBe('reaches');
      expect(f!.confirmed).toBe(true);
      // The confirmed sink is the vulnerable call INSIDE wrapper-lib.
      expect(f!.taint?.sinks?.some((s) => s.file.includes('wrapper-lib'))).toBe(true);
    },
    120_000,
  );
});
