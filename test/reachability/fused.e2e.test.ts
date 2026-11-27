import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * FUSED analysis — one Jelly fixpoint feeding the call graph, the matches AND the
 * taint value flow, instead of a subprocess for pass 1 plus a second app-only solve.
 *
 * NOTE the `--taint-strategy fused` placement was retired (`shared-dataflow` gives
 * the same value flow without holding Jelly's heap in this process). The engine
 * option remains, LIBRARY/TEST ONLY, as the seam that yields a live FragmentState
 * and a serialized artifact from ONE solve — so these tests keep it honest.
 *
 * Two things must hold, and they pull in opposite directions:
 *
 *  1. It must not change any verdict. The fused path re-derives the call graph and
 *     matches from an in-process run; a divergence there would silently alter the
 *     decision the whole tool exists to make. Guarded on the hermetic fixture.
 *
 *  2. It must ADD the recall that motivates it. Pass 1's scope descends into the
 *     vulnerable package's dependency path, so the reused value flow spans
 *     dependency code — and the transitive shape that app-only structurally cannot
 *     confirm becomes confirmable WITHOUT `--taint-scope`.
 *
 * Both run the real Jelly. `fullMode` in the transitive case is only so the
 * CALL-GRAPH pass finds the dep-internal match; what is under test is the taint side.
 */
const here = path.dirname(fileURLToPath(import.meta.url));
const rnFixture = path.resolve(here, '../../fixtures/rn-vulnerable-app');
const transitiveFixture = path.resolve(here, '../../fixtures/taint-transitive');

describe('fused analysis (one fixpoint: call graph + matches + value flow)', () => {
  it(
    'produces the same verdicts as the subprocess path',
    async () => {
      const key = (r: Awaited<ReturnType<typeof runReachability>>) =>
        r.findings.map((f) => `${f.package}|${f.advisoryId}|${f.verdict}`).sort();

      const [subprocess, fused] = await Promise.all([
        runReachability({ projectPath: rnFixture, specsPath: path.join(here, '../../examples') }),
        runReachability({
          projectPath: rnFixture,
          specsPath: path.join(here, '../../examples'),
          fused: true,
        }),
      ]);

      expect(fused.findings.length).toBeGreaterThan(0);
      expect(key(fused)).toEqual(key(subprocess));
    },
    240_000,
  );

  it(
    'confirms a flow through a dependency WITHOUT --taint-scope, which app-only cannot',
    async () => {
      const specsPath = path.join(transitiveFixture, 'specs.yaml');
      const lodash = (r: Awaited<ReturnType<typeof runReachability>>) =>
        r.findings.find((f) => f.package === 'lodash');

      // Today's default: the vulnerable call is seen, but the flow into it runs
      // through `wrapper-lib`, which an app-only value flow cannot follow.
      const appOnly = lodash(
        await runReachability({
          projectPath: transitiveFixture,
          specsPath,
          taint: true,
          fullMode: true,
          taintScope: 'app-only',
        }),
      );
      expect(appOnly?.taint?.status).not.toBe('reaches');
      expect(appOnly?.confirmed).toBe(false);

      // Fused: same run, no extra flag, and the flow is confirmed.
      const fused = lodash(
        await runReachability({
          projectPath: transitiveFixture,
          specsPath,
          taint: true,
          fullMode: true,
          fused: true,
        }),
      );
      expect(fused?.taint?.status).toBe('reaches');
      expect(fused?.confirmed).toBe(true);
    },
    240_000,
  );

  it(
    'reports the effective taint depth as auto (deep), not app-only',
    async () => {
      // Provenance matters: the meta is what tells an analyst whether a `no-path`
      // was blind to dependency-internal sinks. A fused pass descends, so calling
      // it `app-only` would understate what was actually checked. `auto` is the
      // canonical name for that depth (`include-packages` is its deprecated alias).
      const report = await runReachability({
        projectPath: transitiveFixture,
        specsPath: path.join(transitiveFixture, 'specs.yaml'),
        taint: true,
        fullMode: true,
        fused: true,
      });
      expect(report.taint?.scope).toBe('auto');
    },
    240_000,
  );
});
