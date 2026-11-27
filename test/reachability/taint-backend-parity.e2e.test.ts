import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';
import type { ReachabilityReport } from '../../src/reachability/index.js';

/**
 * Backend-parity regression guard for the taint pass.
 *
 * The in-house def-use backend (default) and the Jelly backend must produce the
 * SAME set of confirmed data-flow reaches on a realistic web-server app — the
 * request→lib→sink patterns the OSS corpus lacked, which the taint-backend spike
 * validated as precision-equivalent. This
 * fixture exercises template-injection (`req.body.tpl → _.template`), SSRF
 * (`req.query.url → axios.get`), YAML deserialization (`req.body.data → yaml.load`)
 * and a guarded SSRF (both backends over-report it — the shared "no sanitizer
 * model" property). If a future change to EITHER backend makes them diverge here,
 * this test catches it.
 *
 * Both runs pin `taintScope: 'app-only'`: `MARABOU_TAINT_BACKEND` is read ONLY on
 * that branch of the backend selection (`taint/analyze.ts`). Without it the scope
 * resolved to the default `auto`, the env var was ignored, and this test compared
 * `jelly` against `jelly` — so it could never catch a divergence. The backend that
 * actually ran is asserted below, so that cannot silently happen again.
 */
const fixture = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures/express-vuln');
const specs = path.join(fixture, 'specs.yaml');

function reaches(report: ReachabilityReport): string[] {
  return report.findings
    .filter((f) => f.taint?.status === 'reaches')
    .map((f) => `${f.package}/${f.advisoryId}`)
    .sort();
}

async function runWithBackend(backend: 'jelly' | 'inhouse'): Promise<ReachabilityReport> {
  const prev = process.env.MARABOU_TAINT_BACKEND;
  process.env.MARABOU_TAINT_BACKEND = backend;
  try {
    return await runReachability({
      projectPath: fixture,
      specsPath: specs,
      taint: true,
      taintScope: 'app-only',
    });
  } finally {
    if (prev === undefined) delete process.env.MARABOU_TAINT_BACKEND;
    else process.env.MARABOU_TAINT_BACKEND = prev;
  }
}

describe('taint backend parity — web-server request→lib→sink (Express)', () => {
  it(
    'in-house and jelly produce identical reaches on the 4-route Express app',
    async () => {
      const jellyReport = await runWithBackend('jelly');
      const inhouseReport = await runWithBackend('inhouse');
      // Guard the guard: each run really used the engine it is named after.
      expect(jellyReport.taint?.backend).toBe('jelly');
      expect(inhouseReport.taint?.backend).toBe('inhouse');
      const jelly = reaches(jellyReport);
      const inhouse = reaches(inhouseReport);

      // The parity guard: byte-identical reach set across backends.
      expect(inhouse).toEqual(jelly);

      // And the flows are genuinely found (not both empty): each sink type reaches.
      expect(jelly.some((k) => k.startsWith('lodash/'))).toBe(true); // template injection
      expect(jelly.some((k) => k.startsWith('axios/'))).toBe(true); // SSRF
      expect(jelly.some((k) => k.startsWith('js-yaml/'))).toBe(true); // YAML deser
    },
    120_000,
  );
});
