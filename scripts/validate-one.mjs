/**
 * Full-pipeline robustness probe for ONE app (run per-app in its own process so a
 * crash/OOM/hang is isolated). Runs the real engine (`runReachability`) in the
 * default ignore-deps scope — the whole pipeline (Jelly call-graph + match,
 * verdicts, taint value-flow, source/sink detection) WITHOUT needing node_modules.
 * Prints one JSON summary line; catches any throw so the sweep records it.
 *
 *   node scripts/validate-one.mjs <appDir> <specsDir>
 */
import { runReachability } from '../dist/reachability/index.js';

const app = process.argv[2];
const specs = process.argv[3];
const t0 = Date.now();
try {
  const r = await runReachability({
    projectPath: app,
    specsPath: specs,
    taint: true,
  });
  const verdicts = {};
  for (const f of r.findings) verdicts[f.verdict] = (verdicts[f.verdict] || 0) + 1;
  const reaches = r.findings.filter((f) => f.taint?.status === 'reaches').length;
  const meta = r.taint?.meta ?? {};
  console.log(
    JSON.stringify({
      app,
      ok: true,
      ms: Date.now() - t0,
      platform: r.platform ?? null,
      findings: r.findings.length,
      confirmed: r.confirmedCount ?? 0,
      reaches,
      verdicts,
      sourcesUnresolved: Array.isArray(meta.sourcesUnresolved)
        ? meta.sourcesUnresolved.length
        : (meta.sourcesUnresolved ?? null),
      filesSkipped: Array.isArray(meta.filesSkipped) ? meta.filesSkipped.length : (meta.filesSkipped ?? null),
    }),
  );
} catch (e) {
  console.log(
    JSON.stringify({
      app,
      ok: false,
      ms: Date.now() - t0,
      error: String(e?.message ?? e),
      stack: String(e?.stack ?? '').split('\n').slice(0, 4),
    }),
  );
  process.exitCode = 1;
}
