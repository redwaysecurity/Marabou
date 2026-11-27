/**
 * Accuracy fingerprint of a reachability report — a granular, stable signature used
 * to detect ANY regression across a big refactor (finer than the test suite's
 * pass/fail). Reads a report JSON on stdin, prints a normalized fingerprint on
 * stdout: report-level counters + per-(package,advisory) verdict/confirmed/taint,
 * sorted deterministically so two runs diff cleanly.
 *
 *   node dist/cli.js reachability <app> --specs examples --all | node scripts/fingerprint-report.mjs
 */
let raw = '';
process.stdin.on('data', (c) => (raw += c));
process.stdin.on('end', () => {
  let r;
  try {
    r = JSON.parse(raw);
  } catch (e) {
    console.error('fingerprint: could not parse report JSON:', e.message);
    process.exit(2);
  }
  const findings = (r.findings ?? []).map((f) => ({
    package: f.package,
    advisoryId: f.advisoryId,
    verdict: f.verdict,
    confirmed: f.confirmed ?? false,
    notApplicable: f.notApplicable ?? false,
    scopeMode: f.scopeMode,
    taint: f.taint?.status ?? null,
    // taint shape (path length + reached sink count) — a subtle flow regression
    // changes these even when the status stays 'reaches'.
    taintPath: f.taint?.path?.length ?? null,
    sinks: f.taint?.sinks?.length ?? null,
    // enclosing-call annotations on the first sink path (B1 touched these).
    calls: f.taint?.sinks?.[0]?.path?.map((n) => n.call ?? null) ?? null,
    evidence: f.evidencePath?.length ?? null,
  }));
  findings.sort((a, b) =>
    (a.package + '\0' + a.advisoryId).localeCompare(b.package + '\0' + b.advisoryId),
  );
  const fingerprint = {
    findingsCount: findings.length,
    confirmedCount: r.confirmedCount ?? findings.filter((f) => f.confirmed).length,
    reducedAnalysis: r.reducedAnalysis ?? null,
    scopeMode: r.scopeMode ?? null,
    taintMeta: {
      sourcesUnresolved: r.taint?.meta?.sourcesUnresolved ?? r.taintMeta?.sourcesUnresolved ?? null,
      filesSkipped: r.taint?.meta?.filesSkipped ?? r.taintMeta?.filesSkipped ?? null,
    },
    findings,
  };
  console.log(JSON.stringify(fingerprint, null, 2));
});
