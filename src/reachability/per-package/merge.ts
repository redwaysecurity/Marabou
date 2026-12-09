import { toReportPath } from '../../util/report-paths.js';
import type { Verdict } from '../../core/index.js';
import type { ReachabilityReport } from '../index.js';

type Finding = ReachabilityReport['findings'][number];

const VERDICTS: Verdict[] = ['reachable', 'used-in-app', 'unknown', 'not-reachable'];

/** Optional field present on some reports; `undefined` contributes nothing to a max. */
function maxDefined(a: number | undefined, b: number | undefined): number | undefined {
  if (a === undefined) return b;
  if (b === undefined) return a;
  return Math.max(a, b);
}

/**
 * Combine N per-package `ReachabilityReport`s (one per analyzed package, plus the
 * Jelly-less fast-path reports) into ONE report the CLI can emit unchanged
 * through `confirmedView` / `formatReachabilitySummary`.
 *
 * Semantics (see plan): findings concat (partitioned by package, no dedup);
 * `summary`/`confirmedCount`/`specCount` summed; jelly counters summed except a
 * `-1` ("unknown") `reachableUnresolvedCalls` is preserved; taint `reaches`
 * summed but per-app-closure quantities (`sourcesDetected`/`sourcesUnresolved`/
 * `filesSkipped`) are MAXed (each fork rescans the same app closure, so summing
 * overcounts); `callGraph` and `flowGraph` omitted (per-scope subgraphs don't compose).
 */
/**
 * Spec-less findings (the built-in RN sinks and DOM-XSS) are derived from the
 * APP CLOSURE, not from a vulnerable package, so they are NOT partitioned by
 * package the way advisory findings are: every fork rescans the same closure and
 * emits its own identical copy. Concatenating them multiplies one finding by the
 * number of forks — measured on rocketchat-rn as `MARABOU-RN-OPEN-URL` appearing
 * 26 times for the same 2 sink sites, inflating `confirmedCount` from 1 to 26 and
 * with it the exit-3 CI gate.
 *
 * This is the same overcounting the taint counters already guard against by
 * MAXing `sourcesDetected`/`sourcesUnresolved`/`filesSkipped`.
 *
 * Deduplication is by CONTENT (advisory + package + the exact sink sites), not by
 * advisory id alone: if two forks genuinely reported different sink sites, both
 * are kept. Dropping a finding is the one error this must not make.
 */
function dedupeAppClosureFindings(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  const out: Finding[] = [];
  for (const f of findings) {
    // Advisory findings carry a package/version and stay partitioned per fork.
    if (!f.advisoryId.startsWith('MARABOU-')) {
      out.push(f);
      continue;
    }
    const sinks = (f.taint?.sinks ?? [])
      .map((s: { file: string; line: number; label?: string }) => `${s.file}:${s.line}:${s.label ?? ''}`)
      .sort()
      .join('|');
    const key = `${f.advisoryId}|${f.package}|${f.verdict}|${sinks}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(f);
  }
  return out;
}

type ApproxDropReason = NonNullable<ReachabilityReport['jelly']['approxDroppedReason']>;

/**
 * Precedence when packages lose approx for DIFFERENT reasons. The merged report
 * shows one cause, so it must be the one whose remedy is right for the run as a
 * whole — and `os-oom` outranks everything because it is a HOST-level condition
 * whose remedy (lower the footprint) contradicts what the others ask for. A
 * per-package `timeout` shown over a host OOM would send the analyst to raise a
 * budget on a machine that is already out of RAM.
 */
const APPROX_DROP_PRECEDENCE: ApproxDropReason[] = [
  'os-oom',
  'heap-cap',
  // Memory pressure outranks the plain timeout it would otherwise be reported as:
  // the run was killed by the clock, but the clock was not the binding constraint,
  // and "raise the time budget" is the wrong lesson to draw for the whole run.
  'heap-pressure',
  'native-abort',
  'silent-exit',
  'timeout',
  'unknown',
];

export function worseApproxDropReason(
  a: ApproxDropReason | undefined,
  b: ApproxDropReason | undefined,
): ApproxDropReason | undefined {
  if (a === undefined) return b;
  if (b === undefined) return a;
  return APPROX_DROP_PRECEDENCE.indexOf(a) <= APPROX_DROP_PRECEDENCE.indexOf(b) ? a : b;
}

export function mergeReachabilityReports(
  reports: ReachabilityReport[],
  meta: { project: string; entryPoints: string[]; includedPackages: string[] },
): ReachabilityReport {
  const findings = dedupeAppClosureFindings(reports.flatMap((r) => r.findings));

  // Recomputed from the DEDUPED findings rather than summed from the sub-reports:
  // summing would keep counting the app-closure findings once per fork.
  const summary = { reachable: 0, 'used-in-app': 0, unknown: 0, 'not-reachable': 0 } as Record<
    Verdict,
    number
  >;
  for (const f of findings) summary[f.verdict as Verdict] = (summary[f.verdict as Verdict] ?? 0) + 1;

  // Jelly counters: sum, but a negative `reachableUnresolvedCalls` means "unknown"
  // in a sub-report and must not be summed into a numeric total.
  const jelly: ReachabilityReport['jelly'] = {
    analysisErrors: 0,
    analysisWarnings: 0,
    reachablePackages: 0,
    reachableUnresolvedCalls: 0,
    truncated: false,
    approx: false,
    approxDropped: false,
  };
  let unresolvedUnknown = false;
  for (const r of reports) {
    jelly.analysisErrors += r.jelly.analysisErrors;
    jelly.analysisWarnings += r.jelly.analysisWarnings;
    jelly.reachablePackages += r.jelly.reachablePackages;
    if (r.jelly.reachableUnresolvedCalls < 0) unresolvedUnknown = true;
    else jelly.reachableUnresolvedCalls += r.jelly.reachableUnresolvedCalls;
    jelly.truncated = jelly.truncated || r.jelly.truncated;
    jelly.approx = jelly.approx || r.jelly.approx;
    // ANY package that lost approx makes the merged run partially non-approx —
    // surface it rather than letting a single successful package mask it.
    jelly.approxDropped = jelly.approxDropped || r.jelly.approxDropped;
    jelly.approxDroppedReason = worseApproxDropReason(
      jelly.approxDroppedReason,
      r.jelly.approxDroppedReason,
    );
  }
  if (unresolvedUnknown) jelly.reachableUnresolvedCalls = -1;
  // One bound per run: every fork got the same option, so the first sub-report
  // that ran Jelly speaks for all (fast paths carry none).
  const bounded = reports.find((r) => r.jelly.maxIndirections !== undefined);
  if (bounded) jelly.maxIndirections = bounded.jelly.maxIndirections;

  // Taint meta: only when the pass ran in at least one sub-report.
  const taintReports = reports.map((r) => r.taint).filter((t): t is NonNullable<typeof t> => !!t);
  let taint: ReachabilityReport['taint'];
  if (taintReports.length > 0) {
    let sourcesDetected = 0;
    let reaches = 0;
    let sourcesUnresolved: number | undefined;
    let filesSkipped: number | undefined;
    let truncated = false;
    const errors: string[] = [];
    for (const t of taintReports) {
      sourcesDetected = Math.max(sourcesDetected, t.sourcesDetected);
      reaches += t.reaches;
      sourcesUnresolved = maxDefined(sourcesUnresolved, t.sourcesUnresolved);
      filesSkipped = maxDefined(filesSkipped, t.filesSkipped);
      truncated = truncated || Boolean(t.truncated);
      if (t.error) errors.push(t.error);
    }
    // Provenance: report the SHALLOWEST scope any sub-report ran with. Claiming
    // the deepest would overstate the analysis for the packages that only got the
    // app-only pass — and the whole point of recording the scope is that a
    // `no-path` must never look deeper than it was.
    // A sub-report with no recorded scope counts as `app-only`: the conservative
    // reading, and never an overstatement of what ran.
    const SCOPE_RANK = { 'app-only': 0, auto: 1, 'include-packages': 1, full: 2 } as const;
    const rankOf = (s: NonNullable<ReachabilityReport['taint']>['scope'] | undefined): number =>
      s === undefined ? 0 : SCOPE_RANK[s];
    const scope = taintReports.reduce<NonNullable<ReachabilityReport['taint']>['scope']>(
      (acc, t) => (rankOf(t.scope) < rankOf(acc) ? (t.scope ?? 'app-only') : acc),
      'full',
    );
    // Provenance again: name the engine only when every sub-report used the SAME
    // one. A merged run whose forks took different paths has no single answer, and
    // picking one of them would misattribute the others.
    const backends = new Set(taintReports.map((t) => t.backend).filter(Boolean));
    const backend = backends.size === 1 ? [...backends][0] : undefined;
    taint = {
      enabled: true,
      scope,
      ...(backend ? { backend } : {}),
      sourcesDetected,
      reaches,
      ...(sourcesUnresolved !== undefined ? { sourcesUnresolved } : {}),
      ...(filesSkipped !== undefined ? { filesSkipped } : {}),
      ...(truncated ? { truncated: true } : {}),
      ...(errors.length > 0 ? { error: [...new Set(errors)].join('; ') } : {}),
    };
  }

  return {
    project: meta.project,
    generatedAt: new Date().toISOString(),
    // Reports never carry an absolute path besides `project` itself.
    entryPoints: (meta.entryPoints.length > 0
      ? meta.entryPoints
      : [...new Set(reports.flatMap((r) => r.entryPoints))]
    ).map((e) => toReportPath(e, meta.project)),
    scopeMode: 'include-packages',
    analysisReduced: reports.some((r) => r.analysisReduced),
    // The widest scope any fork analysed, and whether any was capped — one line
    // in the summary; the per-package detail is in the scan log.
    ...(() => {
      const scopes = reports.map((r) => r.scope).filter((s): s is NonNullable<typeof s> => !!s);
      if (scopes.length === 0) return {};
      const capped = scopes.filter((s) => s.capped);
      const widest = scopes.reduce((a, b) => (b.size > a.size ? b : a));
      return {
        scope: {
          size: widest.size,
          cap: scopes.find((s) => s.cap !== null)?.cap ?? null,
          capped: capped.length > 0,
          dropped: capped.reduce((n, s) => n + s.dropped, 0),
        },
        ...(capped.length > 0 ? { reducedReason: 'caller-closure-capped' as const } : {}),
      };
    })(),
    includedPackages: [...new Set(meta.includedPackages)].sort(),
    jelly,
    specCount: reports.reduce((n, r) => n + r.specCount, 0),
    applicableSpecCount: reports.reduce((n, r) => n + r.applicableSpecCount, 0),
    summary,
    confirmedCount: findings.filter((f) => f.confirmed).length,
    findings,
    ...(taint ? { taint } : {}),
    // callGraph intentionally omitted — per-package subgraphs are rooted in
    // different scopes and don't compose; the summary never reads it.
    // flowGraph omitted for the SAME reason, and one more: its node ids are
    // scoped to a single analysis (`idScope.epoch`), so concatenating documents
    // from different packages would produce colliding `c:<idx>` / `v:<idx>` ids
    // that look joinable and are not.
  };
}
