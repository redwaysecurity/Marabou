import { describe, expect, it } from 'vitest';
import { formatReachabilitySummary } from '../../src/reachability/report.js';
import type { ReachabilityReport } from '../../src/reachability/index.js';

// Strip ANSI colors so assertions match plain text.
const plain = (s: string) => s.replace(/\[[0-9;]*m/g, '');

/** A confirmed finding whose taint reaches an app sink, plus an UNRELATED static
 * match (a dependency-internal call site) in codeContext. */
function report(): ReachabilityReport {
  return {
    project: '/app',
    generatedAt: new Date().toISOString(),
    entryPoints: ['index.ts'],
    scopeMode: 'full',
    analysisReduced: false,
    jelly: { analysisErrors: 0, analysisWarnings: 0, reachablePackages: 1, reachableUnresolvedCalls: 0, truncated: false, approx: true },
    specCount: 1,
    applicableSpecCount: 1,
    summary: { reachable: 1, 'used-in-app': 0, unknown: 0, 'not-reachable': 0 },
    confirmedCount: 1,
    findings: [
      {
        package: 'minimist',
        reason: 'r',
        targets: [],
        aliases: [],
        versionRange: '<1.2.6',
        installedVersions: ['1.2.5'],
        advisoryId: 'GHSA-xvch-5gv4-984h',
        verdict: 'reachable',
        confirmed: true,
        codeContext: [
          { file: 'src/args.ts', focusLine: 12, startLine: 11, lines: ['a', 'minimist(argv)', 'c'] },
          // A leftover static match inside an unrelated dependency.
          { file: 'node_modules/axios/lib/helpers/toFormData.js', focusLine: 214, startLine: 213, lines: ['build(obj);'] },
        ],
        taint: {
          status: 'reaches',
          sources: ['TextInput onChangeText'],
          reason: 'flow',
          sinks: [{ file: 'src/args.ts', line: 12, label: 'minimist()', path: [] }],
        },
      },
    ],
  } as unknown as ReachabilityReport;
}

describe('formatReachabilitySummary', () => {
  it('shows the tainted sink but NOT a dumped "other call sites" section', () => {
    const out = plain(formatReachabilitySummary(report()));
    expect(out).toContain('sink 1/1');
    expect(out).toContain('minimist()');
    // The noisy static-match dump (esp. unrelated deps) is gone from the summary.
    expect(out).not.toContain('other call sites');
    expect(out).not.toContain('not on a tainted path');
    expect(out).not.toContain('toFormData.js');
  });
});
