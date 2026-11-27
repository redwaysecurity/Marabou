import { describe, expect, it } from 'vitest';
import { isConfirmed, confirmedView, confirmedCount } from '../../src/reachability/confirmed.js';
import type { ReachabilityFindingFull, ReachabilityReport } from '../../src/reachability/index.js';
import { formatReachabilitySummary } from '../../src/reachability/report.js';
import type { TaintFindingInfo } from '../../src/reachability/taint/index.js';

function finding(
  advisoryId: string,
  verdict: ReachabilityFindingFull['verdict'],
  taint?: TaintFindingInfo,
): ReachabilityFindingFull {
  return {
    advisoryId,
    package: 'pkg',
    verdict,
    reason: 'r',
    targets: [],
    aliases: [],
    versionRange: '<1',
    installedVersions: ['0.9.0'],
    confirmed: false,
    ...(taint ? { taint } : {}),
  } as ReachabilityFindingFull;
}

const reaches: TaintFindingInfo = { status: 'reaches', sources: ['TextInput'], reason: 'flow', path: [] };
const noPath: TaintFindingInfo = { status: 'no-path', sources: ['TextInput'], reason: 'no flow' };

describe('isConfirmed (data-flow anchored)', () => {
  it('is true when input reaches a sink in shipped app code (reachable OR used-in-app)', () => {
    expect(isConfirmed({ verdict: 'reachable', taint: reaches })).toBe(true);
    // The key RN case: framework-mediated exploit is used-in-app, still confirmed.
    expect(isConfirmed({ verdict: 'used-in-app', taint: reaches })).toBe(true);
  });
  it('is false without taint reaches (reachable but no user-input flow)', () => {
    expect(isConfirmed({ verdict: 'reachable', taint: noPath })).toBe(false);
    expect(isConfirmed({ verdict: 'reachable' })).toBe(false);
    expect(isConfirmed({ verdict: 'used-in-app', taint: noPath })).toBe(false);
  });
  it('is false when the sink is not shipped app code, even if input reaches', () => {
    expect(isConfirmed({ verdict: 'unknown', taint: reaches })).toBe(false);
    expect(isConfirmed({ verdict: 'not-reachable', taint: reaches })).toBe(false);
  });
});

function report(findings: ReachabilityFindingFull[]): ReachabilityReport {
  for (const f of findings) f.confirmed = isConfirmed(f);
  return {
    project: '/app',
    generatedAt: '2026-01-01T00:00:00.000Z',
    entryPoints: ['index.ts'],
    scopeMode: 'ignore-deps',
    analysisReduced: true,
    jelly: {
      analysisErrors: 0,
      analysisWarnings: 0,
      reachablePackages: 1,
      reachableUnresolvedCalls: 0,
      truncated: false,
      approx: false,
    },
    specCount: findings.length,
    applicableSpecCount: findings.length,
    summary: {
      reachable: findings.filter((f) => f.verdict === 'reachable').length,
      'used-in-app': findings.filter((f) => f.verdict === 'used-in-app').length,
      unknown: findings.filter((f) => f.verdict === 'unknown').length,
      'not-reachable': findings.filter((f) => f.verdict === 'not-reachable').length,
    },
    confirmedCount: confirmedCount(findings),
    findings,
  };
}

describe('confirmedView', () => {
  const findings = [
    finding('A-confirmed', 'reachable', reaches),
    finding('B-reachable-no-flow', 'reachable', noPath),
    finding('C-unknown', 'unknown'),
  ];
  const r = report(findings);

  it('report carries confirmedCount and per-finding confirmed', () => {
    expect(r.confirmedCount).toBe(1);
    expect(r.findings.find((f) => f.advisoryId === 'A-confirmed')!.confirmed).toBe(true);
    expect(r.findings.find((f) => f.advisoryId === 'B-reachable-no-flow')!.confirmed).toBe(false);
  });

  it('default (showAll=false) keeps only confirmed findings + counts the rest', () => {
    const v = confirmedView(r, false);
    expect(v.findings.map((f) => f.advisoryId)).toEqual(['A-confirmed']);
    expect(v.suppressedCount).toBe(2);
    // Underlying report untouched.
    expect(r.findings).toHaveLength(3);
  });

  it('showAll=true keeps everything with suppressedCount 0', () => {
    const v = confirmedView(r, true);
    expect(v.findings).toHaveLength(3);
    expect(v.suppressedCount).toBe(0);
  });
});

describe('confirmedView — narrows to the tainted site (decoy suppression)', () => {
  // Mirrors react_native_vuln: reachable via a decoy site, tainted at a
  // different site (the real SSRF). Confirmed must show only the tainted site.
  const split = {
    ...finding('SPLIT', 'reachable', reaches),
    codeContext: [
      { file: 'src/net/httpClient.ts', focusLine: 31, startLine: 30, lines: ['a', 'b'] },
      { file: 'src/decoy/analyticsUploader.ts', focusLine: 28, startLine: 27, lines: ['x', 'y'] },
    ],
    evidencePath: [
      { package: '<app>', file: 'index.ts', line: 1 },
      { package: '<app>', file: 'src/decoy/analyticsUploader.ts', line: 25 },
    ],
    taint: {
      status: 'reaches',
      sources: ['TextInput'],
      reason: 'flow',
      path: [
        { label: 'avatarUrl', file: 'src/screens/ProfileScreen.tsx', line: 26, col: 10 },
        { label: 'url', file: 'src/net/httpClient.ts', line: 28, col: 33 },
      ],
    },
  } as unknown as ReachabilityFindingFull;
  const r = report([split]);

  it('default view keeps only the tainted-file snippet and drops the decoy call path', () => {
    const v = confirmedView(r, false);
    const f = v.findings[0]!;
    expect(f.codeContext!.map((s) => s.file)).toEqual(['src/net/httpClient.ts']);
    // Evidence path targets the decoy, not the tainted site → suppressed.
    expect(f.evidencePath).toBeUndefined();
  });

  it('showAll keeps both sites and the evidence path', () => {
    const v = confirmedView(r, true);
    const f = v.findings[0]!;
    expect(f.codeContext).toHaveLength(2);
    expect(f.evidencePath).toHaveLength(2);
  });
});

describe('confirmedView — keeps every tainted sink file (multi-sink)', () => {
  const multi = {
    ...finding('MULTI', 'reachable', reaches),
    codeContext: [
      { file: 'src/net/contentClient.ts', focusLine: 41, startLine: 40, lines: ['a'] },
      { file: 'src/decoy/boundedImageImporter.ts', focusLine: 39, startLine: 38, lines: ['b'] },
      { file: 'src/net/httpClient.ts', focusLine: 31, startLine: 30, lines: ['c'] },
    ],
    taint: {
      status: 'reaches',
      sources: ['TextInput'],
      reason: 'reaches 2 sinks',
      // Two tainted sinks in different files (the real one + the sanitized decoy).
      sinks: [
        { file: 'src/net/contentClient.ts', line: 41, label: 'contentClient.get()',
          path: [{ label: 'sourceUri', file: 'src/screens/S.tsx', line: 1, col: 1 },
                 { label: 'uri', file: 'src/net/contentClient.ts', line: 37, col: 1 }] },
        { file: 'src/decoy/boundedImageImporter.ts', line: 39, label: 'boundedClient.get()',
          path: [{ label: 'sourceUri', file: 'src/screens/S.tsx', line: 1, col: 1 },
                 { label: 'trimmed', file: 'src/decoy/boundedImageImporter.ts', line: 30, col: 1 }] },
      ],
    },
  } as unknown as ReachabilityFindingFull;
  const r = report([multi]);

  it('narrows codeContext to ALL tainted sink files, not just one', () => {
    const v = confirmedView(r, false);
    const files = v.findings[0]!.codeContext!.map((s) => s.file).sort();
    // Both sink files kept; the unrelated httpClient snippet dropped.
    expect(files).toEqual(['src/decoy/boundedImageImporter.ts', 'src/net/contentClient.ts']);
  });
});

describe('formatReachabilitySummary — confirmed cut', () => {
  const findings = [
    finding('A-confirmed', 'reachable', reaches),
    finding('B-reachable-no-flow', 'reachable', noPath),
  ];
  const r = report(findings);

  it('default view hides non-confirmed and notes them', () => {
    const out = formatReachabilitySummary(confirmedView(r, false));
    expect(out).toContain('1 exploitable');
    expect(out).toContain('A-confirmed');
    expect(out).not.toContain('B-reachable-no-flow');
    expect(out).toMatch(/1 non-confirmed finding hidden/);
  });

  it('--all view shows every finding', () => {
    const out = formatReachabilitySummary(confirmedView(r, true));
    expect(out).toContain('A-confirmed');
    expect(out).toContain('B-reachable-no-flow');
    expect(out).not.toMatch(/hidden — pass --all/);
  });
});
