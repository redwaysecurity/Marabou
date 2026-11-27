import { describe, expect, it } from 'vitest';
import { computeSpecCoverage, type SpecRef } from '../../src/inventory/spec-coverage.js';
import type { InventoryReport, Severity, VulnerableDependency } from '../../src/core/index.js';

function dep(
  name: string,
  version: string,
  vulns: { osvId: string; aliases?: string[]; severity?: Severity }[],
  extra: Partial<VulnerableDependency> = {},
): VulnerableDependency {
  return {
    name,
    version,
    isDirect: false,
    isTransitive: true,
    scope: 'prod',
    pathInTree: ['<app>', name],
    ...extra,
    vulnerabilities: vulns.map((v) => ({
      osvId: v.osvId,
      aliases: v.aliases ?? [],
      summary: `${v.osvId} summary`,
      severity: v.severity ?? 'high',
      affectedRanges: [],
      references: [],
    })),
  };
}

function report(deps: VulnerableDependency[]): InventoryReport {
  return {
    project: '/proj',
    generatedAt: '2026-01-01T00:00:00.000Z',
    lockfileType: 'npm',
    dependencyCount: deps.length,
    vulnerableCount: deps.filter((d) => d.vulnerabilities.length > 0).length,
    dependencies: deps,
  };
}

const spec = (over: Partial<SpecRef> = {}): SpecRef => ({
  package: 'lodash',
  advisoryId: 'GHSA-35jh-r3h4-6jhm',
  aliases: ['CVE-2021-23337'],
  versionRange: '<4.17.21',
  ...over,
});

describe('computeSpecCoverage', () => {
  it('counts an advisory as covered when a spec names it in range', () => {
    const cov = computeSpecCoverage(
      report([dep('lodash', '4.17.20', [{ osvId: 'GHSA-35jh-r3h4-6jhm' }])]),
      [spec()],
    );
    expect(cov).toMatchObject({ total: 1, covered: 1 });
    expect(cov.gaps).toEqual([]);
  });

  it('reports an advisory no spec names at all', () => {
    const cov = computeSpecCoverage(
      report([dep('left-pad', '1.0.0', [{ osvId: 'GHSA-aaaa-bbbb-cccc' }])]),
      [spec()],
    );
    expect(cov).toMatchObject({ total: 1, covered: 0 });
    expect(cov.gaps).toHaveLength(1);
    expect(cov.gaps[0]).toMatchObject({
      package: 'left-pad',
      advisoryId: 'GHSA-aaaa-bbbb-cccc',
      reason: 'no-spec',
    });
  });

  it('does NOT count a package as covered because ANOTHER of its advisories is', () => {
    // The whole point: per-ADVISORY, not per-package. A package-level model
    // reports `lodash` as "has a spec" and hides the second CVE entirely.
    const cov = computeSpecCoverage(
      report([
        dep('lodash', '4.17.20', [
          { osvId: 'GHSA-35jh-r3h4-6jhm' },
          { osvId: 'GHSA-zzzz-yyyy-xxxx' },
        ]),
      ]),
      [spec()],
    );
    expect(cov).toMatchObject({ total: 2, covered: 1 });
    expect(cov.gaps.map((g) => g.advisoryId)).toEqual(['GHSA-zzzz-yyyy-xxxx']);
  });

  describe('advisory identity is the id SET, not one field', () => {
    it('matches when the spec is authored under the CVE and OSV reports the GHSA', () => {
      const cov = computeSpecCoverage(
        report([
          dep('lodash', '4.17.20', [
            { osvId: 'GHSA-35jh-r3h4-6jhm', aliases: ['CVE-2021-23337'] },
          ]),
        ]),
        [spec({ advisoryId: 'CVE-2021-23337', aliases: [] })],
      );
      expect(cov.covered).toBe(1);
    });

    it('matches when the spec is authored under the GHSA and OSV reports the CVE', () => {
      const cov = computeSpecCoverage(
        report([
          dep('lodash', '4.17.20', [
            { osvId: 'CVE-2021-23337', aliases: ['GHSA-35jh-r3h4-6jhm'] },
          ]),
        ]),
        [spec()],
      );
      expect(cov.covered).toBe(1);
    });

    it('is case-insensitive on ids', () => {
      const cov = computeSpecCoverage(
        report([dep('lodash', '4.17.20', [{ osvId: 'ghsa-35jh-r3h4-6jhm' }])]),
        [spec()],
      );
      expect(cov.covered).toBe(1);
    });
  });

  it('flags a spec whose versionRange excludes the installed version, separately', () => {
    // Stage 2's version gate would drop this spec, so the advisory goes
    // unanalyzed — but the fix is to widen a range, not to author a spec.
    const cov = computeSpecCoverage(
      report([dep('lodash', '4.17.21', [{ osvId: 'GHSA-35jh-r3h4-6jhm' }])]),
      [spec()],
    );
    expect(cov.gaps).toHaveLength(1);
    expect(cov.gaps[0]).toMatchObject({
      reason: 'version-mismatch',
      specVersionRanges: ['<4.17.21'],
    });
  });

  it('treats an UNPARSEABLE spec range as covering — never report a gap Stage 2 would run', () => {
    const cov = computeSpecCoverage(
      report([dep('lodash', '4.17.21', [{ osvId: 'GHSA-35jh-r3h4-6jhm' }])]),
      [spec({ versionRange: 'not-a-range' })],
    );
    expect(cov.covered).toBe(1);
    expect(cov.gaps).toEqual([]);
  });

  it('merges the same advisory across installed versions into ONE gap', () => {
    // One spec closes it, so it is one piece of work — not two alerts.
    const cov = computeSpecCoverage(
      report([
        dep('brace-expansion', '1.1.15', [{ osvId: 'GHSA-3jxr-9vmj-r5cp' }]),
        dep('brace-expansion', '2.1.1', [{ osvId: 'GHSA-3jxr-9vmj-r5cp' }]),
      ]),
      [],
    );
    expect(cov.total).toBe(1);
    expect(cov.gaps).toHaveLength(1);
    expect(cov.gaps[0]!.versions).toEqual(['1.1.15', '2.1.1']);
  });

  it('widens scope/directness across copies rather than understating the gap', () => {
    // A dev copy and a prod copy of the same package: the gap is prod.
    const cov = computeSpecCoverage(
      report([
        dep('semver', '6.0.0', [{ osvId: 'GHSA-x' }], { scope: 'dev' }),
        dep('semver', '6.0.0', [{ osvId: 'GHSA-x' }], { scope: 'prod', isDirect: true }),
      ]),
      [],
    );
    expect(cov.gaps[0]).toMatchObject({ scope: 'prod', isDirect: true });
  });

  it('filters by scope and directness', () => {
    const deps = [
      dep('a', '1.0.0', [{ osvId: 'GHSA-a' }], { scope: 'dev' }),
      dep('b', '1.0.0', [{ osvId: 'GHSA-b' }], { scope: 'prod', isDirect: true }),
      dep('c', '1.0.0', [{ osvId: 'GHSA-c' }], { scope: 'prod', isDirect: false }),
    ];
    expect(computeSpecCoverage(report(deps), []).gaps).toHaveLength(3);
    expect(
      computeSpecCoverage(report(deps), [], { prodOnly: true }).gaps.map((g) => g.package),
    ).toEqual(['b', 'c']);
    expect(
      computeSpecCoverage(report(deps), [], { directOnly: true }).gaps.map((g) => g.package),
    ).toEqual(['b']);
  });

  it('orders gaps worst-severity first', () => {
    const cov = computeSpecCoverage(
      report([
        dep('a', '1.0.0', [{ osvId: 'GHSA-a', severity: 'low' }]),
        dep('b', '1.0.0', [{ osvId: 'GHSA-b', severity: 'critical' }]),
        dep('c', '1.0.0', [{ osvId: 'GHSA-c', severity: 'medium' }]),
      ]),
      [],
    );
    expect(cov.gaps.map((g) => g.package)).toEqual(['b', 'c', 'a']);
  });

  it('surfaces the CVE alias as `cve` — what an analyst searches for', () => {
    const cov = computeSpecCoverage(
      report([
        dep('tar', '6.2.1', [{ osvId: 'GHSA-23hp-3jrh-7fpw', aliases: ['CVE-2026-59873'] }]),
      ]),
      [],
    );
    expect(cov.gaps[0]!.cve).toBe('CVE-2026-59873');
  });

  it('ignores dependencies OSV reported nothing for', () => {
    const cov = computeSpecCoverage(report([dep('clean', '1.0.0', [])]), []);
    expect(cov).toEqual({ total: 0, covered: 0, gaps: [] });
  });
});
