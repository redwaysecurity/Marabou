import { describe, expect, it } from 'vitest';
import type { InventoryReport, Severity, VulnerableDependency } from '../../src/core/index.js';
import { inventoryToCsv } from '../../src/inventory/csv.js';

function dep(
  name: string,
  version: string,
  scope: 'prod' | 'dev',
  isDirect: boolean,
  vulns: Array<{ osvId: string; aliases: string[]; summary: string; severity: Severity; fixed?: string }>,
): VulnerableDependency {
  return {
    name,
    version,
    isDirect,
    isTransitive: !isDirect,
    scope,
    pathInTree: ['<app>', name],
    vulnerabilities: vulns.map((v) => ({
      osvId: v.osvId,
      aliases: v.aliases,
      summary: v.summary,
      severity: v.severity,
      affectedRanges: v.fixed ? [{ type: 'SEMVER', package: name, fixed: v.fixed }] : [],
      references: [],
    })),
  };
}

function inventory(deps: VulnerableDependency[]): InventoryReport {
  return {
    project: '/proj',
    generatedAt: '2026-01-01T00:00:00Z',
    lockfileType: 'npm',
    dependencyCount: deps.length,
    vulnerableCount: deps.filter((d) => d.vulnerabilities.length > 0).length,
    dependencies: deps,
  };
}

describe('inventoryToCsv', () => {
  it('emits a header + one row per (package × advisory), most-severe first', () => {
    const inv = inventory([
      dep('qs', '6.14.0', 'prod', true, [
        { osvId: 'GHSA-6rw7-vpxm-498p', aliases: ['CVE-2025-15284'], summary: 'array-limit bypass', severity: 'medium', fixed: '6.14.1' },
      ]),
      dep('shell-quote', '1.8.3', 'prod', false, [
        { osvId: 'GHSA-w7jw-789q-3m8p', aliases: ['CVE-2026-9277'], summary: 'command injection', severity: 'critical', fixed: '1.8.4' },
      ]),
    ]);
    const lines = inventoryToCsv(inv).trimEnd().split('\r\n');
    expect(lines[0]).toBe('cve,advisory,package,version,severity,scope,direct,fixed,summary,advisory_url');
    // critical (shell-quote) sorts before medium (qs).
    expect(lines[1]).toBe(
      'CVE-2026-9277,GHSA-w7jw-789q-3m8p,shell-quote,1.8.3,critical,prod,no,1.8.4,command injection,https://github.com/advisories/GHSA-w7jw-789q-3m8p',
    );
    expect(lines[2]).toBe(
      'CVE-2025-15284,GHSA-6rw7-vpxm-498p,qs,6.14.0,medium,prod,yes,6.14.1,array-limit bypass,https://github.com/advisories/GHSA-6rw7-vpxm-498p',
    );
  });

  it('escapes commas/quotes/newlines per RFC-4180 and joins multiple CVEs', () => {
    const inv = inventory([
      dep('lodash', '4.17.15', 'dev', true, [
        { osvId: 'GHSA-x', aliases: ['CVE-2020-1', 'CVE-2020-2'], summary: 'a "tricky", multi\nline summary', severity: 'high' },
      ]),
    ]);
    const row = inventoryToCsv(inv).trimEnd().split('\r\n')[1]!;
    expect(row).toContain('CVE-2020-1;CVE-2020-2'); // joined with ;
    expect(row).toContain('"a ""tricky"", multi\nline summary"'); // quoted + doubled quotes
    expect(row).toContain(',dev,yes,,'); // scope=dev, direct=yes, empty fixed
  });

  it('falls back to the OSV id when there is no CVE alias', () => {
    const inv = inventory([dep('ws', '8.0.0', 'prod', false, [{ osvId: 'GHSA-only', aliases: [], summary: 's', severity: 'low' }])]);
    expect(inventoryToCsv(inv)).toContain('GHSA-only,GHSA-only,ws,8.0.0,low');
  });
});
