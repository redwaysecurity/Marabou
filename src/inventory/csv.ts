import type { InventoryReport, Severity } from '../core/index.js';

const SEV_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 };

/** RFC-4180 field: quote when it contains a comma/quote/newline; double inner quotes. */
function csvField(value: string): string {
  return /[",\r\n]/.test(value) ? `"${value.replace(/"/g, '""')}"` : value;
}

const COLUMNS = [
  'cve',
  'advisory',
  'package',
  'version',
  'severity',
  'scope',
  'direct',
  'fixed',
  'summary',
  'advisory_url',
] as const;

interface CveRow {
  cve: string;
  advisory: string;
  package: string;
  version: string;
  severity: Severity;
  scope: string;
  direct: string;
  fixed: string;
  summary: string;
  advisory_url: string;
}

/**
 * Flatten a Stage-1 inventory report to CSV — ONE ROW per (package version ×
 * advisory) identified in the scan. `cve` is the advisory's CVE alias(es) (or the
 * OSV/GHSA id when there is no CVE). Rows are ordered most-severe first, then by
 * package, so the CSV is prioritization-ready. RFC-4180, CRLF line endings.
 */
export function inventoryToCsv(report: InventoryReport): string {
  const rows: CveRow[] = [];
  for (const dep of report.dependencies) {
    for (const v of dep.vulnerabilities) {
      const cves = v.aliases.filter((a) => /^CVE-/i.test(a));
      const fixed = [
        ...new Set(
          v.affectedRanges
            .filter((r) => !r.package || r.package === dep.name)
            .map((r) => r.fixed)
            .filter((f): f is string => Boolean(f)),
        ),
      ].join(';');
      rows.push({
        cve: cves.length > 0 ? cves.join(';') : v.osvId,
        advisory: v.osvId,
        package: dep.name,
        version: dep.version,
        severity: v.severity ?? 'unknown',
        scope: dep.scope,
        direct: dep.isDirect ? 'yes' : 'no',
        fixed,
        summary: v.summary,
        advisory_url: v.osvId.startsWith('GHSA-')
          ? `https://github.com/advisories/${v.osvId}`
          : `https://osv.dev/vulnerability/${v.osvId}`,
      });
    }
  }
  rows.sort(
    (a, b) =>
      SEV_RANK[b.severity] - SEV_RANK[a.severity] ||
      a.package.localeCompare(b.package) ||
      a.advisory.localeCompare(b.advisory),
  );
  const lines = [COLUMNS.join(',')];
  for (const r of rows) lines.push(COLUMNS.map((c) => csvField(String(r[c]))).join(','));
  return lines.join('\r\n') + '\r\n';
}
