/**
 * The canonical public "descriptive page" for an advisory id, opened when the
 * user clicks a CVE/GHSA badge. CVE → NIST NVD, GHSA → GitHub Advisory Database,
 * anything else (OSV ecosystem ids: GO-, PYSEC-, RUSTSEC-, …) → osv.dev.
 */
export function advisoryUrl(id: string): string {
  const v = id.trim();
  if (/^CVE-/i.test(v)) return `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(v)}`;
  if (/^GHSA-/i.test(v)) return `https://github.com/advisories/${encodeURIComponent(v)}`;
  return `https://osv.dev/vulnerability/${encodeURIComponent(v)}`;
}
