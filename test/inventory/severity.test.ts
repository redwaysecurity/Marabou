import { describe, expect, it } from 'vitest';
import {
  cvss3BaseScore,
  normalizeSeverityLabel,
  severityFromOsv,
  severityFromScore,
} from '../../src/inventory/osv/severity.js';

describe('severity parsing', () => {
  it('normalizes qualitative labels', () => {
    expect(normalizeSeverityLabel('CRITICAL')).toBe('critical');
    expect(normalizeSeverityLabel('High')).toBe('high');
    expect(normalizeSeverityLabel('MODERATE')).toBe('medium');
    expect(normalizeSeverityLabel('medium')).toBe('medium');
    expect(normalizeSeverityLabel('low')).toBe('low');
    expect(normalizeSeverityLabel('bogus')).toBe('unknown');
  });

  it('bands a CVSS score', () => {
    expect(severityFromScore(9.8)).toBe('critical');
    expect(severityFromScore(7.0)).toBe('high');
    expect(severityFromScore(5.5)).toBe('medium');
    expect(severityFromScore(2.1)).toBe('low');
    expect(severityFromScore(0)).toBe('unknown');
  });

  it('computes the CVSS v3.1 base score from a vector (matches NVD)', () => {
    // minimist prototype pollution — 9.8 CRITICAL
    expect(cvss3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')).toBe(9.8);
    // node-tar hardlink traversal (CVE-2026-24842) — 8.2 HIGH (scope changed)
    expect(cvss3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N')).toBe(8.2);
    // non-v3 vectors are not handled here → null
    expect(cvss3BaseScore('CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:H/SA:N')).toBeNull();
    expect(cvss3BaseScore('nonsense')).toBeNull();
  });

  it('severityFromOsv prefers the qualitative label, falls back to CVSS v3', () => {
    // GHSA form: qualitative label present (even with a v4 vector) → use the label.
    expect(
      severityFromOsv({
        database_specific: { severity: 'CRITICAL' },
        severity: [{ type: 'CVSS_V4', score: 'CVSS:4.0/AV:N/...' }],
      }),
    ).toBe('critical');
    // No label → compute from the CVSS v3 vector.
    expect(
      severityFromOsv({ severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }] }),
    ).toBe('critical');
    // Neither usable → unknown.
    expect(severityFromOsv({})).toBe('unknown');
    expect(severityFromOsv({ severity: [{ type: 'CVSS_V4', score: 'CVSS:4.0/AV:N' }] })).toBe('unknown');
  });
});
