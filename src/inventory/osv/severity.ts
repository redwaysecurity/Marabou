import type { Severity } from '../../core/index.js';

/** Map a qualitative label (OSV `database_specific.severity`, CVSS bands) to a level. */
export function normalizeSeverityLabel(label: string): Severity {
  switch (label.trim().toUpperCase()) {
    case 'CRITICAL':
      return 'critical';
    case 'HIGH':
      return 'high';
    case 'MODERATE':
    case 'MEDIUM':
      return 'medium';
    case 'LOW':
      return 'low';
    default:
      return 'unknown';
  }
}

/** CVSS qualitative bands (v3/v4 share the same thresholds). */
export function severityFromScore(score: number): Severity {
  if (score >= 9.0) return 'critical';
  if (score >= 7.0) return 'high';
  if (score >= 4.0) return 'medium';
  if (score > 0) return 'low';
  return 'unknown';
}

const AV: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const AC: Record<string, number> = { L: 0.77, H: 0.44 };
const UI: Record<string, number> = { N: 0.85, R: 0.62 };
const CIA: Record<string, number> = { H: 0.56, L: 0.22, N: 0 };
const PR_U: Record<string, number> = { N: 0.85, L: 0.62, H: 0.27 };
const PR_C: Record<string, number> = { N: 0.85, L: 0.68, H: 0.5 };

const roundUp1 = (x: number): number => Math.ceil(x * 10) / 10;

/**
 * Compute the CVSS v3.0/3.1 BASE score from a vector string
 * (`CVSS:3.1/AV:N/AC:L/...`). Returns null for non-v3 vectors or missing metrics.
 * Used only as a fallback when OSV omits the qualitative severity label.
 */
export function cvss3BaseScore(vector: string): number | null {
  if (!/^CVSS:3\.[01]\//.test(vector)) return null;
  const m: Record<string, string> = {};
  for (const part of vector.split('/').slice(1)) {
    const [k, v] = part.split(':');
    if (k && v) m[k] = v;
  }
  const scope = m.S; // U (unchanged) | C (changed)
  const pr = (scope === 'C' ? PR_C : PR_U)[m.PR ?? ''];
  const av = AV[m.AV ?? ''];
  const ac = AC[m.AC ?? ''];
  const ui = UI[m.UI ?? ''];
  const c = CIA[m.C ?? ''];
  const i = CIA[m.I ?? ''];
  const a = CIA[m.A ?? ''];
  if ([av, ac, pr, ui, c, i, a].some((x) => x === undefined) || (scope !== 'U' && scope !== 'C')) {
    return null;
  }
  const iss = 1 - (1 - c!) * (1 - i!) * (1 - a!);
  const impact =
    scope === 'U' ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  if (impact <= 0) return 0;
  const exploitability = 8.22 * av! * ac! * pr! * ui!;
  const raw = scope === 'U' ? impact + exploitability : 1.08 * (impact + exploitability);
  return roundUp1(Math.min(raw, 10));
}

/** Raw OSV severity fields we consume for prioritization. */
export interface OsvSeverityFields {
  severity?: Array<{ type?: string; score?: string }>;
  database_specific?: { severity?: string };
}

/**
 * Distill an OSV record's severity to a level. Prefers the qualitative
 * `database_specific.severity` (present on GitHub/GHSA npm advisories), then
 * falls back to computing the CVSS v3 base score; `unknown` if neither is usable.
 */
export function severityFromOsv(raw: OsvSeverityFields): Severity {
  const label = raw.database_specific?.severity;
  if (label) {
    const level = normalizeSeverityLabel(label);
    if (level !== 'unknown') return level;
  }
  for (const s of raw.severity ?? []) {
    if (!s.score) continue;
    const score = cvss3BaseScore(s.score);
    if (score !== null) return severityFromScore(score);
  }
  return 'unknown';
}
