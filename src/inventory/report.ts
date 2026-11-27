import type { InventoryReport, SpecCoverage } from '../core/index.js';
import { c } from '../util/colors.js';

/**
 * The spec-coverage alert: advisories OSV found that NO spec can answer.
 *
 * This is the loudest thing in the report on purpose. An uncovered advisory is
 * absent from every reachability report, and absence there is indistinguishable
 * from "analyzed and fine" — the one failure mode this tool exists to prevent.
 */
function formatSpecCoverage(cov: SpecCoverage): string[] {
  const lines: string[] = [];
  const { total, covered, gaps } = cov;
  if (total === 0) return lines;

  if (gaps.length === 0) {
    lines.push(`  ${c.dim('Spec coverage')} ${c.green(`${covered}/${total} advisories`)}`);
    return lines;
  }

  const noSpec = gaps.filter((g) => g.reason === 'no-spec').length;
  const mismatch = gaps.length - noSpec;
  lines.push(
    `  ${c.dim('Spec coverage')} ${c.bold(c.yellow(`${covered}/${total} advisories`))} ` +
      c.dim(`— ${gaps.length} NOT covered`),
  );
  lines.push('');
  lines.push(
    c.bold(c.yellow('⚠ SPEC GAP')) +
      c.dim(` — ${gaps.length} advisor${gaps.length === 1 ? 'y has' : 'ies have'} no usable spec`) +
      (mismatch > 0 ? c.dim(` (${noSpec} missing, ${mismatch} version-mismatched)`) : ''),
  );
  lines.push(
    c.dim(
      '  These will NOT appear in any reachability report — an absent finding reads the\n' +
        '  same as a safe one. Write a spec (or widen its versionRange) to close each gap.',
    ),
  );
  lines.push('');
  for (const g of gaps) {
    const id = g.cve ? `${g.advisoryId} ${c.dim(`(${g.cve})`)}` : g.advisoryId;
    const tags = `${g.isDirect ? 'direct' : 'transitive'}, ${g.scope}`;
    lines.push(
      `  ${sevDot(g.severity)} ${c.bold(g.package)}${c.dim('@' + g.versions.join(','))}  ` +
        `${c.yellow(id)}  ${c.dim(`[${tags}]`)}`,
    );
    lines.push(`      ${c.gray(truncate(g.summary, 88))}`);
    if (g.reason === 'version-mismatch') {
      lines.push(
        `      ${c.dim('spec exists but its range excludes the installed version:')} ` +
          c.dim((g.specVersionRanges ?? []).join(' | ')),
      );
    }
  }
  lines.push('');
  lines.push(c.dim('  Scaffold the missing ones:  marabou gen-specs <project> -o specs.yaml'));
  return lines;
}

/** Severity marker — colored so the worst gaps are findable by eye. */
function sevDot(sev: string): string {
  if (sev === 'critical' || sev === 'high') return c.red('●');
  if (sev === 'medium') return c.yellow('●');
  if (sev === 'low') return c.gray('●');
  return c.dim('○');
}

/** Render a human-readable, colored summary of an InventoryReport. */
export function formatInventorySummary(report: InventoryReport): string {
  const lines: string[] = [];
  lines.push(c.bold('Marabou · inventory report'));
  lines.push('');
  lines.push(`  ${c.dim('Project')}       ${report.project}`);
  lines.push(`  ${c.dim('Lockfile')}      ${report.lockfileType}`);
  lines.push(`  ${c.dim('Dependencies')}  ${report.dependencyCount} ${c.dim('(prod+dev)')}`);
  lines.push(
    `  ${c.dim('Vulnerable')}    ${
      report.vulnerableCount > 0
        ? c.bold(c.red(String(report.vulnerableCount)))
        : c.green('0')
    }`,
  );
  if (report.specCoverage) lines.push(...formatSpecCoverage(report.specCoverage));
  // Printed with the counts, ABOVE the findings: this is a statement about what
  // the numbers could not see, so it has to arrive before they are read.
  const unresolved = report.unresolvedDescriptors ?? [];
  if (unresolved.length > 0) {
    lines.push('');
    lines.push(
      `  ${c.yellow('!')} ${c.bold(String(unresolved.length))} declared dependenc` +
        `${unresolved.length === 1 ? 'y is' : 'ies are'} MISSING from this inventory ` +
        c.dim(`(unresolved in the ${report.lockfileType} lockfile)`),
    );
    for (const u of unresolved.slice(0, 8)) {
      lines.push(`      ${c.dim('•')} ${u.name}${c.dim('@' + u.range)}`);
    }
    if (unresolved.length > 8) lines.push(c.dim(`      … +${unresolved.length - 8} more`));
    lines.push(
      c.dim('      A CVE in one of these is not reported — run an install so the lockfile'),
    );
    lines.push(c.dim('      matches package.json, then scan again.'));
  }
  lines.push(c.dim('─'.repeat(60)));

  const vulnerable = report.dependencies
    .filter((d) => d.vulnerabilities.length > 0)
    .sort((a, b) => b.vulnerabilities.length - a.vulnerabilities.length);

  if (vulnerable.length === 0) {
    lines.push(c.green('No known vulnerabilities found.'));
    return lines.join('\n');
  }

  for (const dep of vulnerable) {
    const tag = dep.isDirect ? 'direct' : 'transitive';
    const n = dep.vulnerabilities.length;
    lines.push(
      `${c.bold(dep.name)}${c.dim('@' + dep.version)}  ` +
        `${c.dim(`[${tag}, ${dep.scope}]`)}  ${c.red(`${n} vuln${n === 1 ? '' : 's'}`)}`,
    );
    for (const v of dep.vulnerabilities) {
      const cve = v.aliases.find((a) => a.startsWith('CVE-'));
      const id = cve ? `${v.osvId} ${c.dim(`(${cve})`)}` : v.osvId;
      lines.push(`   ${c.dim('•')} ${c.yellow(id)}${c.dim(':')} ${c.gray(truncate(v.summary, 90))}`);
    }
    lines.push('');
  }
  return lines.join('\n').trimEnd();
}

function truncate(s: string, max: number): string {
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}
