import semver from 'semver';
import { stringify as stringifyYaml } from 'yaml';
import type { InventoryReport, Vulnerability, VulnerableDependency } from '../core/index.js';

export interface GenSpecsOptions {
  /** Only include direct dependencies. */
  directOnly?: boolean;
  /** Exclude dev-only dependencies (reachability ships only prod code). */
  prodOnly?: boolean;
}

/** One entry of the generated scaffold — a superset of VulnerableFunctionSpec. */
interface ScaffoldEntry {
  advisoryId: string;
  aliases: string[];
  package: string;
  versionRange: string;
  vulnerableSymbol?: string;
  description?: string;
  apiPattern: string | string[];
  notes: string;
}

/**
 * HTTP-client libraries whose vulnerable surface is the REQUEST methods, and whose
 * apps configure an instance via a factory (`axios.create()`, `got.extend()`, …).
 * Jelly's access-path matcher only reaches those instance calls when the patterns
 * include the `<pkg>.<factory>().<method>` form — so for these packages we emit a
 * COMPLETE request-method + instance pattern set instead of the coarse `import`,
 * saving the analyst the refinement and catching configured clients out of the box.
 */
const CLIENT_FACTORY_LIBS: Record<string, { factory?: string }> = {
  axios: { factory: 'create' },
  apisauce: { factory: 'create' },
  ky: { factory: 'create' },
  got: { factory: 'extend' },
  superagent: {},
};
const HTTP_METHODS = ['request', 'get', 'post', 'put', 'patch', 'delete', 'head', 'options'];

/** Whether `pkg` is a known HTTP-client-factory library (richer default patterns). */
export function isClientFactoryLib(pkg: string): boolean {
  return pkg in CLIENT_FACTORY_LIBS;
}

/** The coarse-default apiPattern for a package — richer for known HTTP clients. */
export function apiPatternFor(pkg: string): string | string[] {
  const lib = CLIENT_FACTORY_LIBS[pkg];
  if (!lib) return `import <${pkg}>`;
  const direct = [`call <${pkg}>`, ...HTTP_METHODS.map((m) => `call <${pkg}>.${m}`)];
  const instance = lib.factory
    ? HTTP_METHODS.map((m) => `call <${pkg}>.${lib.factory}().${m}`)
    : [];
  return [...direct, ...instance];
}

/**
 * Build a semver range of AFFECTED versions from an advisory's OSV ranges, e.g.
 * `<4.17.19`, `>=1.0.0 <1.2.3`, `>=2.0.0 <=2.4.1`. Falls back to `*` when the
 * ranges are absent/unparseable (OSV already confirmed this version is affected,
 * so `*` is a safe over-approximation the user can tighten).
 */
export function versionRangeFromVuln(v: Vulnerability, pkg: string): string {
  // An advisory can list several packages (e.g. lodash + lodash-es + lodash.template);
  // keep only ranges for THIS package (or package-less ranges as a fallback).
  const own = v.affectedRanges.filter((r) => r.package === pkg);
  const ranges = own.length > 0 ? own : v.affectedRanges.filter((r) => r.package === undefined);

  const clauses: string[] = [];
  for (const r of ranges) {
    const intro = r.introduced && r.introduced !== '0' ? `>=${r.introduced}` : '';
    if (r.fixed) clauses.push([intro, `<${r.fixed}`].filter(Boolean).join(' '));
    else if (r.lastAffected) clauses.push([intro, `<=${r.lastAffected}`].filter(Boolean).join(' '));
    else if (intro) clauses.push(intro);
  }
  const range = clauses.length > 0 ? [...new Set(clauses)].join(' || ') : '*';
  return semver.validRange(range) ? range : '*';
}

function shouldInclude(dep: VulnerableDependency, opts: GenSpecsOptions): boolean {
  if (dep.vulnerabilities.length === 0) return false;
  if (opts.directOnly && !dep.isDirect) return false;
  if (opts.prodOnly && dep.scope !== 'prod') return false;
  return true;
}

/**
 * Turn an InventoryReport into a vulnerable-function spec SCAFFOLD (YAML).
 *
 * Everything derivable from the lockfile + OSV is pre-filled; the `apiPattern`
 * is a coarse default (`import <pkg>`, which matches importing the package) that
 * the user must REFINE to the specific vulnerable function for precise
 * reachability. We deliberately do NOT auto-extract the vulnerable function from
 * patches (out of scope) — this is a starting point, not a finished spec.
 */
export function generateSpecScaffold(report: InventoryReport, opts: GenSpecsOptions = {}): string {
  const deps = report.dependencies
    .filter((d) => shouldInclude(d, opts))
    .sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version));

  const entries: ScaffoldEntry[] = [];
  for (const dep of deps) {
    for (const v of dep.vulnerabilities) {
      const scope = `${dep.isDirect ? 'direct' : 'transitive'}, ${dep.scope}`;
      const ref = v.references.find((r) => /GHSA-|advisor|CVE/i.test(r.url))?.url ?? v.references[0]?.url;
      entries.push({
        advisoryId: v.osvId,
        aliases: v.aliases,
        package: dep.name,
        versionRange: versionRangeFromVuln(v, dep.name),
        ...(v.summary ? { vulnerableSymbol: v.summary } : {}),
        // Pre-fill the analyst-facing description with the full OSV advisory
        // prose when available (shown verbatim on the finding's inspect card).
        ...(v.details ? { description: v.details } : {}),
        apiPattern: apiPatternFor(dep.name),
        notes:
          (CLIENT_FACTORY_LIBS[dep.name]
            ? `apiPattern pre-filled with the HTTP-client request + instance (create()) ` +
              `methods — verify it covers this advisory's vulnerable surface. `
            : `TODO: refine apiPattern to the vulnerable function ` +
              `(e.g. "call <${dep.name}>.someMethod"). Coarse default matches importing the package. `) +
          `[${scope}${ref ? `; ref: ${ref}` : ''}]`,
      });
    }
  }

  const header = buildHeader(report, entries.length, opts);
  if (entries.length === 0) {
    return `${header}# No known vulnerabilities matched the selected dependencies.\n`;
  }
  return `${header}${stringifyYaml(entries, { lineWidth: 0 })}`;
}

function buildHeader(report: InventoryReport, count: number, opts: GenSpecsOptions): string {
  const scope = [opts.directOnly ? 'direct-only' : null, opts.prodOnly ? 'prod-only' : null]
    .filter(Boolean)
    .join(', ');
  return [
    `# Marabou spec scaffold — generated from the lockfile + OSV.dev.`,
    `# Project:   ${report.project}`,
    `# Generated: ${new Date().toISOString()}`,
    `# Entries:   ${count}${scope ? ` (${scope})` : ''}`,
    `#`,
    `# Each 'apiPattern' below is a COARSE default ("import <pkg>", matches importing`,
    `# the package). REFINE it to the specific vulnerable function for precise`,
    `# reachability, e.g.:  call <lodash>.template  |  call <minimist>  |  read <axios>.defaults`,
    `# (see the apiPattern DSL in the README). Prune entries you don't care about,`,
    `# and verify each versionRange against https://osv.dev.`,
    ``,
    ``,
  ].join('\n');
}
