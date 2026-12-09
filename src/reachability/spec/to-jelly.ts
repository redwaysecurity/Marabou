import { specPatterns, type VulnerableFunctionSpec } from './schema.js';

/**
 * One entry in a Jelly vulnerability file (the `-v` input). Mirrors Jelly's
 * `typings/vulnerabilities` shape (the `osv` + `patterns` variant).
 */
export interface JellyVulnerability {
  osv: {
    id: string;
    affected: Array<{
      package: { name: string };
      ranges: Array<{ events: Array<{ introduced?: string; fixed?: string }> }>;
    }>;
  };
  patterns: string[];
}

/**
 * Convert curated specs into a Jelly vulnerability file plus a map from the
 * Jelly id back to the originating spec.
 *
 * Marabou pre-filters specs by the installed version (see version-gating in the
 * orchestrator), so here we hand Jelly a permissive `introduced: "0"` range: its
 * job is only to (a) confirm the package is present and (b) pattern-match the
 * vulnerable API. Precise version applicability is decided by Marabou.
 *
 * A unique synthetic id (`m0`, `m1`, …) is used as the Jelly vulnerability id so
 * two specs that share an advisoryId/package never collide in `matches.json`.
 */
/** The packages a spec's patterns name (`<@babel/core>.x` → `@babel/core`, `<lodash/{a,b}>` → `lodash`). */
export function patternPackages(spec: VulnerableFunctionSpec): string[] {
  const out = new Set<string>();
  for (const p of specPatterns(spec)) {
    for (const m of p.matchAll(/<([^<>]+)>/g)) {
      const glob = m[1]!.trim();
      if (/[*{]/.test(glob.split('/')[0]!) || (glob.startsWith('@') && /[*{]/.test(glob.split('/').slice(0, 2).join('/')))) continue; // a globbed NAME: leave it to the spec's package
      const parts = glob.split('/');
      out.add(glob.startsWith('@') ? `${parts[0]}/${parts[1] ?? ''}` : parts[0]!);
    }
  }
  return [...out];
}

/**
 * The OTHER packages a spec's patterns name, declared affected so Jelly's module
 * filter lets their matches through. Empty for a spec with an exclusion pattern:
 * there a wider filter is not monotone.
 */
export function crossPackageAffected(spec: VulnerableFunctionSpec): string[] {
  if (specPatterns(spec).some((p) => p.includes('\\'))) return [];
  return patternPackages(spec).filter((p) => p !== spec.package);
}

export function specsToJellyVulnFile(specs: VulnerableFunctionSpec[]): {
  vulnFile: JellyVulnerability[];
  idToSpec: Map<string, VulnerableFunctionSpec>;
} {
  const vulnFile: JellyVulnerability[] = [];
  const idToSpec = new Map<string, VulnerableFunctionSpec>();

  specs.forEach((spec, i) => {
    const jellyId = `m${i}`;
    idToSpec.set(jellyId, spec);
    vulnFile.push({
      osv: {
        id: jellyId,
        // Jelly gates a vulnerability's matches by its affected packages (the module
        // filter in `patternMatch`: a glob match is kept only when its module's
        // package is one of them). A spec may name ANOTHER package in a pattern —
        // the @babel/traverse advisory is reached through `call <@babel/core>.transform*`,
        // react-router's through `<react-router-dom>` — and those matches were
        // filtered out, so the pattern could never fire. Every package a pattern
        // names is declared affected; the version gate stays Marabou's, on
        // `spec.package`.
        //
        // This can only ADD matches: the filter is a disjunction over the affected
        // packages and the matcher uses it in one place, to keep glob matches. The
        // one construct where a wider filter could REMOVE a match is an exclusion
        // (`a \\ b`: more `b` matches, fewer results), so a spec that uses one
        // keeps its own package only (`crossPackageAffected`).
        affected: [spec.package, ...crossPackageAffected(spec)].map((name) => ({
          package: { name },
          ranges: [{ events: [{ introduced: '0' }] }],
        })),
      },
      patterns: specPatterns(spec),
    });
  });

  return { vulnFile, idToSpec };
}
