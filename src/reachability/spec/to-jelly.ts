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
        affected: [
          {
            package: { name: spec.package },
            ranges: [{ events: [{ introduced: '0' }] }],
          },
        ],
      },
      patterns: specPatterns(spec),
    });
  });

  return { vulnFile, idToSpec };
}
