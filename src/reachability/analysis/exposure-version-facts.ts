import semver from 'semver';

/**
 * VERSION FACTS for the exposure detectors.
 *
 * A detector knows HOW to read a project (files, a parsed config). What it must
 * not know is in which releases a framework behaviour holds — "does
 * `images.unoptimized` turn the image endpoint off?", "which bundler does
 * `next build` default to?". Those answers changed across releases, one was
 * wrong while it lived in code (round 4, item 4b), and they belong with the
 * advisory: in the SPEC, under `exposure.when`:
 *
 *   exposure:
 *     all: [image-optimizer]
 *     when:
 *       image-optimizer:
 *         - { versions: "<13.1.0",          facts: { unoptimized-disables-optimizer: false, export-disables-optimizer: false } }
 *         - { versions: ">=13.1.0 <13.2.4", facts: { unoptimized-disables-optimizer: true,  export-disables-optimizer: false } }
 *         - { versions: ">=13.2.4",         facts: { unoptimized-disables-optimizer: true,  export-disables-optimizer: true } }
 *
 * `versions` is a semver range over the INSTALLED framework version; the first
 * condition it satisfies answers. This module is the only place a version is
 * compared. CONSERVATIVE FALLBACK: no data for the feature, an installed version
 * no condition covers, or an unreadable version → the fact is `undefined`, and
 * the detector must answer `unknown` — never not-exposed.
 *
 * The vocabulary below is what a spec may state; the schema validates against it.
 */
export const VERSION_FACTS: Record<string, Record<string, 'boolean' | readonly string[]>> = {
  'image-optimizer': {
    /** `images.unoptimized: true` makes /_next/image answer 404. */
    'unoptimized-disables-optimizer': 'boolean',
    /** `output: 'export'` makes /_next/image answer 404. */
    'export-disables-optimizer': 'boolean',
  },
  'unpinned-host': {
    /** `next start` / standalone fix the origin themselves instead of trusting the Host header. */
    'start-pins-host': 'boolean',
  },
  'webpack-build': { 'default-bundler': ['webpack', 'turbopack'] },
  'turbopack-build': { 'default-bundler': ['webpack', 'turbopack'] },
};

export interface VersionCondition {
  /** Semver range over the installed version of the spec's package. */
  versions: string;
  facts: Record<string, boolean | string>;
  /** Where the fact comes from (tag, file:line, advisory text). Prose only. */
  note?: string;
}

/** `exposure.when`: per feature, the conditions in the order they are tried. */
export type ExposureWhen = Record<string, VersionCondition[]>;

/** What a detector is handed: the facts that hold for the installed version. */
export interface VersionFacts {
  /** The installed version, for evidence text only. Never compare it. */
  installed?: string;
  /** The fact's value for the installed version, or `undefined` when the spec data does not cover it. */
  get(name: string): boolean | string | undefined;
  /** One sentence for the `unknown` a missing fact produces. */
  missing(name: string): string;
}

export function versionFactsFor(conditions: VersionCondition[] | undefined, installed: string | undefined): VersionFacts {
  const parsed = installed ? semver.parse(installed) : null;
  const hit = parsed
    ? (conditions ?? []).find((c) => semver.validRange(c.versions) && semver.satisfies(parsed, c.versions, { includePrerelease: true }))
    : undefined;
  return {
    ...(installed ? { installed } : {}),
    get: (name) => hit?.facts[name],
    missing: (name) =>
      !installed
        ? `the installed version could not be read, and "${name}" depends on it`
        : !conditions?.length
          ? `the advisory's spec carries no version data for "${name}" (exposure.when)`
          : !hit
            ? `no version condition in the advisory's spec covers the installed ${installed} ("${name}")`
            : `the condition covering ${installed} (${hit.versions}) does not state "${name}"`,
  };
}

/** Schema-level validation of `exposure.when`; returns problems, empty when valid. */
export function validateWhen(when: ExposureWhen, features: readonly string[]): string[] {
  const out: string[] = [];
  for (const [feature, conditions] of Object.entries(when)) {
    const vocab = VERSION_FACTS[feature];
    if (!features.includes(feature)) out.push(`exposure.when names "${feature}", which is not in exposure.all / exposure.any`);
    if (!vocab) {
      out.push(`exposure.when."${feature}": this feature has no version-dependent fact (known: ${Object.keys(VERSION_FACTS).join(', ')})`);
      continue;
    }
    for (const c of conditions) {
      if (!semver.validRange(c.versions)) out.push(`exposure.when."${feature}": "${c.versions}" is not a semver range`);
      for (const [name, value] of Object.entries(c.facts)) {
        const kind = vocab[name];
        if (!kind) out.push(`exposure.when."${feature}": unknown fact "${name}" (known: ${Object.keys(vocab).join(', ')})`);
        else if (kind === 'boolean' ? typeof value !== 'boolean' : !(typeof value === 'string' && kind.includes(value)))
          out.push(`exposure.when."${feature}".${name}: expected ${kind === 'boolean' ? 'true or false' : kind.join(' | ')}, got ${JSON.stringify(value)}`);
      }
    }
  }
  return out;
}

/** The features whose detector consults a version fact. */
export const VERSION_DEPENDENT_FEATURES = Object.keys(VERSION_FACTS);
