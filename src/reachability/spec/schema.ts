import { z } from 'zod';

/**
 * Vulnerable-function specification (Stage 2 input).
 *
 * Each entry identifies the vulnerable API of a library, curated manually for
 * the MVP (we do NOT auto-extract from patches). `apiPattern` uses Jelly's
 * access-path detection-pattern DSL, which Marabou feeds straight into Jelly's
 * vulnerability/pattern-matching mode rather than reimplementing the query.
 *
 * Pattern DSL (Jelly "tapir" detection patterns), examples:
 *   - "call <lodash>.template"      a call to the `template` member of lodash
 *   - "read <lodash>.template"      a read of the `template` member
 *   - "write <express>.foo"         a write to a member
 *   - "import <semver>"             importing the package at all
 *   - "call <pkg>.a.b"              nested member call
 *   `<glob>` is a package name glob (the import access path).
 */
export const apiPatternSchema = z
  .string()
  .min(1)
  .describe('A Jelly access-path detection pattern, e.g. "call <lodash>.template".');

/**
 * Optional per-spec user-input source override for the taint (data-flow) pass.
 * Augments the built-in React Native source taxonomy: pin an exact origin by
 * identifier name (and optionally file/line) that should be treated as
 * user-controlled for THIS advisory.
 */
export const taintSourceSchema = z
  .object({
    /** File basename or path suffix to scope the match. */
    file: z.string().optional(),
    /** 1-based line to disambiguate. */
    line: z.number().int().positive().optional(),
    /** Identifier / parameter name to treat as a user-input source. */
    identifier: z.string().optional(),
    /** Human label. */
    label: z.string().optional(),
  })
  .strict();

/**
 * App-local HTTP-client / wrapper method that FORWARDS its argument to the
 * vulnerable API (e.g. `Api(baseURL).GET(url)` where `GET` is `axios.get`). The
 * taint pass anchors an extra sink on the wrapper call's argument — app code
 * reachable from user input — bridging the factory/dynamic-dispatch indirection
 * Jelly can't trace. Curated per spec; only ever ADDS reachable sinks (never
 * hides one), so it stays over-approximation-safe.
 */
export const sinkAliasSchema = z
  .object({
    /** Wrapper method name matched on `<receiver>.<method>(...)` in app code. */
    method: z.string().min(1),
    /** Which argument carries the tainted value (0-based). Default 0. */
    arg: z.number().int().nonnegative().optional(),
    /** Optional: restrict to this receiver identifier (e.g. `Api`). */
    receiver: z.string().optional(),
    /** Optional: restrict to a file basename/suffix. */
    file: z.string().optional(),
  })
  .strict();

/**
 * A hook/factory whose RETURN VALUE is the vulnerable callable — the sink is a
 * call of the returned binding, not the factory call itself. E.g. React Router's
 * `const navigate = useNavigate(); navigate(userInput)`: the factory (`useNavigate`)
 * takes no tainted argument, but the value it returns is called with one. Jelly's
 * access-path match lands on the factory call (no arg), so the taint pass instead
 * binds the returned variable and anchors a sink on ITS calls. Generic across any
 * `const x = factory(); x(arg)` pattern. Only ADDS sinks — over-approximation-safe.
 */
export const returnedSinkSchema = z
  .object({
    /** Factory/hook name matched on `const x = factory()` (bare or `ns.factory()`,
     *  including the compiled `(0, _m.factory)()` interop form). */
    factory: z.string().min(1),
    /** Which argument of the RETURNED callable carries user input (0-based). Default 0. */
    arg: z.number().int().nonnegative().optional(),
  })
  .strict();

/**
 * Framework conventions Marabou can detect in a project (for `requiresFeature`).
 * `middleware` = a Next.js `middleware.ts`; `server-actions` = a `'use server'`
 * directive; `ssr` = a `getServerSideProps`/`getStaticProps` export; `app-router`
 * = an `app/` route dir. Detected by `detectProjectFeatures` (project-features.ts).
 */
export const PROJECT_FEATURES = ['middleware', 'server-actions', 'ssr', 'app-router'] as const;
export type ProjectFeature = (typeof PROJECT_FEATURES)[number];

export const vulnerableFunctionSpecSchema = z
  .object({
    /** Advisory identifier (GHSA / OSV / CVE). Used as the Jelly vulnerability id. */
    advisoryId: z.string().min(1),
    /** Cross-references (typically CVE ids). */
    aliases: z.array(z.string()).default([]),
    /** npm package the vulnerable API belongs to. */
    package: z.string().min(1),
    /**
     * Semver range of AFFECTED versions (e.g. "<4.17.21", ">=1.0.0 <1.2.3").
     * Marabou gates applicability by checking the installed version against
     * this range; only matching packages are sent to Jelly.
     */
    versionRange: z.string().min(1),
    /** One or more access-path patterns identifying the vulnerable API. */
    apiPattern: z.union([apiPatternSchema, z.array(apiPatternSchema).min(1)]),
    /** Optional human-readable symbol description. */
    vulnerableSymbol: z.string().optional(),
    /**
     * Optional rich, human-readable description of the vulnerability — the full
     * CVE/advisory prose (what the flaw is, how it is triggered, impact, how to
     * assess reachability). Surfaced verbatim on the finding's "inspect" card so
     * the analyst can read and understand it without leaving the tool. Free-form
     * text; newlines/paragraphs are preserved when rendered. Purely informational
     * — it never affects the verdict or matching.
     */
    description: z.string().optional(),
    /** Optional free-form notes. */
    notes: z.string().optional(),
    /**
     * Optional user-input source overrides for the taint pass (augment the
     * built-in RN taxonomy). Only consulted when `--taint` is enabled.
     */
    sources: z.array(taintSourceSchema).optional(),
    /**
     * Optional app-local wrapper methods that forward user input to the
     * vulnerable API (see `sinkAliasSchema`). Only consulted when `--taint` runs.
     */
    sinkAliases: z.array(sinkAliasSchema).optional(),
    /**
     * Optional hook/factory calls whose RETURNED value is the vulnerable callable
     * (see `returnedSinkSchema`) — e.g. `useNavigate()`. Only consulted with `--taint`.
     */
    returnedSinks: z.array(returnedSinkSchema).optional(),
    /**
     * Optional FEATURE GATE for framework-runtime advisories whose affected surface
     * is a project CONVENTION (not an importable module the apiPattern can match) —
     * e.g. a Next.js middleware bypass only matters if the app HAS `middleware.ts`, a
     * server-action flaw only if it uses `'use server'`. The finding is kept only
     * when the project uses the named feature (`detectProjectFeatures`); it is treated
     * as NOT-APPLICABLE otherwise. Over-approximation-safe: a finding is dropped ONLY
     * when the feature is confidently ABSENT — never when detection couldn't run.
     * Purely a RELEVANCE gate; it never changes the reachability verdict.
     */
    requiresFeature: z.enum(PROJECT_FEATURES).optional(),
    /**
     * Marks the spec as PACKAGE-LEVEL / informational: detection is by presence
     * (`import`/`read`/`component`), not a taint-traceable `call` sink, so the
     * finding can only be reachability-classified — taint can never CONFIRM it.
     * Used to visually separate these from exploitable-flow findings. When
     * omitted it is DERIVED (see `specIsInformational`): a spec with no `call`
     * pattern is informational by default; set it explicitly to override.
     */
    informational: z.boolean().optional(),
  })
  .strict();

export const specFileSchema = z.array(vulnerableFunctionSpecSchema).min(1);

export type VulnerableFunctionSpec = z.infer<typeof vulnerableFunctionSpecSchema>;

/** Normalize `apiPattern` to an array. */
export function specPatterns(spec: VulnerableFunctionSpec): string[] {
  return Array.isArray(spec.apiPattern) ? spec.apiPattern : [spec.apiPattern];
}

/**
 * Whether a spec is PACKAGE-LEVEL / informational: its explicit `informational`
 * flag if set, else derived — TRUE when none of its `apiPattern`s is a `call`
 * (only `import`/`read`/`write`/`component` presence signals, which reachability
 * can classify but taint can never confirm).
 */
export function specIsInformational(spec: VulnerableFunctionSpec): boolean {
  if (typeof spec.informational === 'boolean') return spec.informational;
  return !specPatterns(spec).some((p) => p.trim().startsWith('call '));
}
