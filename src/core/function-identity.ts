/**
 * FunctionIdentity — SHARED function-identity schema.
 *
 * This is the single most important cross-cutting type in the project. It is
 * used by Stage 1 (inventory) and Stage 2 (reachability) of THIS tool, and the
 * SECOND tool (a runtime Babel tracer, out of scope here) will emit the exact
 * same shape so that "called at runtime" can be overlaid on top of "statically
 * reachable". Any change to this schema is a breaking change for both tools and
 * must be coordinated.
 *
 * Stability requirements (so static and runtime identities line up):
 *  - `file` is ALWAYS relative to the owning package's root (the directory that
 *    contains its package.json), using POSIX separators. Never an absolute path
 *    and never relative to the analysis CWD — those differ between a static run
 *    and a runtime run.
 *  - `package` / `version` come from the resolved dependency tree. Application
 *    code (the target app itself) uses the sentinels below.
 */
export const APP_PACKAGE_SENTINEL = '<app>';
export const APP_VERSION_SENTINEL = '0.0.0-local';
export const ANONYMOUS_FUNCTION = '<anonymous>';
export const UNKNOWN_LINE = -1;

export interface FunctionIdentity {
  /** npm package name, or `<app>` for the analyzed application's own code. */
  package: string;
  /** Resolved version from the lockfile, or `0.0.0-local` for app code. */
  version: string;
  /** Path relative to the owning package root, POSIX separators. */
  file: string;
  /** Declared function/method name, or `<anonymous>` when not nameable. */
  functionName: string;
  /** 1-based declaration line, or -1 (UNKNOWN_LINE) when unknown. */
  line: number;
}

/**
 * Canonical string key for a FunctionIdentity. Used to compare / index / overlay
 * identities across the static tool and the future runtime tool. The format is
 * intentionally simple and human-readable; treat it as opaque when comparing.
 */
export function functionKey(id: FunctionIdentity): string {
  return `${id.package}@${id.version}:${id.file}#${id.functionName}:${id.line}`;
}

export function functionIdentityEquals(a: FunctionIdentity, b: FunctionIdentity): boolean {
  return functionKey(a) === functionKey(b);
}
