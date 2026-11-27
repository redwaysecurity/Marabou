/** Base class for all Marabou-thrown errors, so the CLI can format them nicely. */
export class MarabouError extends Error {
  constructor(
    message: string,
    /** Optional remediation hint shown to the user. */
    readonly hint?: string,
    options?: ErrorOptions,
  ) {
    super(message, options);
    this.name = new.target.name;
  }
}

/** Lockfile missing, unsupported, or malformed. */
export class LockfileError extends MarabouError {}

/** OSV.dev API unreachable or returned an unexpected payload. */
export class OsvError extends MarabouError {}

/** Jelly not installed or failed to run (Stage 2). */
export class JellyError extends MarabouError {}

/** A capability that is planned but not implemented yet (e.g. yarn/pnpm). */
export class NotImplementedError extends MarabouError {}
