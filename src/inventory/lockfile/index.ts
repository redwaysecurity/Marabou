import {
  LockfileError,
  type NormalizedDependency,
  type UnresolvedDescriptor,
} from '../../core/index.js';
import {
  findLockfile,
  type LockfileParser,
  type LockfileType,
} from './parser.js';
import { NpmLockfileParser } from './npm-parser.js';
import { YarnLockfileParser } from './yarn-parser.js';
import { PnpmLockfileParser } from './pnpm-parser.js';

export * from './parser.js';
export { NpmLockfileParser } from './npm-parser.js';
export { YarnLockfileParser } from './yarn-parser.js';
export { PnpmLockfileParser } from './pnpm-parser.js';

/** Registry of available parsers, keyed by ecosystem. */
const PARSERS: Record<LockfileType, () => LockfileParser> = {
  npm: () => new NpmLockfileParser(),
  yarn: () => new YarnLockfileParser(),
  pnpm: () => new PnpmLockfileParser(),
};

/**
 * Locate the lockfile governing `projectPath` (its own, or a monorepo workspace
 * root above it) and parse it into normalized deps. Returns the deps and the
 * ecosystem. For a monorepo sub-package, the workspace-root lockfile is used with
 * the sub-package's importer path (pnpm) — so analyzing `<repo>/apps/web` works
 * even though the lockfile lives at `<repo>/`.
 */
export async function parseLockfile(
  projectPath: string,
): Promise<{
  type: LockfileType;
  dependencies: NormalizedDependency[];
  /** Declared edges the parser could not resolve — a HOLE in the inventory. */
  unresolved: UnresolvedDescriptor[];
}> {
  const { dir, type, importerPath } = await findLockfile(projectPath);
  const factory = PARSERS[type];
  if (!factory) {
    throw new LockfileError(`No parser registered for lockfile type "${type}".`);
  }
  const parser = factory();
  const dependencies = await parser.parse(dir, importerPath);
  // Read straight after `parse`: the instance is created just above, so this
  // can only ever hold this call's result.
  return { type, dependencies, unresolved: parser.unresolved ?? [] };
}
