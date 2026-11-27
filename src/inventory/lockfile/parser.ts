import { promises as fs } from 'node:fs';
import path from 'node:path';
import type { NormalizedDependency, UnresolvedDescriptor } from '../../core/index.js';
import { LockfileError } from '../../core/index.js';

export type LockfileType = 'npm' | 'yarn' | 'pnpm';

/**
 * Abstraction over a project's lockfile. Each ecosystem (npm/yarn/pnpm) provides
 * one implementation. The rest of the tool only ever sees NormalizedDependency,
 * so swapping or adding a parser never touches the OSV / reachability code.
 */
export interface LockfileParser {
  readonly type: LockfileType;
  /** True if this parser can handle the lockfile present in `projectPath`. */
  supports(projectPath: string): Promise<boolean>;
  /**
   * Parse the lockfile into a normalized, deduplicated dependency list
   * (including transitives). Throws LockfileError on missing/malformed input.
   *
   * `importerPath` is the analyzed project's path RELATIVE to the lockfile's
   * directory (posix), for a MONOREPO sub-package whose lockfile lives at the
   * workspace root — `'.'` (the default) means the lockfile is the project's own.
   * The pnpm parser uses it to pick the workspace member's `importers[…]` entry;
   * npm/yarn ignore it (they parse the whole root tree — a sound over-approximation).
   */
  parse(projectPath: string, importerPath?: string): Promise<NormalizedDependency[]>;
  /**
   * Descriptors the LAST `parse` could not resolve, in declaration order.
   *
   * Read straight after `parse` — a fresh parser instance is created per call
   * (`parseLockfile`), so this is never shared between runs. Optional because
   * the npm parser has no such case: Arborist resolves the whole virtual tree or
   * throws, so there is no silent edge to drop.
   */
  readonly unresolved?: UnresolvedDescriptor[];
}

/** Lockfile filename for each ecosystem, in detection priority order. */
const LOCKFILE_FILES: { type: LockfileType; file: string }[] = [
  { type: 'npm', file: 'package-lock.json' },
  { type: 'npm', file: 'npm-shrinkwrap.json' },
  { type: 'pnpm', file: 'pnpm-lock.yaml' },
  { type: 'yarn', file: 'yarn.lock' },
];

async function exists(p: string): Promise<boolean> {
  try {
    await fs.access(p);
    return true;
  } catch {
    return false;
  }
}

/**
 * Detect which lockfile ecosystem a project uses. npm is preferred when several
 * are present (it is the only one fully implemented in the MVP). Throws
 * LockfileError when no recognized lockfile exists.
 */
export async function detectLockfileType(projectPath: string): Promise<LockfileType> {
  for (const { type, file } of LOCKFILE_FILES) {
    if (await exists(path.join(projectPath, file))) return type;
  }
  throw new LockfileError(
    `No supported lockfile found in ${projectPath}`,
    'Expected one of: package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock. ' +
      'Run your package manager install to generate a lockfile.',
  );
}

/**
 * Locate the lockfile governing `projectPath`: its own, or — for a MONOREPO
 * sub-package that has no lockfile of its own — the nearest ancestor's (the
 * workspace root). Returns the lockfile's directory, its ecosystem, and the
 * project's posix path RELATIVE to that directory (`'.'` when the lockfile is the
 * project's own). Walks up a bounded number of levels; throws if none is found.
 */
export async function findLockfile(
  projectPath: string,
): Promise<{ dir: string; type: LockfileType; importerPath: string }> {
  const start = path.resolve(projectPath);
  // Only walk UP past the project itself when it is an actual package (has a
  // package.json) — a monorepo sub-package. This stops a lockfile-less standalone
  // directory from silently adopting an unrelated ancestor's lockfile.
  const isPackage = await exists(path.join(start, 'package.json'));
  let dir = start;
  for (let i = 0; i < 12; i++) {
    for (const { type, file } of LOCKFILE_FILES) {
      if (await exists(path.join(dir, file))) {
        const rel = path.relative(dir, start).split(path.sep).join('/');
        return { dir, type, importerPath: rel === '' ? '.' : rel };
      }
    }
    if (dir === start && !isPackage) break; // not a package → don't walk up
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  throw new LockfileError(
    `No supported lockfile found in ${projectPath} or any parent workspace root`,
    'Expected one of: package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock ' +
      '(in the project or a monorepo root above it). Run your package manager install first.',
  );
}
