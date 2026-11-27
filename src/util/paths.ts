import { promises as fs } from 'node:fs';
import path from 'node:path';

/**
 * The canonical, symlink-free absolute form of `p` — or the plain resolved path
 * when it does not exist (nothing to canonicalize).
 *
 * WHY THIS EXISTS. Node's module resolver (`require.resolve`, `createRequire`)
 * answers in REAL paths, while the project root and the entry files arrive in
 * whatever form the caller typed. Every "is this file inside the project / the
 * analysed closure?" check is a string comparison between the two, and the moment
 * the project sits behind a symlink the comparison silently fails: on macOS the
 * temp dir is `/var/…` → `/private/var/…`, a home directory or a deploy path is
 * often linked, and the closure then stops at the entry file — every finding past
 * it degrades to `unknown`, and a package the walk could not follow looks like a
 * safe leaf. Measured: the hermetic fixture run from `os.tmpdir()` on macOS went
 * `reachable` → `unknown`.
 *
 * The rule, therefore: the engine canonicalizes the project root and every file
 * set at its public boundaries, and compares only canonical paths.
 */
export async function canonicalPath(p: string): Promise<string> {
  const abs = path.resolve(p);
  try {
    return await fs.realpath(abs);
  } catch {
    return abs;
  }
}

/** {@link canonicalPath} over a list, order preserved. */
export async function canonicalPaths(ps: readonly string[]): Promise<string[]> {
  return Promise.all(ps.map((p) => canonicalPath(p)));
}
