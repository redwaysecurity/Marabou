import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';

const exec = promisify(execFile);

/** Best-effort code-version fingerprint stored on a scan (all fields optional). */
export interface CodeVersion {
  gitCommit?: string;
  gitBranch?: string;
  gitDirty?: boolean;
  lockfileHash?: string;
}

/**
 * Lockfile filenames in the same priority order as the inventory detector
 * (src/inventory/lockfile/parser.ts `LOCKFILE_FILES`). Kept local so this util
 * stays dependency-free.
 */
const LOCKFILE_FILES = ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock'];

/** Run a git command in `root`, returning trimmed stdout or undefined on any error. */
async function git(root: string, args: string[]): Promise<string | undefined> {
  try {
    const { stdout } = await exec('git', args, { cwd: root, timeout: 5000 });
    return stdout.trim();
  } catch {
    return undefined;
  }
}

/**
 * Correlate a scan with the code version it ran against. Captures the git HEAD
 * (commit, branch, dirty flag) when the project is a git work tree, plus a
 * SHA-256 of the lockfile. Never throws — every field is absent when unavailable
 * (e.g. the project isn't a git repo), so correlation is purely additive.
 */
export async function captureCodeVersion(root: string): Promise<CodeVersion> {
  const out: CodeVersion = {};

  if ((await git(root, ['rev-parse', '--is-inside-work-tree'])) === 'true') {
    const commit = await git(root, ['rev-parse', 'HEAD']);
    if (commit) out.gitCommit = commit;
    const branch = await git(root, ['rev-parse', '--abbrev-ref', 'HEAD']);
    if (branch && branch !== 'HEAD') out.gitBranch = branch; // 'HEAD' = detached
    const status = await git(root, ['status', '--porcelain']);
    if (status !== undefined) out.gitDirty = status.length > 0;
  }

  for (const file of LOCKFILE_FILES) {
    try {
      const buf = await fs.readFile(path.join(root, file));
      out.lockfileHash = createHash('sha256').update(buf).digest('hex');
      break;
    } catch {
      // not this lockfile — try the next
    }
  }
  return out;
}
