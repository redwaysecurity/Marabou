/**
 * Where the web platform keeps per-analysis debug logs, and the only code that
 * is allowed to turn a stored name into a path on disk.
 *
 * The logs live on the FILESYSTEM, not in Postgres, because the analysis that
 * most needs a log is the one that dies: on that path the report never crosses
 * the IPC boundary, `completeAnalysis` never runs, and a JSONB column would be
 * empty exactly when it mattered. See `util/scan-log.ts` for the full argument.
 *
 * The cost of that choice is a SECOND lifecycle, and this module owns it:
 *
 * - `analyses.log_path` stores only a BASENAME. The directory is resolved here,
 *   at read time, so moving `MARABOU_LOG_DIR` does not strand the rows — and,
 *   more importantly, an id that arrives from a URL can never walk out of the
 *   log directory, because nothing but a basename is ever joined onto it.
 * - `deleteScan` removes the files of the analyses it deletes, in the same spirit
 *   as its explicit finding/analysis deletes: an orphaned log is the file-system
 *   version of the undateable row that method exists to prevent.
 * - Cascades (deleting a PROJECT drops its analyses without passing through
 *   `deleteScan`) cannot be hooked, so `pruneScanLogs` is the backstop.
 */
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { logger } from '../util/logger.js';

/** Logs older than this are pruned at boot. */
const DEFAULT_RETENTION_DAYS = 30;

function defaultLogDir(): string {
  const here = path.dirname(fileURLToPath(import.meta.url)); // src/server or dist/server
  // Alongside `.marabou-run/` (pid, server log), which `.gitignore` already covers.
  return path.resolve(here, '../../.marabou-run/scan-logs');
}

export function scanLogDir(): string {
  return process.env.MARABOU_LOG_DIR
    ? path.resolve(process.env.MARABOU_LOG_DIR)
    : defaultLogDir();
}

/** The stored name for an analysis's log. Deterministic, and a basename only. */
export function analysisLogName(analysisId: string): string {
  return `${analysisId}.ndjson`;
}

/**
 * Absolute path for a stored name, or `undefined` if the name is not a plain
 * basename. The guard is the reason this function exists: the name reaches us
 * from a database row that was written from a URL parameter, and `path.join`
 * would happily resolve `../../etc/passwd`.
 */
export function resolveScanLogPath(name: string): string | undefined {
  if (!name || name !== path.basename(name) || name.startsWith('.')) return undefined;
  return path.join(scanLogDir(), name);
}

export async function ensureScanLogDir(): Promise<string> {
  const dir = scanLogDir();
  await fs.mkdir(dir, { recursive: true });
  return dir;
}

/** Read a stored log, or `undefined` when the name is unsafe or the file is gone. */
export async function readScanLog(name: string): Promise<string | undefined> {
  const file = resolveScanLogPath(name);
  if (!file) return undefined;
  try {
    return await fs.readFile(file, 'utf8');
  } catch {
    return undefined;
  }
}

/** Best-effort removal. A log that cannot be deleted must not fail a scan delete. */
export async function deleteScanLogs(names: readonly string[]): Promise<number> {
  let removed = 0;
  for (const name of names) {
    const file = resolveScanLogPath(name);
    if (!file) continue;
    try {
      await fs.rm(file, { force: true });
      removed++;
    } catch {
      /* already gone, or not ours to delete */
    }
  }
  return removed;
}

/**
 * Drop logs older than the retention window. This is the backstop for the one
 * path that cannot be hooked: deleting a project cascades its analyses away in
 * SQL, so nothing gets the chance to remove their files.
 */
export async function pruneScanLogs(retentionDays?: number): Promise<number> {
  const days =
    retentionDays ??
    (process.env.MARABOU_LOG_RETENTION_DAYS
      ? Number(process.env.MARABOU_LOG_RETENTION_DAYS)
      : DEFAULT_RETENTION_DAYS);
  if (!Number.isFinite(days) || days <= 0) return 0;
  const cutoff = Date.now() - days * 24 * 60 * 60 * 1000;
  const dir = scanLogDir();
  let entries: string[];
  try {
    entries = await fs.readdir(dir);
  } catch {
    return 0; // no log directory yet — nothing to prune
  }
  let removed = 0;
  for (const name of entries) {
    if (!name.endsWith('.ndjson')) continue;
    const file = path.join(dir, name);
    try {
      const stat = await fs.stat(file);
      if (stat.mtimeMs < cutoff) {
        await fs.rm(file, { force: true });
        removed++;
      }
    } catch {
      /* raced with another delete */
    }
  }
  if (removed > 0) logger.info(`Pruned ${removed} scan log(s) older than ${days} days.`);
  return removed;
}
