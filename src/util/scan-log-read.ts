/**
 * Reading side of the scan log: parse the NDJSON the worker appended, then
 * collapse it into something a human can read.
 *
 * The collapsing is the whole reason the writer stays dumb. Measured on a real
 * deep-analyze (`react_native_vuln`, 13-package scope, `--approx`): Jelly printed
 * **1906 lines**, of which **1868 were textually distinct** — so deduplicating
 * raw lines buys nothing, because every occurrence carries its own path and
 * `line:col`. Normalizing those away first leaves **146 distinct messages**, a
 * 13x collapse with no information lost: the count is kept, and so is the RAW
 * text of the first occurrence, which is the one that names a real location to
 * go look at.
 *
 * What dominates is noise (`Warning: Dynamic property read`, 889x); the errors
 * that explain a failed scan are few, distinct, and early. That is why the digest
 * stays in CHRONOLOGICAL order rather than sorting by count — the order IS the
 * story of the scan, and the UI can re-sort.
 */
import fs from 'node:fs';
import { ACTOR, scanLog } from './scan-log.js';
import type { ScanLogLevel, ScanLogRecord } from './scan-log.js';

export interface ParsedScanLog {
  records: ScanLogRecord[];
  /**
   * Lines that were not valid JSON. Expected to be at most one, at the very end:
   * a process killed mid-`writeSync` can leave a partial record. Surfaced rather
   * than swallowed, so a truncated log is visibly truncated.
   */
  malformed: number;
}

export function parseScanLog(text: string): ParsedScanLog {
  const records: ScanLogRecord[] = [];
  let malformed = 0;
  for (const line of text.split('\n')) {
    if (!line.trim()) continue;
    try {
      const rec = JSON.parse(line) as ScanLogRecord;
      if (typeof rec?.msg === 'string' && typeof rec?.actor === 'string') records.push(rec);
      else malformed++;
    } catch {
      malformed++;
    }
  }
  return { records, malformed };
}

/**
 * Strip the parts of a message that vary between occurrences of the SAME
 * message, so they group. Order matters: paths contain digits, so they must go
 * before the numeric rules or `/a/b2` would half-survive.
 *
 * This is a HEURISTIC, and it can in principle merge two genuinely different
 * messages. That is why the digest keeps the raw first occurrence — the reader
 * can always see exactly what was logged.
 */
export function normalizeScanMessage(msg: string): string {
  return msg
    .replace(/\/[^\s:]+/g, '<path>')
    .replace(/:\d+(:\d+)*/g, ':<loc>')
    .replace(/\b\d+\b/g, '<n>');
}

export interface ScanLogDigestEntry {
  key: string;
  level: ScanLogLevel;
  actor: string;
  how?: string;
  step?: string;
  /** The normalized (grouping) form. */
  message: string;
  /** The RAW text of the first occurrence — the one with a real location. */
  sample: string;
  /** The first occurrence's structured detail (the Jelly command line, counts). */
  detail?: Record<string, unknown>;
  count: number;
  firstSeq: number;
  firstTs: string;
  durationMs?: number;
}

export interface ScanLogDigest {
  entries: ScanLogDigestEntry[];
  /** Records read. */
  total: number;
  /** Distinct entries after grouping. */
  distinct: number;
  byLevel: Record<ScanLogLevel, number>;
  actors: string[];
  malformed: number;
}

const LEVELS: ScanLogLevel[] = ['step', 'info', 'warn', 'error', 'debug'];

export function digestScanLog(parsed: ParsedScanLog): ScanLogDigest {
  const byKey = new Map<string, ScanLogDigestEntry>();
  const byLevel: Record<ScanLogLevel, number> = {
    step: 0,
    info: 0,
    warn: 0,
    error: 0,
    debug: 0,
  };
  const actors = new Set<string>();

  for (const rec of parsed.records) {
    const level: ScanLogLevel = LEVELS.includes(rec.level) ? rec.level : 'info';
    byLevel[level]++;
    actors.add(rec.actor);
    const message = normalizeScanMessage(rec.msg);
    // `phase` is part of the key so a step's start and end never collapse into
    // each other — losing the start would hide exactly where a killed scan died.
    const key = [level, rec.actor, rec.how ?? '', rec.step ?? '', rec.phase ?? '', message].join(
      ' ',
    );
    const seen = byKey.get(key);
    if (seen) {
      seen.count++;
      // The END of a step carries the duration; a start-only entry has none.
      if (rec.durationMs !== undefined && seen.durationMs === undefined)
        seen.durationMs = rec.durationMs;
      continue;
    }
    byKey.set(key, {
      key,
      level,
      actor: rec.actor,
      ...(rec.how ? { how: rec.how } : {}),
      ...(rec.step ? { step: rec.step } : {}),
      message,
      sample: rec.msg,
      ...(rec.detail ? { detail: rec.detail } : {}),
      count: 1,
      firstSeq: rec.seq,
      firstTs: rec.ts,
      ...(rec.durationMs !== undefined ? { durationMs: rec.durationMs } : {}),
    });
  }

  const entries = [...byKey.values()].sort((a, b) => a.firstSeq - b.firstSeq);
  return {
    entries,
    total: parsed.records.length,
    distinct: entries.length,
    byLevel,
    actors: [...actors].sort(),
    malformed: parsed.malformed,
  };
}

/** Plain-text rendering of the RAW records — what the download button serves. */
export function renderScanLogText(records: ScanLogRecord[]): string {
  const out: string[] = [];
  for (const rec of records) {
    const dur = rec.durationMs !== undefined ? ` (${rec.durationMs}ms)` : '';
    const where = rec.step ? ` ${rec.step}${rec.phase ? `:${rec.phase}` : ''}` : '';
    const how = rec.how ? ` via ${rec.how}` : '';
    out.push(
      `${rec.ts} ${rec.level.toUpperCase().padEnd(5)} [${rec.actor}${how}]${where} ${rec.msg}${dur}`,
    );
    if (rec.detail) {
      for (const [k, v] of Object.entries(rec.detail)) {
        const val = typeof v === 'string' ? v : JSON.stringify(v);
        out.push(`${' '.repeat(26)}${k}: ${val}`);
      }
    }
  }
  return `${out.join('\n')}\n`;
}

/**
 * Fold a forked worker's log file into the currently installed sink.
 *
 * The CLI analyzes each vulnerable package in its own fork, and each fork writes
 * its OWN file — not a shared handle. That is what preserves the crash guarantee:
 * a worker killed by the heap cap still leaves its records on disk, and they are
 * merged here after the fact rather than having been buffered in a parent that
 * never received them.
 *
 * Records are RE-EMITTED rather than concatenated, so the merged stream keeps a
 * single monotonic `seq` (the digest orders by it). The worker's own `ts` is
 * preserved — only the sequence is re-stamped.
 */
export function mergeScanLogFile(file: string, extra?: Record<string, unknown>): number {
  if (!scanLog.enabled()) return 0;
  let text: string;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch {
    // The worker may have died before writing anything. Nothing to merge, and
    // the parent already records the failure itself.
    return 0;
  }
  const { records, malformed } = parseScanLog(text);
  for (const rec of records) {
    scanLog.write({
      ts: rec.ts,
      level: rec.level,
      actor: rec.actor,
      ...(rec.how ? { how: rec.how } : {}),
      ...(rec.step ? { step: rec.step } : {}),
      ...(rec.phase ? { phase: rec.phase } : {}),
      msg: rec.msg,
      ...(rec.detail || extra ? { detail: { ...(rec.detail ?? {}), ...(extra ?? {}) } } : {}),
      ...(rec.durationMs !== undefined ? { durationMs: rec.durationMs } : {}),
    });
  }
  if (malformed > 0) {
    scanLog.write({
      level: 'warn',
      actor: ACTOR.orchestrator,
      msg:
        `${malformed} record(s) in the worker log ${file} were unreadable — the worker was ` +
        'most likely killed mid-write.',
    });
  }
  return records.length;
}
