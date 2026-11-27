/**
 * Scan debug log — an append-only NDJSON record of everything one analysis did.
 *
 * WHY A FILE AND NOT THE DATABASE. The analysis that most needs a log is the one
 * that DIES: a V8 heap abort, an `--approx` SIGABRT, the worker exiting without a
 * result. On that path the report never crosses the IPC boundary, so
 * `completeAnalysis` never runs and any JSONB column would be NULL exactly when
 * it is needed (`failAnalysis` records a status and one line). A file appended as
 * the scan runs survives the death of the process that wrote it — including a
 * SIGKILL — because every record is a `writeSync` that has already reached the
 * kernel before the next one is composed.
 *
 * That is also why the writer is deliberately dumb: it appends raw records in
 * order and never rewrites or compacts. The FILE is the truth; the readable view
 * (deduplication, grouping) is computed at READ time by `digestScanLog`, so
 * collapsing 1906 lines to 146 distinct messages costs no information — the raw
 * record is still there to fall back to.
 *
 * The sink is INSTALLED, exactly like `logger`'s line clearer: deep code calls
 * `scanLog.write(...)` unconditionally and gets a no-op when no surface asked for
 * a log. Library callers and tests are therefore unaffected, which is the same
 * layering the engine uses for `taint` and `approx` (default off, surfaces turn
 * it on). Module-level state is per PROCESS, which is the right grain: one fork
 * analyzes one package and owns one file exclusively, so there is no interleaving
 * and no locking.
 *
 * This module must stay dependency-free (node builtins only). `logger` imports
 * IT — mirroring every existing warn/error/debug into the log for free — so a
 * dependency back on `logger` would be a cycle.
 */
import fs from 'node:fs';
import path from 'node:path';

export type ScanLogLevel = 'step' | 'info' | 'warn' | 'error' | 'debug';

/** WHO performed the step. Kept as constants so the log is groupable by actor. */
export const ACTOR = {
  /** Ambient diagnostic with no single owner (mirrored `logger` output). */
  marabou: 'marabou',
  cli: 'marabou/cli',
  server: 'marabou/server',
  orchestrator: 'marabou/orchestrator',
  worker: 'marabou/worker',
  inventory: 'marabou/inventory',
  reachability: 'marabou/reachability',
  entrypoints: 'marabou/entrypoints',
  closure: 'marabou/load-closure',
  framework: 'marabou/framework',
  taint: 'marabou/taint',
  verdict: 'marabou/verdict',
  jelly: 'jelly',
  osv: 'osv.dev',
} as const;

/** HOW it ran — the execution mechanism, not the algorithm. */
export const HOW = {
  inProcess: 'in-process',
  subprocess: 'subprocess',
  fork: 'fork',
  babel: 'babel-scan',
  http: 'http',
  fs: 'filesystem',
} as const;

/** One line of the log. `seq`/`ts` are stamped by the sink, never by the caller. */
export interface ScanLogRecord {
  seq: number;
  ts: string;
  level: ScanLogLevel;
  actor: string;
  how?: string;
  /** Stable step id, so the same step is groupable across runs. */
  step?: string;
  /**
   * A timed step emits TWICE. `start` is what proves the scan reached this step
   * even when it never came back — the single most useful fact in a crash log —
   * and `end` carries `durationMs`. Carried as its own field rather than a
   * message suffix so the two never deduplicate into each other.
   */
  phase?: 'start' | 'end';
  msg: string;
  detail?: Record<string, unknown>;
  durationMs?: number;
}

/**
 * `ts` is normally stamped by the sink. It is accepted here for ONE case: merging
 * a forked worker's log into the parent's, where rewriting the timestamp would
 * misdate the worker's own record.
 */
export type ScanLogEntry = Omit<ScanLogRecord, 'seq' | 'ts' | 'level'> & {
  level?: ScanLogLevel;
  ts?: string;
};

export interface ScanLogSink {
  readonly file: string;
  write(entry: ScanLogEntry): void;
  close(): void;
}

/**
 * A single record's message cap. A pathological line (a full stack trace, a
 * serialized graph) must not make one record dominate the file. Truncation is
 * ANNOUNCED in the message itself — the "no silent caps" rule.
 */
const MAX_MSG = 4000;

function clip(msg: string): string {
  if (msg.length <= MAX_MSG) return msg;
  return `${msg.slice(0, MAX_MSG)}… [+${msg.length - MAX_MSG} chars truncated]`;
}

class FileScanLog implements ScanLogSink {
  private fd: number | undefined;
  private seq = 0;
  private failed = false;

  constructor(readonly file: string) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    this.fd = fs.openSync(file, 'a');
  }

  write(entry: ScanLogEntry): void {
    if (this.fd === undefined || this.failed) return;
    const rec: ScanLogRecord = {
      seq: this.seq++,
      ts: entry.ts ?? new Date().toISOString(),
      level: entry.level ?? 'info',
      actor: entry.actor,
      ...(entry.how ? { how: entry.how } : {}),
      ...(entry.step ? { step: entry.step } : {}),
      ...(entry.phase ? { phase: entry.phase } : {}),
      msg: clip(entry.msg),
      ...(entry.detail ? { detail: entry.detail } : {}),
      ...(entry.durationMs !== undefined ? { durationMs: entry.durationMs } : {}),
    };
    let line: string;
    try {
      line = `${JSON.stringify(rec)}\n`;
    } catch {
      // A non-serializable `detail` (a cycle, a BigInt) must cost the DETAIL, not
      // the record — the message is the part being debugged.
      line = `${JSON.stringify({ ...rec, detail: { error: 'detail not serializable' } })}\n`;
    }
    try {
      // Synchronous on purpose: the point of the file is to be complete when the
      // process is killed, and a buffered write would be lost precisely then.
      fs.writeSync(this.fd, line);
    } catch (err) {
      // A failing log must never take a scan down with it. Say so once, on
      // stderr (never stdout, which is reserved for the report), and go quiet.
      this.failed = true;
      process.stderr.write(
        `warning: scan log disabled — could not write ${this.file}: ${(err as Error).message}\n`,
      );
    }
  }

  close(): void {
    if (this.fd === undefined) return;
    try {
      fs.closeSync(this.fd);
    } catch {
      /* already gone */
    }
    this.fd = undefined;
  }
}

/**
 * Open a log file and write its header. Appends, so a caller may reopen the same
 * path (the CLI concatenates per-fork files rather than sharing one handle).
 */
export function openScanLog(
  file: string,
  meta?: Record<string, unknown>,
  actor: string = ACTOR.cli,
): ScanLogSink {
  const sink = new FileScanLog(path.resolve(file));
  sink.write({
    level: 'info',
    actor,
    step: 'log-open',
    msg: 'Scan log opened',
    detail: {
      node: process.version,
      platform: `${process.platform}/${process.arch}`,
      pid: process.pid,
      cwd: process.cwd(),
      argv: process.argv.slice(1),
      ...(meta ?? {}),
    },
  });
  return sink;
}

/**
 * Append ONE record to an existing log file, without a sink and without a header.
 *
 * For post-mortems written by a process that is NOT the one that owns the file —
 * the orchestrator (or the server) describing why a WORKER died. That worker can
 * no longer write: it was aborted by V8 or killed by the kernel, and its file ends
 * mid-step. The record has to land in THAT file, because that is the file the UI
 * serves at `/analyses/:id/log` and the one an analyst opens.
 *
 * `seq` continues from the file's existing line count so the reader's ordering
 * still holds. Best-effort throughout: a log that cannot be written must never
 * turn a diagnosable failure into a second one.
 */
export function appendScanLogRecord(file: string, entry: ScanLogEntry): void {
  try {
    let seq = 0;
    try {
      const existing = fs.readFileSync(file, 'utf8');
      seq = existing.split('\n').filter((l) => l.trim() !== '').length;
    } catch {
      /* no file yet — start at 0 */
    }
    const rec: ScanLogRecord = {
      seq,
      ts: entry.ts ?? new Date().toISOString(),
      level: entry.level ?? 'info',
      actor: entry.actor,
      ...(entry.how ? { how: entry.how } : {}),
      ...(entry.step ? { step: entry.step } : {}),
      ...(entry.phase ? { phase: entry.phase } : {}),
      msg: clip(entry.msg),
      ...(entry.detail ? { detail: entry.detail } : {}),
      ...(entry.durationMs !== undefined ? { durationMs: entry.durationMs } : {}),
    };
    fs.appendFileSync(file, `${JSON.stringify(rec)}\n`);
  } catch {
    /* never fatal */
  }
}

let installed: ScanLogSink | undefined;

/** Install (or clear, with `undefined`) the process-wide sink. */
export function installScanLog(sink: ScanLogSink | undefined): void {
  installed = sink;
}

export function scanLogFile(): string | undefined {
  return installed?.file;
}

/** No-op unless a surface installed a sink. */
export const scanLog = {
  write(entry: ScanLogEntry): void {
    installed?.write(entry);
  },
  enabled(): boolean {
    return installed !== undefined;
  },
};

/**
 * Steps that have started and not yet ended. Closing the log ends them, so an
 * open step in a finished file means only one thing: the process never got to
 * close the log — it was killed. That absence IS the diagnosis, which is why
 * nothing here ever synthesizes a missing `end`.
 */
const openSteps = new Set<(extra?: Record<string, unknown>) => void>();

/** End any still-open steps and close the sink. Safe to call more than once. */
export function closeScanLog(): void {
  for (const end of [...openSteps]) end();
  openSteps.clear();
  installed?.close();
  installed = undefined;
}

/**
 * Record a timed step: emits `start` now and `end` when the returned callback
 * runs. Both halves are written even if the step throws, provided the caller
 * ends it in a `finally` — an unterminated `start` is itself the diagnosis.
 */
export function beginStep(entry: ScanLogEntry): (extra?: Record<string, unknown>) => void {
  const started = Date.now();
  scanLog.write({ ...entry, level: entry.level ?? 'step', phase: 'start' });
  let ended = false;
  const end = (extra?: Record<string, unknown>): void => {
    if (ended) return;
    ended = true;
    openSteps.delete(end);
    scanLog.write({
      ...entry,
      level: entry.level ?? 'step',
      phase: 'end',
      durationMs: Date.now() - started,
      ...(entry.detail || extra ? { detail: { ...(entry.detail ?? {}), ...(extra ?? {}) } } : {}),
    });
  };
  openSteps.add(end);
  return end;
}
