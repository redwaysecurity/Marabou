import { describe, expect, it, afterEach } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  ACTOR,
  HOW,
  beginStep,
  closeScanLog,
  installScanLog,
  openScanLog,
  scanLog,
} from '../../src/util/scan-log.js';
import {
  digestScanLog,
  normalizeScanMessage,
  parseScanLog,
  renderScanLogText,
} from '../../src/util/scan-log-read.js';

function tmpLog(): string {
  return path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'marabou-logtest-')), 'scan.ndjson');
}

function read(file: string) {
  return parseScanLog(fs.readFileSync(file, 'utf8'));
}

afterEach(() => {
  if (scanLog.enabled()) closeScanLog();
});

describe('scan log writer', () => {
  it('is a no-op until a surface installs a sink', () => {
    expect(scanLog.enabled()).toBe(false);
    // Must not throw: every instrumented call site calls this unconditionally.
    scanLog.write({ actor: ACTOR.marabou, msg: 'nobody is listening' });
  });

  it('writes one JSON record per line, with who ran it and how', () => {
    const file = tmpLog();
    installScanLog(openScanLog(file, { subcommand: 'reachability' }));
    scanLog.write({ level: 'warn', actor: ACTOR.jelly, how: HOW.subprocess, msg: 'Warning: x' });
    closeScanLog();

    const { records, malformed } = read(file);
    expect(malformed).toBe(0);
    // [0] is the header written by openScanLog.
    expect(records[0]?.msg).toBe('Scan log opened');
    expect(records[0]?.detail?.subcommand).toBe('reachability');
    expect(records[1]).toMatchObject({
      seq: 1,
      level: 'warn',
      actor: 'jelly',
      how: 'subprocess',
      msg: 'Warning: x',
    });
    expect(typeof records[1]?.ts).toBe('string');
  });

  it('records are on disk BEFORE the process ends — the whole point of a file', () => {
    const file = tmpLog();
    installScanLog(openScanLog(file));
    scanLog.write({ actor: ACTOR.worker, msg: 'mid-analysis' });
    // No close: this is what a SIGKILL looks like from the reader's side.
    expect(read(file).records.map((r) => r.msg)).toContain('mid-analysis');
  });

  it('a timed step emits start and end, and end carries the duration', () => {
    const file = tmpLog();
    installScanLog(openScanLog(file));
    const end = beginStep({ actor: ACTOR.reachability, how: HOW.inProcess, step: 's', msg: 'Pass 1' });
    end({ findings: 3 });
    closeScanLog();

    const steps = read(file).records.filter((r) => r.step === 's');
    expect(steps.map((s) => s.phase)).toEqual(['start', 'end']);
    expect(steps[0]?.durationMs).toBeUndefined();
    expect(typeof steps[1]?.durationMs).toBe('number');
    expect(steps[1]?.detail).toEqual({ findings: 3 });
  });

  it('closing the log ends steps that are still open', () => {
    const file = tmpLog();
    installScanLog(openScanLog(file));
    beginStep({ actor: ACTOR.orchestrator, step: 'pool', msg: 'Analyzing' });
    closeScanLog();
    expect(read(file).records.filter((r) => r.step === 'pool').map((r) => r.phase)).toEqual([
      'start',
      'end',
    ]);
  });

  it('a killed process leaves the step OPEN — that absence is the diagnosis', () => {
    const file = tmpLog();
    installScanLog(openScanLog(file));
    beginStep({ actor: ACTOR.jelly, step: 'jelly-invoke', msg: 'Jelly invocation' });
    // Deliberately no close, and no end() — the worker died here.
    const phases = read(file).records.filter((r) => r.step === 'jelly-invoke').map((r) => r.phase);
    expect(phases).toEqual(['start']);
  });

  it('keeps the record when its detail cannot be serialized', () => {
    const file = tmpLog();
    installScanLog(openScanLog(file));
    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;
    scanLog.write({ actor: ACTOR.marabou, msg: 'still readable', detail: cyclic });
    closeScanLog();

    const rec = read(file).records.find((r) => r.msg === 'still readable');
    expect(rec).toBeDefined();
    expect(rec?.detail).toEqual({ error: 'detail not serializable' });
  });

  it('announces truncation instead of silently clipping a huge message', () => {
    const file = tmpLog();
    installScanLog(openScanLog(file));
    scanLog.write({ actor: ACTOR.marabou, msg: 'x'.repeat(5000) });
    closeScanLog();

    const rec = read(file).records.find((r) => r.msg.startsWith('x'));
    expect(rec?.msg).toMatch(/\[\+1000 chars truncated\]$/);
  });
});

describe('scan log reader', () => {
  it('counts an unterminated trailing line rather than hiding it', () => {
    const parsed = parseScanLog('{"seq":0,"ts":"t","level":"info","actor":"a","msg":"ok"}\n{"seq":1,"ts');
    expect(parsed.records).toHaveLength(1);
    expect(parsed.malformed).toBe(1);
  });

  it('normalizes the parts that vary between occurrences of one message', () => {
    // The exact shape measured on a real deep-analyze.
    const a = 'Warning: Dynamic property read at /app/node_modules/css-tree/lib/a.js:12:4';
    const b = 'Warning: Dynamic property read at /app/node_modules/svgo/plugins/z.js:907:11';
    expect(normalizeScanMessage(a)).toBe(normalizeScanMessage(b));
    // Genuinely different warnings must NOT merge.
    expect(normalizeScanMessage(a)).not.toBe(
      normalizeScanMessage('Warning: Dynamic property write at /app/x.js:1:1'),
    );
  });

  it('groups repeats, keeps the count and the RAW first occurrence', () => {
    const lines = [
      { seq: 0, ts: 't0', level: 'warn', actor: 'jelly', msg: 'Warning: Dynamic property read at /a/b.js:1:1' },
      { seq: 1, ts: 't1', level: 'warn', actor: 'jelly', msg: 'Warning: Dynamic property read at /c/d.js:9:2' },
      { seq: 2, ts: 't2', level: 'error', actor: 'jelly', msg: "Error: Unable to resolve module 'expo'" },
    ];
    const d = digestScanLog(parseScanLog(lines.map((l) => JSON.stringify(l)).join('\n')));

    expect(d.total).toBe(3);
    expect(d.distinct).toBe(2);
    expect(d.byLevel.warn).toBe(2);
    expect(d.byLevel.error).toBe(1);
    const warn = d.entries.find((e) => e.level === 'warn')!;
    expect(warn.count).toBe(2);
    // The raw sample keeps a real location to go and look at.
    expect(warn.sample).toBe('Warning: Dynamic property read at /a/b.js:1:1');
  });

  it('keeps entries in chronological order — the order is the story of the scan', () => {
    const recs = [
      { seq: 0, ts: 't', level: 'info', actor: 'a', msg: 'first' },
      { seq: 1, ts: 't', level: 'info', actor: 'a', msg: 'noisy' },
      { seq: 2, ts: 't', level: 'info', actor: 'a', msg: 'noisy' },
      { seq: 3, ts: 't', level: 'info', actor: 'a', msg: 'last' },
    ];
    const d = digestScanLog(parseScanLog(recs.map((r) => JSON.stringify(r)).join('\n')));
    expect(d.entries.map((e) => e.sample)).toEqual(['first', 'noisy', 'last']);
  });

  it('never merges a step start into its end', () => {
    const recs = [
      { seq: 0, ts: 't', level: 'step', actor: 'a', step: 's', phase: 'start', msg: 'Pass 1' },
      { seq: 1, ts: 't', level: 'step', actor: 'a', step: 's', phase: 'end', msg: 'Pass 1', durationMs: 12 },
    ];
    const d = digestScanLog(parseScanLog(recs.map((r) => JSON.stringify(r)).join('\n')));
    expect(d.distinct).toBe(2);
  });

  it('renders the raw text with actor, how and duration', () => {
    const text = renderScanLogText([
      {
        seq: 0,
        ts: '2026-01-01T00:00:00.000Z',
        level: 'step',
        actor: 'jelly',
        how: 'subprocess',
        step: 'jelly-invoke',
        phase: 'end',
        msg: 'Jelly invocation',
        durationMs: 1779,
        detail: { commandLine: 'node main.js -b /app' },
      },
    ]);
    expect(text).toContain('[jelly via subprocess]');
    expect(text).toContain('jelly-invoke:end');
    expect(text).toContain('(1779ms)');
    expect(text).toContain('commandLine: node main.js -b /app');
  });
});
