import { execFileSync } from 'node:child_process';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  approxRetryWarranted,
  buildJellyArgs,
  classifyJellyFailure,
  effectiveJellyHeap,
  jellyChildEnv,
  parseDynamicLoadSites,
  runJelly,
  shellQuote,
} from '../../src/reachability/jelly/adapter.js';
import { JellyError } from '../../src/core/index.js';

/**
 * Drives runJelly against a FAKE jelly binary (a tiny Node script) so we can
 * exercise the failure diagnostics without a real, memory-hungry Jelly run.
 */
describe('runJelly failure diagnostics', () => {
  let tmp: string;
  beforeEach(async () => {
    tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-jellytest-'));
  });
  afterEach(async () => {
    await fs.rm(tmp, { recursive: true, force: true });
  });

  async function fakeJelly(body: string): Promise<string> {
    const file = path.join(tmp, 'fake-jelly.js');
    await fs.writeFile(file, body, 'utf8');
    return file;
  }

  const baseOpts = () => ({
    projectPath: tmp,
    entryFiles: [path.join(tmp, 'index.js')],
    vulnFile: [],
  });

  it('surfaces Jelly output and a HEAP-CAP hint when V8 aborts on its own limit', async () => {
    const bin = await fakeJelly(
      `console.error('JavaScript heap out of memory'); process.kill(process.pid, 'SIGABRT');`,
    );
    await expect(runJelly({ ...baseOpts(), jellyBin: bin })).rejects.toMatchObject({
      // JellyError carries the tail of Jelly's own output, plus a hint aimed at
      // the CLASSIFIED cause: V8 hit its own cap, so raising it is the remedy.
      message: expect.stringContaining('heap out of memory'),
      hint: expect.stringContaining('MARABOU_MAX_OLD_SPACE_MB'),
    });
  });

  it('does NOT tell the user to raise the cap when the OS OOM killer struck', async () => {
    // The opposite remedy: the host ran out of RAM, so a higher cap lets Jelly
    // climb further before the kernel intervenes. Previously both cases got the
    // same "raise the heap" advice.
    const bin = await fakeJelly(`process.kill(process.pid, 'SIGKILL');`);
    try {
      await runJelly({ ...baseOpts(), jellyBin: bin });
      throw new Error('expected runJelly to reject');
    } catch (err) {
      const e = err as JellyError;
      expect(e).toBeInstanceOf(JellyError);
      expect(e.message).toContain('out-of-memory killer');
      expect(e.hint).toContain('Do NOT raise');
      expect(e.hint).toContain('--concurrency 1');
    }
  });

  it('reports the FALLBACK\'s cause when approx is dropped and the retry fails too', async () => {
    // Measured on a real Next.js micro-frontend: the --approx attempt was killed on
    // its time budget while the retry WITHOUT approx aborted on the V8 heap cap 393 s
    // later. The analyst was shown "exceeded its time budget" and went after a
    // timeout when the remedy was memory. The retry is the run that had every
    // advantage, so when it fails too, ITS cause is the intrinsic one.
    const bin = await fakeJelly(
      `if (process.argv.includes('--approx')) { console.error('approx crashed'); process.exit(3); }
       console.error('FATAL ERROR: Reached heap limit Allocation failed');
       process.kill(process.pid, 'SIGABRT');`,
    );
    try {
      await runJelly({ ...baseOpts(), jellyBin: bin, approx: true, approxTimeoutSec: 60 });
      throw new Error('expected runJelly to reject');
    } catch (err) {
      const e = err as JellyError;
      expect(e).toBeInstanceOf(JellyError);
      // The reported cause is the fallback's heap abort...
      expect(e.message).toContain('ran out of heap');
      expect(e.hint).toContain('MARABOU_MAX_OLD_SPACE_MB');
      // ...and the approx attempt survives as CONTEXT, not as the headline.
      expect(e.message).toContain('--approx was dropped first');
      expect(e.message).not.toMatch(/^Jelly did not produce a call graph — it exceeded its time budget/);
    }
  });

  it('gives a generic hint (not OOM) on a plain non-zero exit', async () => {
    const bin = await fakeJelly(
      `console.error('SyntaxError: bad entry'); process.exit(1);`,
    );
    try {
      await runJelly({ ...baseOpts(), jellyBin: bin });
      throw new Error('expected runJelly to reject');
    } catch (err) {
      expect(err).toBeInstanceOf(JellyError);
      const e = err as JellyError;
      expect(e.message).toContain('SyntaxError: bad entry');
      expect(e.message).toContain('exit code 1');
      expect(e.hint).not.toContain('max-old-space-size');
    }
  });

  it('gives the approx PHASE its own budget instead of collapsing --timeout onto it', async () => {
    // Record EVERY invocation: a failing fake jelly makes runJelly retry without
    // approx, and the retry would otherwise overwrite the argv we care about.
    const argvFile = path.join(tmp, 'argv-all.ndjson');
    const bin = await fakeJelly(
      `require('fs').appendFileSync(${JSON.stringify(argvFile)}, JSON.stringify(process.argv.slice(2)) + String.fromCharCode(10)); process.exit(1);`,
    );
    await runJelly({
      ...baseOpts(),
      jellyBin: bin,
      approx: true,
      approxTimeoutSec: 600,
      timeoutSec: 3600,
    }).catch(() => {});
    const lines = (await fs.readFile(argvFile, 'utf8')).trim().split('\n');
    const argv: string[] = JSON.parse(lines[0]!); // the --approx attempt
    // The phase budget is the engine's own, so hitting it stops INTERPRETATION and
    // the static analysis carries on with the hints collected so far.
    expect(argv).toContain('--approx-timeout');
    expect(argv[argv.indexOf('--approx-timeout') + 1]).toBe('600');
    // --timeout stays the OVERALL budget. It used to be min(approx, overall), which
    // meant that the moment the approx budget was spent the solver's deadline was
    // spent too — there was nothing left to continue with.
    expect(argv[argv.indexOf('--timeout') + 1]).toBe('3600');
  });

  it('does not pass --approx-timeout when approx is off', async () => {
    const { bin, argvFile } = await argvRecordingJelly();
    await runJelly({ ...baseOpts(), jellyBin: bin, approxTimeoutSec: 600 }).catch(() => {});
    const argv: string[] = JSON.parse(await fs.readFile(argvFile, 'utf8'));
    expect(argv).not.toContain('--approx-timeout');
  });

  it('passes a larger default heap to the Jelly child via NODE_OPTIONS', async () => {
    const marker = path.join(tmp, 'node-options.txt');
    const bin = await fakeJelly(
      `require('fs').writeFileSync(${JSON.stringify(marker)}, process.env.NODE_OPTIONS || ''); process.exit(1);`,
    );
    await expect(runJelly({ ...baseOpts(), jellyBin: bin })).rejects.toBeInstanceOf(JellyError);
    expect(await fs.readFile(marker, 'utf8')).toContain('--max-old-space-size=8192');
  });

  /** Fake jelly that records its argv, so we can assert the flags Marabou passes. */
  async function argvRecordingJelly(): Promise<{ bin: string; argvFile: string }> {
    const argvFile = path.join(tmp, 'argv.json');
    const bin = await fakeJelly(
      `require('fs').writeFileSync(${JSON.stringify(argvFile)}, JSON.stringify(process.argv.slice(2))); process.exit(1);`,
    );
    return { bin, argvFile };
  }

  it('emits --ignore-dependencies when ignoreDependencies is set', async () => {
    const { bin, argvFile } = await argvRecordingJelly();
    await runJelly({ ...baseOpts(), jellyBin: bin, ignoreDependencies: true }).catch(() => {});
    const argv: string[] = JSON.parse(await fs.readFile(argvFile, 'utf8'));
    expect(argv).toContain('--ignore-dependencies');
    expect(argv).not.toContain('--include-packages');
  });

  it('lets --include-packages win over ignoreDependencies', async () => {
    const { bin, argvFile } = await argvRecordingJelly();
    await runJelly({
      ...baseOpts(),
      jellyBin: bin,
      ignoreDependencies: true,
      includePackages: ['lodash'],
    }).catch(() => {});
    const argv: string[] = JSON.parse(await fs.readFile(argvFile, 'utf8'));
    expect(argv).toContain('--include-packages');
    expect(argv).not.toContain('--ignore-dependencies');
  });

  /**
   * Fake jelly modelling the approx crash: with `--approx` it exits 0 WITHOUT
   * writing a call graph (as the real Blob/native-assertion abort does); without
   * it, it emits a minimal valid call graph to the `-j` path.
   */
  async function approxCrashingJelly(): Promise<string> {
    return fakeJelly(`
      const fs = require('fs');
      const argv = process.argv.slice(2);
      const j = argv[argv.indexOf('-j') + 1];
      if (argv.includes('--approx')) {
        console.error('Assertion failed: "Incorrect Blob initialization type"');
        process.exit(0); // no call graph written — the real approx crash pattern
      }
      fs.writeFileSync(j, JSON.stringify({ files: [], functions: {}, calls: {}, fun2fun: [], call2fun: [] }));
      process.exit(0);
    `);
  }

  it('falls back to a no-approx run when --approx yields no call graph', async () => {
    const bin = await approxCrashingJelly();
    const result = await runJelly({ ...baseOpts(), jellyBin: bin, approx: true });
    expect(result.callGraph).toBeDefined();
    expect(result.approxDropped).toBe(true);
  });

  it('does not retry (approxDropped false) when approx was not requested', async () => {
    // Same binary: without --approx it writes a valid graph on the first try.
    const bin = await approxCrashingJelly();
    const result = await runJelly({ ...baseOpts(), jellyBin: bin, approx: false });
    expect(result.callGraph).toBeDefined();
    expect(result.approxDropped).toBe(false);
  });

  it('surfaces the original approx crash when the fallback also fails', async () => {
    // Never writes a call graph, regardless of --approx.
    const bin = await fakeJelly(
      `console.error('Assertion failed: "Incorrect Blob initialization type"'); process.exit(0);`,
    );
    await expect(runJelly({ ...baseOpts(), jellyBin: bin, approx: true })).rejects.toMatchObject({
      message: expect.stringContaining('Incorrect Blob initialization type'),
    });
  });
});

describe('approxRetryWarranted', () => {
  it('retries only when approx was on, no call graph, and it was not a hard timeout', () => {
    expect(approxRetryWarranted({ approx: true }, { timedOut: false }, false)).toBe(true);
    // A call graph was produced → nothing to retry.
    expect(approxRetryWarranted({ approx: true }, { timedOut: false }, true)).toBe(false);
    // Approx off → the plain run already ran; retrying changes nothing.
    expect(approxRetryWarranted({ approx: false }, { timedOut: false }, false)).toBe(false);
    // Hard timeout with NO approx budget → a retry would just repeat and double
    // the wall-clock.
    expect(approxRetryWarranted({ approx: true }, { timedOut: true }, false)).toBe(false);
  });

  it('retries a timeout when the approx pass has its own budget (fall back to no-approx)', () => {
    // Bounded approx that exceeded its budget → fall back to the fast no-approx run.
    expect(approxRetryWarranted({ approx: true, approxTimeoutSec: 120 }, { timedOut: true }, false)).toBe(true);
    // Even with a partial call graph, a bounded-approx timeout falls back for a
    // complete, deterministic no-approx result.
    expect(approxRetryWarranted({ approx: true, approxTimeoutSec: 120 }, { timedOut: true }, true)).toBe(true);
    // No timeout + a call graph → approx succeeded within budget, keep it.
    expect(approxRetryWarranted({ approx: true, approxTimeoutSec: 120 }, { timedOut: false }, true)).toBe(false);
  });
});

describe('buildJellyArgs', () => {
  const paths = { cgPath: '/t/cg', vulnPath: '/t/v', matchesPath: '/t/m', reachPath: '/t/r' };
  const base = { projectPath: '/proj', entryFiles: ['/proj/index.js'], vulnFile: [] };

  it('omits --approx by default and includes it when requested', () => {
    expect(buildJellyArgs(base, [], paths)).not.toContain('--approx');
    expect(buildJellyArgs({ ...base, approx: true }, [], paths)).toContain('--approx');
  });

  it('keeps entry files before the variadic --include-packages', () => {
    const args = buildJellyArgs({ ...base, approx: true, includePackages: ['react-native', 'ws'] }, [], paths);
    expect(args.indexOf('/proj/index.js')).toBeLessThan(args.indexOf('--include-packages'));
  });

  it('always requests unsupported-feature warnings (for the module-load gate)', () => {
    expect(buildJellyArgs(base, [], paths)).toContain('--warnings-unsupported');
  });

  it('always enables the modeling switches, on every scan', () => {
    // Jelly defaults all three OFF. --obj-spread and --proto only ADD value flow,
    // so they cannot manufacture a false not-reachable; they are unconditional so
    // pass 1, the shared value-flow export and the in-process solves stay the SAME
    // analysis (shared-dataflow reads one to replace the other).
    for (const flag of ['--obj-spread', '--proto', '--skip-tests'])
      expect(buildJellyArgs(base, [], paths)).toContain(flag);
    // Boolean flags, so they must not be mistaken for a value-taking option: each
    // is followed by another flag or a positional, never consumed as an argument.
    const args = buildJellyArgs({ ...base, dataflowJsonPath: '/t/df.json' }, [], paths);
    expect(args[args.indexOf('--obj-spread') + 1]).toBe('--proto');
    expect(args[args.indexOf('--proto') + 1]).toBe('--skip-tests');
    // And they stay ahead of the entry files, out of the variadic tail.
    expect(args.indexOf('--skip-tests')).toBeLessThan(args.indexOf('/proj/index.js'));
  });

  it('passes the per-module watchdog only with approx, and passes an explicit 0', () => {
    // Absent by default: no option ⇒ Jelly's own 120s default governs. Naming that
    // number here would pin it, so "unset" must stay the absence of the flag.
    expect(buildJellyArgs({ ...base, approx: true }, [], paths)).not.toContain('--approx-module-timeout');
    // Meaningless without the pass it bounds — approx off ⇒ never emitted.
    expect(
      buildJellyArgs({ ...base, approxModuleTimeoutSec: 30 }, [], paths),
    ).not.toContain('--approx-module-timeout');

    const args = buildJellyArgs({ ...base, approx: true, approxModuleTimeoutSec: 30 }, [], paths);
    expect(args[args.indexOf('--approx-module-timeout') + 1]).toBe('30');
    // Positional-safe: it must land ahead of the entry files, or the variadic
    // --include-packages would swallow its value.
    expect(args.indexOf('--approx-module-timeout')).toBeLessThan(args.indexOf('/proj/index.js'));

    // 0 is MEANINGFUL (disable the watchdog) and must reach Jelly. A truthiness
    // test anywhere in this chain would drop it and silently re-arm the watchdog —
    // the opposite of --max-indirections, whose 0 is spelled by OMITTING the flag.
    const off = buildJellyArgs({ ...base, approx: true, approxModuleTimeoutSec: 0 }, [], paths);
    expect(off[off.indexOf('--approx-module-timeout') + 1]).toBe('0');
  });

  it('never passes --parse-cache (the seam was removed; a leftover env var is ignored)', () => {
    const saved = process.env.MARABOU_PARSE_CACHE_DIR;
    try {
      process.env.MARABOU_PARSE_CACHE_DIR = '/tmp/pc';
      const a = buildJellyArgs(base, [], paths);
      expect(a).not.toContain('--parse-cache');
      expect(a).not.toContain('--parse-cache-max-mb');
    } finally {
      if (saved === undefined) delete process.env.MARABOU_PARSE_CACHE_DIR;
      else process.env.MARABOU_PARSE_CACHE_DIR = saved;
    }
  });

  it('keeps the phase budget and the per-module watchdog independent', () => {
    // Two different failures: the phase budget is checked BETWEEN modules, so it
    // cannot bound one wedged file; the watchdog cannot bound the pass. Neither
    // implies the other on the command line.
    const phaseOnly = buildJellyArgs({ ...base, approx: true, approxTimeoutSec: 300 }, [], paths);
    expect(phaseOnly).toContain('--approx-timeout');
    expect(phaseOnly).not.toContain('--approx-module-timeout');

    const moduleOnly = buildJellyArgs({ ...base, approx: true, approxModuleTimeoutSec: 30 }, [], paths);
    expect(moduleOnly).toContain('--approx-module-timeout');
    expect(moduleOnly).not.toContain('--approx-timeout');
  });

  it('serializes the value flow only when a path is requested', () => {
    // The artifact runs to tens of megabytes and costs seconds to export, so it is
    // written only for the taint strategy that reads it back.
    expect(buildJellyArgs(base, [], paths)).not.toContain('--dataflow-json');
    const args = buildJellyArgs({ ...base, dataflowJsonPath: '/t/df.json' }, [], paths);
    expect(args[args.indexOf('--dataflow-json') + 1]).toBe('/t/df.json');
    // Still positional-safe: the flag must not land after the entry files, where
    // the variadic --include-packages would swallow its value.
    expect(args.indexOf('--dataflow-json')).toBeLessThan(args.indexOf('/proj/index.js'));
  });
});

describe('parseDynamicLoadSites', () => {
  it('keeps only require/import loads, dropping benign property/method warnings', () => {
    const log = [
      "Warning: Unhandled 'require' at /app/src/loader.js:12:3",
      "Warning: Unhandled 'import' (no hints found) at /app/src/lazy.ts:5:10",
      'Warning: Dynamic property read at /app/node_modules/axios/lib/utils.js:318:7',
      'Warning: Dynamic method name at /app/node_modules/axios/lib/core/AxiosHeaders.js:240:3',
      'Analysis errors: 0, warnings: 4',
    ].join('\n');
    expect(parseDynamicLoadSites(log)).toEqual([
      '/app/src/loader.js:12:3',
      '/app/src/lazy.ts:5:10',
    ]);
  });

  it('is empty when there are no dynamic module loads', () => {
    expect(parseDynamicLoadSites('Warning: Dynamic property read at /a.js:1:1')).toEqual([]);
  });
});

/**
 * The command line in the scan log exists so an analyst can paste it into a shell
 * and re-run the identical analysis. That only holds if the quoting is right, so
 * it is checked against a REAL shell rather than against an expected string —
 * an expected string would only pin my idea of the rules.
 */
describe('shellQuote', () => {
  it('round-trips an argv through bash unchanged', () => {
    const argv = [
      '/usr/bin/node',
      '/path with spaces/main.js',
      '-b',
      "/it's/a/path",
      '--include-packages',
      '@scope/pkg',
      '--approx',
      'glob*star?',
      '',
    ];
    const line = shellQuote(argv);
    const out = execFileSync('bash', ['-c', `printf '%s\\n' ${line}`]).toString();
    expect(out.split('\n').slice(0, -1)).toEqual(argv);
  });

  it('leaves ordinary arguments unquoted, so the line stays readable', () => {
    expect(shellQuote(['node', 'main.js', '--approx', '/a/b.js'])).toBe(
      'node main.js --approx /a/b.js',
    );
  });
});

describe('jellyChildEnv — the heap cap must reach the Jelly subprocess', () => {
  const run = (
    approx: boolean,
    base: NodeJS.ProcessEnv,
  ): string => jellyChildEnv(approx, base).NODE_OPTIONS ?? '';

  it('applies the historical 8 GB default when nothing is configured', () => {
    expect(run(false, {})).toContain('--max-old-space-size=8192');
  });

  it('applies the CONFIGURED cap — the regression this fixes', () => {
    // Marabou delivers the cap through execArgv / a re-exec, never through
    // NODE_OPTIONS, so the old `if (!/--max-old-space-size/…)` guard never saw
    // it and pinned 8192. A user who set 4096 to keep the host safe still got a
    // Jelly allowed to take 8 GB.
    expect(run(false, { MARABOU_MAX_OLD_SPACE_MB: '4096' })).toContain(
      '--max-old-space-size=4096',
    );
    expect(run(false, { MARABOU_MAX_OLD_SPACE_MB: '12288' })).toContain(
      '--max-old-space-size=12288',
    );
  });

  it('still lets an explicit NODE_OPTIONS cap from the caller win', () => {
    const out = run(false, {
      MARABOU_MAX_OLD_SPACE_MB: '4096',
      NODE_OPTIONS: '--max-old-space-size=2048',
    });
    expect(out).toContain('--max-old-space-size=2048');
    expect(out).not.toContain('4096');
  });

  it('respects a caller cap spelled with underscores (Node accepts both)', () => {
    // Regression: only the hyphenated spelling was detected, so 8192 was appended
    // after `--max_old_space_size=2048` and, being last, silently won.
    const env = jellyChildEnv(false, { NODE_OPTIONS: '--max_old_space_size=2048' });
    expect(env.NODE_OPTIONS).toBe('--max_old_space_size=2048');
    expect(effectiveJellyHeap(env)).toEqual({ mb: 2048, source: 'node-options' });
  });

  it('preserves other NODE_OPTIONS flags instead of replacing them', () => {
    expect(run(false, { NODE_OPTIONS: '--enable-source-maps' })).toContain('--enable-source-maps');
  });

  it('prepends the approx crash guard only when approx is on', () => {
    expect(run(true, {})).toMatch(/--require .*approx-guard\.cjs/);
    expect(run(false, {})).not.toContain('approx-guard');
  });
});

describe('effectiveJellyHeap — the cap the watchdog and classifier must use', () => {
  it('reads a NODE_OPTIONS cap, which is what V8 enforces for the child', () => {
    // Regression: the watchdog used MARABOU_MAX_OLD_SPACE_MB / 8192 even when
    // NODE_OPTIONS carried a bigger cap, killing a healthy Jelly at ~9.4 GB.
    const env = jellyChildEnv(false, { NODE_OPTIONS: '--max-old-space-size=16384' });
    expect(effectiveJellyHeap(env)).toEqual({ mb: 16384, source: 'node-options' });
  });

  it('takes the LAST occurrence, as Node does', () => {
    expect(
      effectiveJellyHeap({ NODE_OPTIONS: '--max-old-space-size=4096 --max_old_space_size 2048' }).mb,
    ).toBe(2048);
  });

  it('agrees with jellyChildEnv when the cap comes from the env var or the default', () => {
    expect(effectiveJellyHeap(jellyChildEnv(false, { MARABOU_MAX_OLD_SPACE_MB: '4096' })).mb).toBe(4096);
    expect(effectiveJellyHeap({ MARABOU_MAX_OLD_SPACE_MB: '4096' })).toEqual({ mb: 4096, source: 'env' });
    expect(effectiveJellyHeap({})).toEqual({ mb: 8192, source: 'default' });
  });

  it('classifyJellyFailure defaults to the cap the run actually had', () => {
    const MB = 1024 * 1024;
    const r = {
      code: null,
      signal: 'SIGKILL' as const,
      timedOut: true,
      log: '',
      peakRssBytes: 12_000 * MB,
      heapCap: { mb: 16384, source: 'node-options' as const },
    };
    // 12 GB is far below 90% of a 16 GB cap: slow, not memory-bound.
    expect(classifyJellyFailure(r, true)).toBe('timeout');
  });
});

describe('classifyJellyFailure', () => {
  const run = (o: Partial<Parameters<typeof classifyJellyFailure>[0]>) => ({
    code: null,
    signal: null,
    timedOut: false,
    log: '',
    ...o,
  });

  it('reads an explicit V8 heap message as heap-cap, even when our timer fired', () => {
    // A run that printed "heap out of memory" was already out of memory when the
    // watchdog happened to fire. Reporting it as a timeout sends the analyst to
    // raise a time budget that was never the problem.
    expect(
      classifyJellyFailure(
        run({ timedOut: true, signal: 'SIGKILL', log: 'FATAL ERROR: JavaScript heap out of memory' }),
        true,
      ),
    ).toBe('heap-cap');
  });

  it('separates the approx NATIVE abort from a heap abort — both are SIGABRT', () => {
    expect(
      classifyJellyFailure(run({ signal: 'SIGABRT', log: 'Assertion failed: args[0]->IsString()' }), true),
    ).toBe('native-abort');
    expect(classifyJellyFailure(run({ signal: 'SIGABRT', log: 'Reached heap limit' }), true)).toBe(
      'heap-cap',
    );
  });

  it('falls back on approx for a silent SIGABRT: V8 normally prints, native code does not', () => {
    expect(classifyJellyFailure(run({ signal: 'SIGABRT' }), true)).toBe('native-abort');
    expect(classifyJellyFailure(run({ signal: 'SIGABRT' }), false)).toBe('heap-cap');
  });

  it('treats our own watchdog kill as a timeout, not an OOM', () => {
    // killTree uses SIGKILL, the same signal the OS OOM killer uses — only
    // `timedOut` (set solely by our timer) tells them apart.
    expect(classifyJellyFailure(run({ timedOut: true, signal: 'SIGKILL' }), true)).toBe('timeout');
  });

  it('treats an unexplained SIGKILL as an OS OOM kill', () => {
    expect(classifyJellyFailure(run({ signal: 'SIGKILL' }), true)).toBe('os-oom');
    expect(classifyJellyFailure(run({ code: 137 }), false)).toBe('os-oom');
  });

  it('does not guess when the process exited normally with no diagnosis', () => {
    expect(classifyJellyFailure(run({ code: 1, log: 'something else' }), false)).toBe('unknown');
  });
});

describe('classifyJellyFailure: memory pressure vs a plain timeout', () => {
  const MB = 1024 * 1024;
  const run = (o: Record<string, unknown>) => ({ code: null, signal: null, timedOut: false, log: '', ...o }) as never;

  it('reports the MEASURED case as heap-pressure, not timeout', () => {
    // mfe_web: Jelly sat at 10 602 MB against a 10 240 MB cap and our watchdog
    // SIGKILLed it. V8 never printed (it only reports once it gives up), so the
    // old rules saw timedOut+SIGKILL and said "timeout" — sending the analyst to
    // raise a time budget that was never the binding constraint.
    const r = run({ timedOut: true, signal: 'SIGKILL', peakRssBytes: 10_602 * MB });
    expect(classifyJellyFailure(r, true, 10_240)).toBe('heap-pressure');
  });

  it('still reports a genuinely slow, memory-light run as timeout', () => {
    const r = run({ timedOut: true, signal: 'SIGKILL', peakRssBytes: 800 * MB });
    expect(classifyJellyFailure(r, true, 10_240)).toBe('timeout');
  });

  it('falls back to timeout when no RSS could be sampled (non-Linux)', () => {
    // A missing reading must never be treated as a high one.
    const r = run({ timedOut: true, signal: 'SIGKILL' });
    expect(classifyJellyFailure(r, true, 10_240)).toBe('timeout');
  });

  it('needs to be genuinely close to the cap — 70% is still a timeout', () => {
    const r = run({ timedOut: true, peakRssBytes: 7_168 * MB });
    expect(classifyJellyFailure(r, true, 10_240)).toBe('timeout');
  });

  it('lets an explicit V8 heap message win over the RSS reading', () => {
    const r = run({ timedOut: true, peakRssBytes: 100 * MB, log: 'FATAL ERROR: Reached heap limit' });
    expect(classifyJellyFailure(r, true, 10_240)).toBe('heap-cap');
  });

  it('trusts an OBSERVED watchdog kill over every inference below it', () => {
    // `memoryPressureKill` is set only by our own sampler, after RSS stayed above
    // the threshold for the whole sustain window. That is measured evidence, so it
    // must beat the signal-based guesses — a SIGKILL that WE sent is not an OS OOM
    // kill, and a stale "Assertion failed" from a survived approx child is not the
    // cause of death either.
    expect(classifyJellyFailure(run({ memoryPressureKill: true, signal: 'SIGKILL' }), true)).toBe(
      'heap-pressure',
    );
    expect(
      classifyJellyFailure(
        run({ memoryPressureKill: true, signal: 'SIGKILL', log: 'Assertion failed: x' }),
        true,
      ),
    ).toBe('heap-pressure');
    // ... but not over V8 saying so itself: that names the exact limit that was hit.
    expect(
      classifyJellyFailure(
        run({ memoryPressureKill: true, log: 'FATAL ERROR: Reached heap limit' }),
        true,
      ),
    ).toBe('heap-cap');
  });

  it('names the silent exit that a dead approx child produces', () => {
    // Measured: killing the approx interpreter mid-analysis makes Jelly stop at
    // whatever module it was on and exit 0 — reporting success, writing no graph.
    expect(classifyJellyFailure(run({ code: 0, log: 'Ignoring module xml2js@0.4.23:lib/bom.js' }), true)).toBe(
      'silent-exit',
    );
  });

  it('does not call a real non-zero exit a silent exit', () => {
    expect(classifyJellyFailure(run({ code: 1, log: 'SyntaxError: bad entry' }), false)).toBe('unknown');
  });
});
