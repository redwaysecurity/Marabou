import { describe, expect, it } from 'vitest';
import {
  capEnvFor,
  capForRole,
  describeResourceFailure,
} from '../../src/util/resource-failure.js';
import { APPROX_HEAP_MB_ENV, HEAP_MB_ENV } from '../../src/util/heap.js';
import { approxChildResourceCause } from '../../src/reachability/jelly/adapter.js';

/**
 * The point of these records is that a scan which died of memory says WHICH of the
 * four processes died and what it was allowed to hold. Three of them can die this
 * way, their allowances come from different variables, and for two of the causes
 * the remedies are OPPOSITE — so a message that gets the process wrong sends the
 * reader to the wrong knob.
 */
describe('describeResourceFailure names the process and its allowance', () => {
  const env = { [HEAP_MB_ENV]: '8192', [APPROX_HEAP_MB_ENV]: '2048' };

  it('distinguishes the three processes by name', () => {
    const worker = describeResourceFailure({ role: 'worker', cause: 'heap-cap' }, env);
    const jelly = describeResourceFailure({ role: 'jelly', cause: 'heap-cap' }, env);
    const approx = describeResourceFailure({ role: 'approx', cause: 'heap-cap' }, env);
    expect(worker.summary).toContain('ANALYSIS WORKER');
    expect(jelly.summary).toContain('JELLY SUBPROCESS');
    expect(approx.summary).toContain('APPROX INTERPRETER');
    // …and each one points at the variable that actually governs it.
    expect(worker.detail.capEnv).toBe(HEAP_MB_ENV);
    expect(jelly.detail.capEnv).toBe(HEAP_MB_ENV);
    expect(approx.detail.capEnv).toBe(APPROX_HEAP_MB_ENV);
  });

  it('reports the interpreter as INHERITING when it has no cap of its own', () => {
    // The failure mode the separate knob exists to prevent: with only the analysis
    // cap set, the interpreter is allowed the analysis's entire allowance and
    // competes with its own parent. "Not configured" alone would hide that number.
    const only = { [HEAP_MB_ENV]: '10240' };
    expect(capForRole('approx', only)).toEqual({ mb: 10240, configured: false, inherited: true });
    const d = describeResourceFailure({ role: 'approx', cause: 'heap-cap' }, only);
    expect(d.summary).toContain('INHERITED');
    expect(d.summary).toContain('10240 MB');
    expect(d.detail.capInherited).toBe(true);
  });

  it('gives OPPOSITE remedies for an own-cap abort and an OS OOM kill', () => {
    const ownCap = describeResourceFailure({ role: 'jelly', cause: 'heap-cap' }, env);
    const osOom = describeResourceFailure({ role: 'jelly', cause: 'os-oom' }, env);
    expect(ownCap.remedy).toContain(`raise ${HEAP_MB_ENV}`);
    // Raising the cap when the KERNEL intervened only lets the process climb
    // further before it is killed again — the one advice that must never leak here.
    expect(osOom.remedy).toContain('Do NOT raise');
    expect(osOom.remedy).toContain('lower');
  });

  it('offers per-process remedies, not one generic list', () => {
    const jelly = describeResourceFailure({ role: 'jelly', cause: 'heap-cap' }, env);
    const approx = describeResourceFailure({ role: 'approx', cause: 'heap-cap' }, env);
    const worker = describeResourceFailure({ role: 'worker', cause: 'os-oom' }, env);
    expect(jelly.remedy).toContain('--max-indirections 3');
    expect(approx.remedy).toContain('--no-approx');
    expect(approx.remedy).toContain('--app-packages');
    expect(worker.remedy).toContain('taint');
  });

  it('carries the numbers a later tuning pass needs, structured', () => {
    const d = describeResourceFailure(
      {
        role: 'jelly',
        cause: 'heap-pressure',
        pkg: 'lodash',
        peakRssBytes: 10_126 * 1024 * 1024,
        signal: 'SIGKILL',
        exitCode: null,
      },
      env,
    );
    expect(d.detail).toMatchObject({
      role: 'jelly',
      cause: 'heap-pressure',
      capMb: 8192,
      capConfigured: true,
      peakRssMb: 10_126,
      package: 'lodash',
      signal: 'SIGKILL',
    });
    expect(d.detail.hostTotalMb).toBeGreaterThan(0);
  });

  it('capEnvFor is the only place the role→variable mapping lives', () => {
    expect(capEnvFor('worker')).toBe(HEAP_MB_ENV);
    expect(capEnvFor('jelly')).toBe(HEAP_MB_ENV);
    expect(capEnvFor('approx')).toBe(APPROX_HEAP_MB_ENV);
  });
});

/**
 * Since the fork gained an exit/error handler the interpreter's death no longer
 * fails anything: Jelly continues on the hints it already has and exits 0 with a
 * call graph. Sound — hints only ADD edges — but it means a package can come back
 * with quietly reduced recall, and this line is the only notice.
 */
describe('approxChildResourceCause', () => {
  it('reads SIGABRT as the interpreter hitting its OWN cap', () => {
    const log =
      'Error: Approximate interpretation process died unexpectedly (signal SIGABRT). Continuing…';
    expect(approxChildResourceCause(log)).toEqual({
      cause: 'heap-cap',
      signal: 'SIGABRT',
      exitCode: null,
    });
  });

  it('reads SIGKILL as the kernel OOM killer', () => {
    const log = 'Error: Approximate interpretation process died unexpectedly (signal SIGKILL).';
    expect(approxChildResourceCause(log)?.cause).toBe('os-oom');
  });

  it('is undefined for a death that is NOT a resource problem', () => {
    // A clean non-zero exit is a crash in force-executed code, not memory. Naming
    // it a resource failure would hand the reader a memory knob that cannot help.
    expect(
      approxChildResourceCause(
        'Error: Approximate interpretation process died unexpectedly (exit code 7).',
      ),
    ).toBeUndefined();
    expect(approxChildResourceCause('nothing to see here')).toBeUndefined();
  });
});
