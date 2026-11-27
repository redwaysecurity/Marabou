import { describe, expect, it, beforeEach, afterEach } from 'vitest';
import { resolveConcurrency, autoConcurrency } from '../../src/util/concurrency.js';
import { heapPressurePolicy, HEAP_PRESSURE_ENV } from '../../src/util/heap.js';

/**
 * CLI and Web must resolve concurrency by the SAME rule. `marabou serve` used to
 * carry a hard-coded default of 1 while `npm run serve` auto-sized and honoured
 * `MARABOU_CONCURRENCY`, so the same server used a different amount of the machine
 * depending on which front door started it.
 */
describe('resolveConcurrency — one rule for both server entry points', () => {
  it('prefers an explicit setting over the environment', () => {
    expect(resolveConcurrency(3, { MARABOU_CONCURRENCY: '7' })).toBe(3);
  });

  it('falls back to MARABOU_CONCURRENCY when nothing explicit was given', () => {
    expect(resolveConcurrency(undefined, { MARABOU_CONCURRENCY: '7' })).toBe(7);
  });

  it('falls back to the auto policy when neither is set', () => {
    expect(resolveConcurrency(undefined, {})).toBe(autoConcurrency());
  });

  it('ignores a malformed value instead of yielding NaN', () => {
    // A NaN concurrency reaches JobQueue as "never run a job" — a hang, not an error.
    expect(resolveConcurrency(undefined, { MARABOU_CONCURRENCY: 'lots' })).toBe(autoConcurrency());
    expect(resolveConcurrency(0, {})).toBe(autoConcurrency());
    expect(resolveConcurrency(-2, {})).toBe(autoConcurrency());
    expect(resolveConcurrency(1.5, {})).toBe(autoConcurrency());
  });
});

/**
 * The active watchdog's trip condition. Every assertion here is about NOT firing:
 * a preemptive kill throws away an analysis, so the policy has to be conservative
 * by construction, not by luck.
 */
describe('heapPressurePolicy — conservative by construction', () => {
  it('is disabled when no heap cap is configured', () => {
    // Without a cap there is no ceiling to be near. Guessing one from host RAM
    // would read "this host is busy" as "this analysis is doomed".
    expect(heapPressurePolicy(undefined, {}).enabled).toBe(false);
    expect(heapPressurePolicy(0, {}).enabled).toBe(false);
  });

  it('places the threshold ABOVE the heap cap, because RSS exceeds the heap', () => {
    // V8's cap bounds the old space; RSS also carries code, stacks and external
    // allocations (~1.25x the heap on a real failing run). A threshold at or below
    // the cap would fire on processes that were going to finish.
    const p = heapPressurePolicy(8192, {});
    expect(p.enabled).toBe(true);
    expect(p.thresholdBytes).toBeGreaterThan(8192 * 1024 * 1024);
    expect(p.capMb).toBe(8192);
  });

  it('requires a sustained plateau, not a single sample', () => {
    expect(heapPressurePolicy(8192, {}).sustainedMs).toBeGreaterThanOrEqual(30_000);
  });

  it('can be turned off entirely', () => {
    for (const off of ['off', '0', 'false', 'OFF']) {
      expect(heapPressurePolicy(8192, { [HEAP_PRESSURE_ENV]: off }).enabled).toBe(false);
    }
  });

  it('honours explicit tuning', () => {
    const p = heapPressurePolicy(1000, {
      MARABOU_HEAP_PRESSURE_RATIO: '2',
      MARABOU_HEAP_PRESSURE_SUSTAIN_SEC: '10',
    });
    expect(p.thresholdBytes).toBe(2000 * 1024 * 1024);
    expect(p.sustainedMs).toBe(10_000);
  });

  it('ignores a malformed ratio rather than disarming or over-arming the watchdog', () => {
    const bad = heapPressurePolicy(8192, { MARABOU_HEAP_PRESSURE_RATIO: 'x' });
    expect(bad.thresholdBytes).toBe(heapPressurePolicy(8192, {}).thresholdBytes);
  });
});
