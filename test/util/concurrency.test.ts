import { describe, it, expect } from 'vitest';
import os from 'node:os';
import {
  autoConcurrency,
  concurrencySource,
  resolveConcurrency,
} from '../../src/util/concurrency.js';

describe('resolveConcurrency — flag > MARABOU_CONCURRENCY > auto', () => {
  it('an explicit value wins over the env var', () => {
    expect(resolveConcurrency(3, { MARABOU_CONCURRENCY: '5' })).toBe(3);
    expect(concurrencySource(3, { MARABOU_CONCURRENCY: '5' })).toBe('flag');
  });

  it('the env var is honoured when no flag is given', () => {
    expect(resolveConcurrency(undefined, { MARABOU_CONCURRENCY: '5' })).toBe(5);
    expect(concurrencySource(undefined, { MARABOU_CONCURRENCY: '5' })).toBe('env');
  });

  it('an invalid flag or env value falls through to auto, never NaN', () => {
    expect(resolveConcurrency(Number.NaN, { MARABOU_CONCURRENCY: 'x' })).toBe(autoConcurrency());
    expect(concurrencySource(Number.NaN, { MARABOU_CONCURRENCY: '0' })).toBe('auto');
  });
});

describe('autoConcurrency', () => {
  it('is at least 1 (never zero/negative — a fork always has to run)', () => {
    expect(autoConcurrency()).toBeGreaterThanOrEqual(1);
  });

  it('never exceeds (cores - 1), leaving a core for the orchestrator/OS', () => {
    const byCores = Math.max(1, os.cpus().length - 1);
    expect(autoConcurrency()).toBeLessThanOrEqual(byCores);
  });

  it('is capped (a very large host does not spawn unbounded forks)', () => {
    expect(autoConcurrency()).toBeLessThanOrEqual(8);
  });
});
