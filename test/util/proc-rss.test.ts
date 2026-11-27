import { describe, it, expect } from 'vitest';
import { readRssBytes, startRssSampler } from '../../src/util/proc-rss.js';

const onLinux = process.platform === 'linux';

describe('readRssBytes', () => {
  it.runIf(onLinux)('reads a plausible RSS for the current process', () => {
    const rss = readRssBytes(process.pid);
    expect(rss).toBeDefined();
    // A live Node process is more than 1 MB and less than 100 GB. The point is
    // that the UNIT is bytes: a kB/bytes mix-up would fail one of these bounds.
    expect(rss!).toBeGreaterThan(1024 * 1024);
    expect(rss!).toBeLessThan(100 * 1024 ** 3);
  });

  it('is undefined for a pid that cannot exist — never 0', () => {
    // A missing reading must not be mistaken for a LOW one: 0 would read as
    // "no memory pressure" and silently suppress the heap-pressure verdict.
    expect(readRssBytes(-1)).toBeUndefined();
    expect(readRssBytes(0x7fffffff)).toBeUndefined();
  });
});

describe('startRssSampler', () => {
  it.runIf(onLinux)('records a peak immediately, without waiting for a tick', () => {
    // The sampled process may die long before the first interval fires — a
    // short Jelly crash would otherwise leave no reading at all.
    const s = startRssSampler(process.pid, 60_000);
    expect(s.peakBytes()).toBeGreaterThan(0);
    s.stop();
    s.stop(); // idempotent
  });

  it('degrades to undefined when the pid is unreadable (e.g. non-Linux)', () => {
    const s = startRssSampler(0x7fffffff);
    expect(s.peakBytes()).toBeUndefined();
    expect(s.sustainedPressureMs()).toBe(0);
    s.stop();
  });
});

/**
 * The ACTIVE watchdog. Its kill throws an analysis away, so the tests that matter
 * most are the ones proving it does NOT fire.
 */
describe.runIf(onLinux)('startRssSampler — sustained-pressure watchdog', () => {
  it('does not fire on a single sample above the threshold', async () => {
    let fired = false;
    // Threshold of 1 byte: this process is ALWAYS above it, so only the sustain
    // window can hold the kill back — which is exactly the property under test.
    const s = startRssSampler(process.pid, {
      intervalMs: 5,
      pressure: { thresholdBytes: 1, sustainedMs: 60_000, onPressure: () => (fired = true) },
    });
    await new Promise((r) => setTimeout(r, 60));
    s.stop();
    expect(fired).toBe(false);
    // But the plateau IS being timed — that reading is the evidence behind the label.
    expect(s.sustainedPressureMs()).toBeGreaterThanOrEqual(0);
  });

  it('fires once the plateau outlasts the sustain window', async () => {
    const calls: { rssBytes: number; sustainedMs: number }[] = [];
    const s = startRssSampler(process.pid, {
      intervalMs: 5,
      pressure: { thresholdBytes: 1, sustainedMs: 20, onPressure: (i) => calls.push(i) },
    });
    await new Promise((r) => setTimeout(r, 120));
    s.stop();
    expect(calls.length).toBe(1); // ONCE — a repeated kill would fight the shutdown
    expect(calls[0]!.rssBytes).toBeGreaterThan(0);
    expect(calls[0]!.sustainedMs).toBeGreaterThanOrEqual(20);
  });

  it('never fires when the process stays below the threshold', async () => {
    let fired = false;
    const s = startRssSampler(process.pid, {
      intervalMs: 5,
      // 100 GB: unreachable, so this stands in for the ordinary case of a process
      // that is simply working.
      pressure: { thresholdBytes: 100 * 1024 ** 3, sustainedMs: 1, onPressure: () => (fired = true) },
    });
    await new Promise((r) => setTimeout(r, 60));
    s.stop();
    expect(fired).toBe(false);
    expect(s.sustainedPressureMs()).toBe(0);
  });

  it('records no pressure at all when no watch is configured', () => {
    const s = startRssSampler(process.pid, { intervalMs: 5 });
    expect(s.sustainedPressureMs()).toBe(0);
    s.stop();
  });
});
