import { describe, expect, it, vi } from 'vitest';
import os from 'node:os';
import { startMemoryWatchdog } from '../../src/util/memory-watchdog.js';
import { logger } from '../../src/util/logger.js';

/**
 * The watchdog exists for the ONE failure mode that cannot report itself: the OS
 * OOM killer sends SIGKILL, which is uncatchable, so nothing can run afterwards.
 * Observed on a real run — `--taint-scope full` on a 895-package app was killed
 * mid-analysis and printed nothing at all, leaving only a shell exit code of 137.
 * The warning emitted BEFORE the kill is the only diagnostic that survives.
 */
describe('memory watchdog', () => {
  it('warns once per threshold as RSS climbs, and names the remedies', async () => {
    const total = os.totalmem();
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => {});
    // Report 95% of host RAM: crosses every threshold at once.
    const rss = vi.spyOn(process.memoryUsage, 'rss').mockReturnValue(total * 0.95);
    vi.useFakeTimers();
    try {
      const w = startMemoryWatchdog('the taint pass');
      await vi.advanceTimersByTimeAsync(3_100);
      const messages = warn.mock.calls.map((c) => String(c[0]));
      // One line per threshold, plus the single remedies line.
      expect(messages.some((m) => /host RAM/.test(m))).toBe(true);
      expect(messages.some((m) => /exit code 137/.test(m))).toBe(true);
      expect(messages.some((m) => /--concurrency 1/.test(m))).toBe(true);
      expect(messages.some((m) => /taint-scope full/.test(m))).toBe(true);

      // Crossing again must NOT re-warn — a long run cannot spam the log.
      const before = warn.mock.calls.length;
      await vi.advanceTimersByTimeAsync(9_000);
      expect(warn.mock.calls.length).toBe(before);
      w.stop();
    } finally {
      vi.useRealTimers();
      rss.mockRestore();
      warn.mockRestore();
    }
  });

  it('stays silent while memory is comfortable', async () => {
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => {});
    const rss = vi.spyOn(process.memoryUsage, 'rss').mockReturnValue(os.totalmem() * 0.05);
    vi.useFakeTimers();
    try {
      const w = startMemoryWatchdog('the taint pass');
      await vi.advanceTimersByTimeAsync(12_000);
      expect(warn).not.toHaveBeenCalled();
      w.stop();
    } finally {
      vi.useRealTimers();
      rss.mockRestore();
      warn.mockRestore();
    }
  });

  it('can be disabled, and never keeps the process alive', () => {
    const w = startMemoryWatchdog('x', { enabled: false });
    expect(() => { w.stop(); w.stop(); }).not.toThrow();
  });
});
