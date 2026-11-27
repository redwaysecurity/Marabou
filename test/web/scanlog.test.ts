import { describe, expect, it } from 'vitest';
import {
  commandLineOf,
  emptyReason,
  filterLogEntries,
  formatDuration,
  hasDetail,
  type LogFilter,
} from '../../web/src/scanlog.js';
import type { ScanLogDigestEntry, ScanLogLevel } from '../../web/src/types.js';

function entry(over: Partial<ScanLogDigestEntry> = {}): ScanLogDigestEntry {
  return {
    key: over.key ?? Math.random().toString(36),
    level: 'info',
    actor: 'marabou',
    message: 'msg',
    sample: 'msg',
    count: 1,
    firstSeq: 0,
    firstTs: 't',
    ...over,
  };
}

const NO_FILTER: LogFilter = { levels: new Set<ScanLogLevel>(), actor: '', query: '' };

describe('scan log filtering', () => {
  const entries = [
    entry({ key: 'a', level: 'error', actor: 'jelly', sample: "Error: Unable to resolve module 'expo'" }),
    entry({ key: 'b', level: 'warn', actor: 'jelly', sample: 'Warning: Dynamic property read at /a/b.js:3:1', count: 889 }),
    entry({ key: 'c', level: 'step', actor: 'marabou/orchestrator', step: 'analyze-packages', sample: 'Analyzing 33 package(s)' }),
  ];

  it('an EMPTY level set means no constraint, not "match nothing"', () => {
    expect(filterLogEntries(entries, NO_FILTER)).toHaveLength(3);
  });

  it('filters by level', () => {
    const got = filterLogEntries(entries, { ...NO_FILTER, levels: new Set<ScanLogLevel>(['error']) });
    expect(got.map((e) => e.key)).toEqual(['a']);
  });

  it('accepts several levels at once', () => {
    const got = filterLogEntries(entries, {
      ...NO_FILTER,
      levels: new Set<ScanLogLevel>(['error', 'warn']),
    });
    expect(got.map((e) => e.key)).toEqual(['a', 'b']);
  });

  it('filters by actor', () => {
    expect(filterLogEntries(entries, { ...NO_FILTER, actor: 'jelly' }).map((e) => e.key)).toEqual([
      'a',
      'b',
    ]);
  });

  it('searches the RAW sample, not the normalized key', () => {
    // A reader searching for a path or a line number must find it — normalization
    // is precisely what removed those from `message`.
    expect(filterLogEntries(entries, { ...NO_FILTER, query: '/a/b.js' }).map((e) => e.key)).toEqual([
      'b',
    ]);
    expect(filterLogEntries(entries, { ...NO_FILTER, query: '3:1' }).map((e) => e.key)).toEqual(['b']);
  });

  it('searches the step id and the actor too', () => {
    expect(filterLogEntries(entries, { ...NO_FILTER, query: 'analyze-pack' }).map((e) => e.key)).toEqual(
      ['c'],
    );
    expect(filterLogEntries(entries, { ...NO_FILTER, query: 'orchestr' }).map((e) => e.key)).toEqual([
      'c',
    ]);
  });

  it('finds a Jelly command line through the detail', () => {
    const withCmd = [entry({ key: 'j', detail: { commandLine: 'node main.js --approx' } })];
    expect(filterLogEntries(withCmd, { ...NO_FILTER, query: '--approx' })).toHaveLength(1);
  });

  it('combines dimensions conjunctively', () => {
    const got = filterLogEntries(entries, {
      levels: new Set<ScanLogLevel>(['warn']),
      actor: 'jelly',
      query: 'dynamic',
    });
    expect(got.map((e) => e.key)).toEqual(['b']);
    // One dimension excluding is enough to exclude.
    expect(
      filterLogEntries(entries, { ...NO_FILTER, levels: new Set<ScanLogLevel>(['warn']), actor: 'marabou/orchestrator' }),
    ).toHaveLength(0);
  });
});

describe('empty-view explanation', () => {
  it('says the log itself is empty when it is', () => {
    expect(emptyReason([], NO_FILTER)).toBe('This log has no records.');
  });

  it('names every active filter so a blank page is never unexplained', () => {
    const reason = emptyReason([entry()], {
      levels: new Set<ScanLogLevel>(['error']),
      actor: 'jelly',
      query: 'nope',
    })!;
    expect(reason).toContain('Errors');
    expect(reason).toContain('jelly');
    expect(reason).toContain('nope');
  });

  it('has nothing to explain when no filter is active', () => {
    expect(emptyReason([entry()], NO_FILTER)).toBeUndefined();
  });
});

describe('row helpers', () => {
  it('surfaces a command line only when there is one', () => {
    expect(commandLineOf(entry({ detail: { commandLine: 'node main.js' } }))).toBe('node main.js');
    expect(commandLineOf(entry({ detail: { exitCode: 0 } }))).toBeUndefined();
    expect(commandLineOf(entry())).toBeUndefined();
  });

  it('offers an expander only for entries that carry detail', () => {
    expect(hasDetail(entry({ detail: { exitCode: 0 } }))).toBe(true);
    expect(hasDetail(entry({ detail: {} }))).toBe(false);
    expect(hasDetail(entry())).toBe(false);
  });

  it('formats durations at a readable scale', () => {
    expect(formatDuration(12)).toBe('12ms');
    expect(formatDuration(1779)).toBe('1.8s');
    expect(formatDuration(125_000)).toBe('2m 5s');
  });
});
