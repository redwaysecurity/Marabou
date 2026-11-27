import { readFileSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { classifyJellyLine } from '../../src/reachability/jelly/adapter.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

/**
 * Jelly's logger prints the MESSAGE ONLY and carries the level as an ANSI colour,
 * which `--no-tty` strips — so the scan log has to recover the severity from the
 * text. Most call sites hand-write `Warning:` / `Error:`; many do not.
 *
 * These tests re-derive the not-prefixed call sites FROM THE VENDORED FORK and
 * fail if `classifyJellyLine` misses one. Without that, the table would quietly
 * rot the next time the fork is updated, and the messages it would start missing
 * are precisely the ones worth reading — a sandbox escape, a module that would
 * not load.
 */
function tsFiles(dir: string): string[] {
  const out: string[] = [];
  for (const e of readdirSync(dir)) {
    const p = path.join(dir, e);
    if (statSync(p).isDirectory()) out.push(...tsFiles(p));
    else if (p.endsWith('.ts')) out.push(p);
  }
  return out;
}

/**
 * A representative LINE for every `logger.warn(...)` / `logger.error(...)` in the
 * fork: the template literal with each `${…}` replaced by a stand-in, so the
 * result reads like something Jelly would actually print. Taking only the head up
 * to the first interpolation is not enough — several messages start with an
 * interpolated value and are identified by their TAIL.
 */
function jellyCallSites(): { level: 'warn' | 'error'; line: string }[] {
  const out: { level: 'warn' | 'error'; line: string }[] = [];
  const re = /logger\.(warn|error)\(\s*`([^`]*)`/g;
  for (const f of tsFiles(path.join(root, 'vendor/jelly/src'))) {
    for (const m of readFileSync(f, 'utf8').matchAll(re)) {
      const line = (m[2] ?? '').replace(/\$\{[^}]*\}/g, 'X').trim();
      if (line) out.push({ level: m[1] as 'warn' | 'error', line });
    }
  }
  return out;
}

describe('Jelly log-level recovery', () => {
  it('classifies the messages that DO carry a prefix', () => {
    expect(classifyJellyLine("Error: Unable to resolve module 'expo' at /a/b.ts:1:1")).toBe('error');
    expect(classifyJellyLine('Warning: Dynamic property read at /a/b.js:3:1')).toBe('warn');
  });

  it('classifies ordinary progress output as info', () => {
    expect(classifyJellyLine('Analyzing module lodash@4.17.15:index.js (1)')).toBe('info');
    expect(classifyJellyLine('Call graph written to /tmp/x/callgraph.json')).toBe('info');
    expect(classifyJellyLine('Analysis errors: 0, warnings: 2717')).toBe('info');
  });

  it('recovers the level of the sandbox escape — the message that prompted this', () => {
    // Observed verbatim in a real scan, with an EMPTY tail: the thrown value
    // stringifies to nothing, so there is no exception text to go on either.
    expect(classifyJellyLine('Unexpected exception (insufficient sandboxing?):')).toBe('warn');
  });

  /**
   * Messages with NO textual signature — the template is (almost) entirely
   * interpolated, so nothing can be matched on. Each is listed with why leaving
   * it at `info` costs nothing, because "we could not match it" and "it does not
   * matter" are different claims and only the second justifies ignoring it.
   */
  const NO_SIGNATURE: { line: string; why: string }[] = [
    {
      line: 'X^ (column X)',
      why:
        'patternloader.ts / vulnerabilitydetector.ts: the caret pointer is the SECOND line of a ' +
        'two-line error whose first line is `Error: Pattern parse error:` — already classified.',
    },
    {
      line: 'X',
      why:
        'fragmentstate.ts: a bare `${t}` guarded by logger.isVerboseEnabled(); Marabou runs ' +
        '--loglevel info, so it is never printed.',
    },
    {
      line: 'X X found in X, missing in XX',
      why: 'compare.ts: the call-graph COMPARE output mode, which Marabou never invokes.',
    },
  ];

  it('covers every un-prefixed warn/error call site in the vendored fork', () => {
    const excused = new Set(NO_SIGNATURE.map((n) => n.line));
    const sites = jellyCallSites()
      .filter((s) => !/^(Warning|Error)/.test(s.line))
      .filter((s) => !excused.has(s.line));
    // The fork really does have some; if this ever hits zero the extraction
    // broke and the test below would pass vacuously.
    expect(sites.length).toBeGreaterThan(10);

    const missed = sites.filter((s) => classifyJellyLine(s.line) !== s.level);
    expect(
      missed.map((s) => `${s.level}: ${s.line}`),
      'these Jelly messages would be filed as `info` in the scan log',
    ).toEqual([]);
  });
});
