import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { FRAMEWORK_INVOCATIONS } from '../../src/reachability/framework/registry.js';

/**
 * Documented counts must match the code.
 *
 * Prose carries several numbers that live far from what produces them — how many
 * framework contracts are modelled, how many frameworks they span. Both have
 * silently gone stale: the contract count sat at 68 while the registry held 85.
 * Nobody notices, because nothing fails.
 *
 * So the counts are asserted here. A legitimate addition makes this fail with the
 * new number in the message; updating the sentence is the fix. That is deliberate
 * — writing the number down is part of adding the thing, not a separate chore
 * someone remembers later.
 *
 * If a sentence is REWORDED so a pattern no longer matches, the test fails rather
 * than skipping. A guard that quietly stops looking is the failure it exists to
 * prevent.
 */
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const read = (rel: string): string => readFileSync(path.join(root, rel), 'utf8');

/** Every occurrence of `pattern`'s first capture group, as numbers. */
function counts(rel: string, pattern: RegExp): number[] {
  const found = [...read(rel).matchAll(pattern)].map((m) => Number(m[1]));
  expect(
    found.length,
    `No match for ${pattern} in ${rel} — the sentence was reworded; update this test's ` +
      'pattern (or the doc), do not leave the count unchecked.',
  ).toBeGreaterThan(0);
  return found;
}

describe('documented counts match the code', () => {
  it('contract count', () => {
    const actual = FRAMEWORK_INVOCATIONS.length;
    for (const [rel, re] of [
      ['README.md', /(\d+) contracts\*\*/g],
      ['src/reachability/framework/CLAUDE.md', /\*\*(\d+) contracts across/g],
    ] as const) {
      for (const n of counts(rel, re)) {
        expect(n, `${rel} says ${n} contracts; the registry has ${actual}`).toBe(actual);
      }
    }
  });

  it('framework-identifier count', () => {
    const actual = new Set(FRAMEWORK_INVOCATIONS.map((i) => i.framework)).size;
    for (const n of counts('README.md', /\*\*(\d+) frameworks/g)) {
      expect(n, `README.md says ${n} frameworks; the registry has ${actual}`).toBe(actual);
    }
  });
});
