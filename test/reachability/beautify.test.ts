import { describe, expect, it } from 'vitest';
import {
  beautifyAround,
  beautifySource,
  isMinifiedSource,
  offsetOf,
} from '../../src/reachability/util/beautify.js';

describe('isMinifiedSource', () => {
  it('flags *.min.js by path regardless of content', () => {
    expect(isMinifiedSource('var a=1;\n', 'dist/foo.min.js')).toBe(true);
    expect(isMinifiedSource('var a=1;\n', 'dist/foo.production.min.cjs')).toBe(true);
  });

  it('flags a file with a very long line', () => {
    expect(isMinifiedSource('x'.repeat(5000))).toBe(true);
    expect(isMinifiedSource('short\n'.repeat(50))).toBe(false);
  });

  it('does not flag ordinary multi-line source by path', () => {
    const src = ['function f() {', '  return 1;', '}'].join('\n');
    expect(isMinifiedSource(src, 'src/app.ts')).toBe(false);
  });
});

describe('offsetOf', () => {
  it('resolves a 1-based (line,col) to a char offset', () => {
    const text = 'abc\ndefg\nhij';
    expect(offsetOf(text, 1, 1)).toBe(0);
    expect(offsetOf(text, 2, 1)).toBe(4); // 'd'
    expect(offsetOf(text, 3, 2)).toBe(10); // 'i'
  });
});

describe('beautifyAround', () => {
  it('beautifies a minified region and focuses the matched call', () => {
    const pre = 'var a=1;'.repeat(400);
    const mid = 'r.useNavigate();';
    const post = 'function q(){return 2}'.repeat(200);
    const text = pre + mid + post;
    const start = pre.length;
    const end = pre.length + mid.length;

    const region = beautifyAround(text, start, end);
    expect(region.lines.length).toBeGreaterThan(3);
    // The focus line holds the matched call.
    expect(region.lines[region.focusLine - 1]).toContain('useNavigate');
    // Beautified output is indented (multi-line), not one giant line.
    expect(region.lines.some((l) => l.startsWith('  '))).toBe(true);
  });

  it('falls back to the original text when it cannot beautify', () => {
    // Not throwing is the contract; garbage still returns something.
    expect(typeof beautifySource('=='.repeat(10))).toBe('string');
  });
});
