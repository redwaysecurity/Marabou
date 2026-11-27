import { afterEach, describe, expect, it } from 'vitest';
import { c, setColorEnabled } from '../../src/util/colors.js';

/**
 * `bold` and `dim` both terminate with SGR 22. Nesting a plain `bold` inside a
 * `dim` string therefore closes BOTH at the inner reset, and the remainder of
 * the line silently renders at full brightness. `boldIn` re-opens dim so the
 * surrounding text keeps it — this is invisible in a screenshot and easy to
 * reintroduce, hence the test.
 */
afterEach(() => setColorEnabled(false));

describe('boldIn — bolding inside dim text', () => {
  it('re-opens dim after the bold so the rest of the line stays dim', () => {
    setColorEnabled(true);
    const out = c.dim(`${c.boldIn('VALUE')} trailing`);
    // The bold's reset must be followed by a dim re-open, not by bare text.
    expect(out).toContain('\x1b[1mVALUE\x1b[22m\x1b[2m');
    expect(out.endsWith('\x1b[22m')).toBe(true);
  });

  it('plain bold inside dim LOSES the dim — the bug this exists to avoid', () => {
    setColorEnabled(true);
    const broken = c.dim(`${c.bold('VALUE')} trailing`);
    // After the inner reset the text continues with no styling re-applied.
    expect(broken).toContain('\x1b[1mVALUE\x1b[22m trailing');
    expect(broken).not.toContain('\x1b[22m\x1b[2m');
  });

  it('emits no escape codes when colors are disabled (piped output / NO_COLOR)', () => {
    setColorEnabled(false);
    expect(c.dim(`${c.boldIn('VALUE')} trailing`)).toBe('VALUE trailing');
  });
});
