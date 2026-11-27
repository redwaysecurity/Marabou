/*
 * Tiny ANSI color helper — no dependency. Colors are enabled only when the
 * summary's destination (stdout) is a TTY, unless overridden by the standard
 * NO_COLOR / FORCE_COLOR environment variables.
 */

function detectEnabled(): boolean {
  if (process.env.NO_COLOR) return false;
  const force = process.env.FORCE_COLOR;
  if (force !== undefined) return force !== '0' && force !== 'false';
  return Boolean(process.stdout.isTTY);
}

let enabled = detectEnabled();

/** Override color enablement (mainly for tests). */
export function setColorEnabled(value: boolean): void {
  enabled = value;
}

export function colorsEnabled(): boolean {
  return enabled;
}

function wrap(open: number, close: number): (s: string) => string {
  return (s: string) => (enabled ? `\x1b[${open}m${s}\x1b[${close}m` : s);
}

/**
 * Bold a fragment that sits INSIDE dim text.
 *
 * Both `dim` (SGR 2) and `bold` (SGR 1) terminate with the SAME reset, SGR 22.
 * So `dim(a + bold(b) + c)` closes the dim at `b`'s end and renders `c` at full
 * brightness — the rest of the line silently loses its styling. This re-opens
 * dim after the bold so the surrounding text keeps it.
 */
function boldInsideDim(s: string): string {
  return enabled ? `\x1b[1m${s}\x1b[22m\x1b[2m` : s;
}

export const c = {
  bold: wrap(1, 22),
  dim: wrap(2, 22),
  /** Bold inside a dimmed string — see `boldInsideDim`. */
  boldIn: boldInsideDim,
  red: wrap(31, 39),
  green: wrap(32, 39),
  yellow: wrap(33, 39),
  blue: wrap(34, 39),
  magenta: wrap(35, 39),
  cyan: wrap(36, 39),
  gray: wrap(90, 39),
};
