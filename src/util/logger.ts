/* Minimal stderr logger. Stdout is reserved for machine-readable JSON output. */
import { ACTOR, scanLog } from './scan-log.js';

let verbose = false;

export function setVerbose(v: boolean): void {
  verbose = v;
}

/**
 * When an animated progress spinner owns the current stderr line, it registers a
 * clearer here so log lines erase the spinner first and land ABOVE it instead of
 * corrupting the animation. The spinner redraws itself on its next tick.
 */
let clearLine: (() => void) | undefined;

export function setLineClearer(fn: (() => void) | undefined): void {
  clearLine = fn;
}

function write(line: string): void {
  clearLine?.();
  process.stderr.write(line);
}

/**
 * Mirror every diagnostic into the scan log when one is open. This is what makes
 * the log complete for free: the warnings that explain a degraded analysis — an
 * unbounded load closure, a dropped `--approx`, an unresolvable import — are
 * already emitted here, so instrumenting the LOGGER captures them all without
 * touching a single call site.
 *
 * `debug` is mirrored REGARDLESS of `verbose`. The file is the verbose record;
 * the stderr gate is about not drowning an interactive run, and applying it here
 * would silently drop detail from the artifact whose whole purpose is detail.
 *
 * Attribution is deliberately generic (`marabou`). A step knows who ran it and
 * says so explicitly; an ambient diagnostic does not, and inventing an actor for
 * it would be a guess printed as a fact.
 */
function mirror(level: 'info' | 'warn' | 'error' | 'debug', msg: string): void {
  if (scanLog.enabled()) scanLog.write({ level, actor: ACTOR.marabou, msg });
}

export const logger = {
  info(msg: string): void {
    mirror('info', msg);
    write(`${msg}\n`);
  },
  warn(msg: string): void {
    mirror('warn', msg);
    write(`warning: ${msg}\n`);
  },
  error(msg: string): void {
    mirror('error', msg);
    write(`error: ${msg}\n`);
  },
  debug(msg: string): void {
    mirror('debug', msg);
    if (verbose) write(`debug: ${msg}\n`);
  },
};
