import { setLineClearer } from './logger.js';
import { beginStep } from './scan-log.js';

/**
 * Progress reporting seam handed to the orchestrators. They announce phases and
 * (optionally) determinate progress; the CLI supplies an implementation that
 * animates on a TTY. Library callers can pass nothing and get the no-op.
 */
export interface ProgressReporter {
  /** Announce a new phase (indeterminate). */
  phase(label: string): void;
  /** Update determinate progress within the current phase. */
  progress(current: number, total: number): void;
}

/** CLI-side controller adds start/stop lifecycle around the reporter. */
export interface ProgressController extends ProgressReporter {
  start(): void;
  /** Finish successfully (marks the last phase done). Idempotent. */
  stop(): void;
  /** Tear down without a success mark (on error). Idempotent. */
  abort(): void;
}

/**
 * Stable step id derived from a phase label. Digits are dropped first because
 * several labels embed a count (`Querying OSV.dev for 1309 dependencies`) — the
 * id has to be the same across runs for the log to be groupable by step.
 */
function stepId(label: string): string {
  return label
    .toLowerCase()
    .replace(/\d+/g, '')
    .replace(/[^a-z]+/g, '-')
    .replace(/^-|-$/g, '')
    .slice(0, 60);
}

/**
 * Decorate a reporter so every phase it announces is ALSO a timed step in the
 * scan log, attributed to whoever owns this reporter and by what mechanism.
 *
 * Done once per orchestration layer rather than at each `phase()` call site:
 * the phases already ARE the steps of a scan, so wrapping keeps the log and the
 * progress display from drifting apart, and a phase added later is captured
 * without anyone remembering to log it.
 *
 * `finish()` closes the last phase; without it the final step would have a start
 * and no end — which is the log's signal for "died here" and must not be faked.
 */
export function loggedProgress(
  inner: ProgressReporter,
  ctx: { actor: string; how: string },
): ProgressReporter & { finish(extra?: Record<string, unknown>): void } {
  let endCurrent: ((extra?: Record<string, unknown>) => void) | undefined;
  const close = (extra?: Record<string, unknown>): void => {
    endCurrent?.(extra);
    endCurrent = undefined;
  };
  return {
    phase(label: string): void {
      close();
      endCurrent = beginStep({ actor: ctx.actor, how: ctx.how, step: stepId(label), msg: label });
      inner.phase(label);
    },
    progress(current: number, total: number): void {
      inner.progress(current, total);
    },
    finish(extra?: Record<string, unknown>): void {
      close(extra);
    },
  };
}

/** No-op reporter (default for library use). */
export const noopProgress: ProgressController = {
  phase() {},
  progress() {},
  start() {},
  stop() {},
  abort() {},
};

const ESC = '\x1b[';
const dim = (s: string): string => `${ESC}2m${s}${ESC}22m`;
const cyan = (s: string): string => `${ESC}36m${s}${ESC}39m`;
const green = (s: string): string => `${ESC}32m${s}${ESC}39m`;
const CLEAR_LINE = `\r${ESC}K`;

const FRAMES = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
const BAR_WIDTH = 22;

function bar(current: number, total: number): string {
  const ratio = total > 0 ? Math.min(1, current / total) : 0;
  const filled = Math.round(ratio * BAR_WIDTH);
  return `${dim('[')}${cyan('█'.repeat(filled))}${dim('░'.repeat(BAR_WIDTH - filled))}${dim(']')}`;
}

/** Animated single-line spinner + determinate bar on stderr (TTY only). */
class TtyProgress implements ProgressController {
  private timer: NodeJS.Timeout | undefined;
  private frame = 0;
  private label = '';
  private current = 0;
  private total = 0;
  private stopped = false;

  start(): void {
    // Let the logger clear our line before printing so log lines land ABOVE the
    // spinner instead of corrupting it.
    setLineClearer(() => process.stderr.write(CLEAR_LINE));
    this.timer = setInterval(() => this.render(), 90);
    if (this.timer.unref) this.timer.unref();
  }

  phase(label: string): void {
    if (this.stopped) return;
    if (this.label) this.finishLine(this.label); // check off the previous phase
    this.label = label;
    this.current = 0;
    this.total = 0;
    this.render();
  }

  progress(current: number, total: number): void {
    if (this.stopped) return;
    this.current = current;
    this.total = total;
    this.render();
  }

  stop(): void {
    this.teardown();
    if (this.label) this.finishLine(this.label);
  }

  abort(): void {
    this.teardown();
    process.stderr.write(CLEAR_LINE);
  }

  private teardown(): void {
    if (this.stopped) return;
    this.stopped = true;
    if (this.timer) clearInterval(this.timer);
    setLineClearer(undefined);
  }

  /** Persist a "✓ label" line above the spinner. */
  private finishLine(label: string): void {
    process.stderr.write(`${CLEAR_LINE}${green('✓')} ${label}\n`);
  }

  private render(): void {
    if (this.stopped) return;
    this.frame = (this.frame + 1) % FRAMES.length;
    let line = `${cyan(FRAMES[this.frame]!)} ${this.label}`;
    if (this.total > 0) line += `  ${bar(this.current, this.total)} ${dim(`${this.current}/${this.total}`)}`;
    process.stderr.write(`${CLEAR_LINE}${line}`);
  }
}

/** Plain milestone lines to stderr (non-TTY, verbose). No animation. */
class PlainProgress implements ProgressController {
  phase(label: string): void {
    process.stderr.write(`→ ${label}\n`);
  }
  progress(): void {}
  start(): void {}
  stop(): void {}
  abort(): void {}
}

/**
 * Choose a progress implementation:
 *  - disabled            → no-op (e.g. --no-progress).
 *  - stderr is a TTY     → animated spinner/bar.
 *  - otherwise + verbose → plain milestone lines.
 *  - otherwise           → no-op (keeps piped stderr clean).
 */
export function createProgress(options: { disabled?: boolean; verbose?: boolean }): ProgressController {
  if (options.disabled) return noopProgress;
  if (process.stderr.isTTY) return new TtyProgress();
  if (options.verbose) return new PlainProgress();
  return noopProgress;
}
