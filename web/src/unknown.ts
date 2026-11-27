import type { UnknownCause } from './types';

/**
 * Human-facing metadata per `unknown` cause. `badge` is the compact label shown IN
 * PLACE OF the bare word "unknown" on the verdict badge (the reason is more useful
 * to an analyst than the word); `title` is the slightly fuller chip/filter label;
 * `blurb` is the one-line explanation shown next to the finding's own `nextStep`.
 * Mirrors `UnknownCause` in `src/core/verdict.ts` — keep in lockstep.
 */
export const UNKNOWN_CAUSE_META: Record<
  UnknownCause,
  { badge: string; title: string; blurb: string }
> = {
  'no-entry-points': {
    badge: 'No entry point',
    title: 'No entry point',
    blurb: 'No entry point was detected, so nothing could be traced — every verdict is blind.',
  },
  'called-in-dependency': {
    badge: 'In dependency',
    title: 'Called in a dependency',
    blurb:
      'The vulnerable API is called, but only inside dependency code with no traced path; a ' +
      'dynamic load site keeps a path open.',
  },
  'dynamic-load-possible': {
    badge: 'Dynamic load',
    title: 'Dynamic load possible',
    blurb:
      'The package was not seen loading and its API is not called anywhere analysed, but a ' +
      'dynamic load could still pull it in.',
  },
  'loaded-no-match': {
    badge: 'Pattern unmatched',
    title: 'Loaded, pattern unmatched',
    blurb:
      'The package is loaded but the vulnerable pattern did not match — an alias, re-export or ' +
      'dynamic call can hide it, or the spec pattern is incomplete.',
  },
  'reduced-scope': {
    badge: 'Scope reduced',
    title: 'Scope was reduced',
    blurb:
      'Would be not-reachable, but the analysis was scope-limited/bounded — a wider scope could ' +
      'settle it.',
  },
  'framework-internal': {
    badge: 'Framework runtime',
    title: 'Framework-internal',
    blurb:
      'The vulnerable code lives inside the app framework runtime (e.g. next), which the app ' +
      'never calls directly — a wider scope will not help.',
  },
};

/**
 * Presentation for a verdict badge: for an `unknown` with a known cause, show the
 * CAUSE (an analyst can act on "Pattern unmatched" but not on the bare word
 * "unknown"), tinted amber like the unknown tier; otherwise the plain verdict.
 */
export function unknownBadge(cause: UnknownCause | null | undefined): {
  label: string;
  title: string;
} | null {
  if (!cause) return null;
  const m = UNKNOWN_CAUSE_META[cause];
  return { label: m.badge, title: `Unknown — ${m.blurb}` };
}

/** Filter/group order: the causes an analyst can act on fastest come first. */
export const UNKNOWN_CAUSE_ORDER: UnknownCause[] = [
  'loaded-no-match',
  'called-in-dependency',
  'dynamic-load-possible',
  'reduced-scope',
  'framework-internal',
  'no-entry-points',
];
