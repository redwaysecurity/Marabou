import { describe, expect, it } from 'vitest';
import {
  isDeepTaintScope,
  resolveTaintScope,
  taintBackendScopeConflict,
} from '../../src/reachability/taint/types.js';

/**
 * `auto` is the canonical deep scope and the DEFAULT; `include-packages` is its
 * deprecated alias.
 *
 * These exist because of a bug that type-checking could not catch: the derivation
 * sites originally compared `options.taintScope === 'include-packages'`, which is
 * false when the option is UNDEFINED — i.e. in the default case. The scope then
 * resolved to deep while its include list stayed empty, so the pass ran with
 * `includePackages: []`: not a shallower analysis, an undefined one. It surfaced
 * as the default silently failing to confirm a flow that explicit `auto`
 * confirmed. Every consumer must therefore go through the resolver.
 */
describe('resolveTaintScope', () => {
  it('treats undefined as auto — the default is deep', () => {
    expect(resolveTaintScope(undefined)).toBe('auto');
    expect(isDeepTaintScope(undefined)).toBe(true);
  });

  it('normalizes the deprecated include-packages alias to auto', () => {
    expect(resolveTaintScope('include-packages')).toBe('auto');
    expect(isDeepTaintScope('include-packages')).toBe(true);
  });

  it('keeps app-only shallow', () => {
    expect(resolveTaintScope('app-only')).toBe('app-only');
    expect(isDeepTaintScope('app-only')).toBe(false);
  });

  it('keeps full distinct from auto — it needs NO include list, not a derived one', () => {
    // Conflating them would either starve `full` of its whole-tree descent or
    // hand `auto` an undefined list.
    expect(resolveTaintScope('full')).toBe('full');
    expect(isDeepTaintScope('full')).toBe(false);
  });

  it('falls back to auto for an unrecognized value rather than to app-only', () => {
    // Defaulting a typo DOWN to app-only would hand back a shallow answer under a
    // deep label. Surfaces are expected to reject unknown values before this.
    expect(resolveTaintScope('nonsense')).toBe('auto');
  });
});

/**
 * The in-house engine is app-only BY CONSTRUCTION — a Babel def-use graph over the
 * app's own source, which cannot follow flow into dependency code. Asking for it
 * alongside a deep scope is not a preference to reconcile, it is a contradiction.
 *
 * It must ERROR rather than resolve silently. Before `auto` became the default,
 * `--taint-backend inhouse` did what it said; afterwards the scope check ran first
 * and the flag became a no-op — the user could ask for the fast engine, be given
 * the slow one, and have nothing in the output say so.
 */
describe('taintBackendScopeConflict', () => {
  it('rejects inhouse with the DEFAULT scope (undefined → auto), naming it as the default', () => {
    // The likeliest way to hit this: `--taint-backend inhouse` with no scope flag.
    const msg = taintBackendScopeConflict('inhouse', undefined);
    expect(msg).toBeDefined();
    expect(msg).toContain('"auto" (the default)');
    expect(msg).toContain('--taint-scope app-only');
  });

  it('rejects inhouse with auto, full, and the deprecated alias', () => {
    for (const scope of ['auto', 'full', 'include-packages']) {
      expect(taintBackendScopeConflict('inhouse', scope), scope).toBeDefined();
    }
  });

  it('allows inhouse with app-only — the only scope it can serve', () => {
    expect(taintBackendScopeConflict('inhouse', 'app-only')).toBeUndefined();
  });

  it('never blocks the jelly backend, which can serve every scope', () => {
    for (const scope of [undefined, 'auto', 'app-only', 'full']) {
      expect(taintBackendScopeConflict('jelly', scope), String(scope)).toBeUndefined();
    }
  });

  it('offers both ways out, so the user can choose which side to keep', () => {
    const msg = taintBackendScopeConflict('inhouse', 'auto')!;
    expect(msg).toMatch(/drop the backend choice/);
    expect(msg).toMatch(/app-only/);
    // And says what opting down costs, so the choice is informed.
    expect(msg).toMatch(/INSIDE a dependency can never be confirmed/);
  });
});
