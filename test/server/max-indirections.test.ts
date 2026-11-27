import { describe, it, expect } from 'vitest';
import { maxIndirectionsOption } from '../../src/server/routes/analyze.js';
import { DEFAULT_MAX_INDIRECTIONS } from '../../src/reachability/index.js';

describe('maxIndirectionsOption — precedence and the 0 = unbounded rule', () => {
  it('falls back to the default when neither request nor project set it', () => {
    expect(maxIndirectionsOption(undefined, null)).toEqual({
      maxIndirections: DEFAULT_MAX_INDIRECTIONS,
    });
  });

  it("uses the project's saved value over the default", () => {
    expect(maxIndirectionsOption(undefined, 10)).toEqual({ maxIndirections: 10 });
  });

  it('lets a per-request value win over the project — a one-off run can go bigger', () => {
    expect(maxIndirectionsOption(20, 10)).toEqual({ maxIndirections: 20 });
  });

  it('OMITS the option for 0, because the engine spells "unbounded" as absent', () => {
    // Passing `0` through would bound the fixpoint at zero rounds and hand back
    // an empty graph — the opposite of what the setting means.
    expect(maxIndirectionsOption(0, null)).toEqual({});
    expect(maxIndirectionsOption(undefined, 0)).toEqual({});
  });

  it('does not let a stored 0 collapse into the default', () => {
    // The bug this pins: `fromProject ?? DEFAULT` is correct, `fromProject || DEFAULT`
    // is not — the latter silently re-bounds a project that asked for unbounded.
    expect(maxIndirectionsOption(undefined, 0)).not.toEqual({
      maxIndirections: DEFAULT_MAX_INDIRECTIONS,
    });
  });

  it('ignores a non-integer or negative request and falls through', () => {
    expect(maxIndirectionsOption(-1, 7)).toEqual({ maxIndirections: 7 });
    expect(maxIndirectionsOption(2.5, 7)).toEqual({ maxIndirections: 7 });
    expect(maxIndirectionsOption(Number.NaN, 7)).toEqual({ maxIndirections: 7 });
  });
});
