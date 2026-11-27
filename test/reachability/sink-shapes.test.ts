import { describe, expect, it } from 'vitest';
import { allowedSinkShapes, sinkShapeAllowed } from '../../src/reachability/taint/engine.js';

/**
 * The sink-shape filter drops call sites whose callee cannot be the vulnerable
 * API — the spurious matches Jelly's `--approx` attributes to unrelated
 * receivers (e.g. a `.get()` flagged for a form-data spec whose method is
 * `.append`). It is derived purely from the spec's apiPatterns.
 */
describe('allowedSinkShapes (apiPattern → allowed sink call shapes)', () => {
  it('form-data: member method `append` + bare construction, not `.get`', () => {
    const f = allowedSinkShapes([
      'call <form-data>',
      'call <form-data>.default',
      'call <form-data>().append',
      'call <form-data>.default().append',
    ]);
    expect(f.wildcard).toBe(false);
    expect([...f.methods]).toEqual(['append']);
    expect(f.allowBareCall).toBe(true); // `new FormData()` / `FormData()` / default export
    expect(f.methods.has('get')).toBe(false); // the axios sinks approx conflates
  });

  it('axios: the trailing method wins (create().get → get), not the receiver', () => {
    const f = allowedSinkShapes([
      'call <axios>.create().get',
      'call <axios>.create().post',
      'call <axios>.get',
      'call <axios>.request',
    ]);
    expect([...f.methods].sort()).toEqual(['get', 'post', 'request']);
    expect(f.methods.has('create')).toBe(false); // create() is not the matched call
    expect(f.allowBareCall).toBe(false); // no bare `axios(...)` pattern here
  });

  it('lodash: a plain static member call (`_.template`)', () => {
    const f = allowedSinkShapes(['call <lodash>.template']);
    expect([...f.methods]).toEqual(['template']);
    expect(f.allowBareCall).toBe(false);
  });

  it('minimist: the package called directly (bare call, no methods)', () => {
    const f = allowedSinkShapes(['call <minimist>', 'call <minimist>.default']);
    expect(f.methods.size).toBe(0);
    expect(f.allowBareCall).toBe(true);
  });

  it('fails open (wildcard) on empty patterns, non-call patterns, and wildcards', () => {
    expect(allowedSinkShapes([]).wildcard).toBe(true);
    expect(allowedSinkShapes(['import <semver>']).wildcard).toBe(true);
    expect(allowedSinkShapes(['read <lodash>.template']).wildcard).toBe(true);
    expect(allowedSinkShapes(['call <express>.**']).wildcard).toBe(true);
    expect(allowedSinkShapes(['call <foo>.bar?']).wildcard).toBe(true);
    // A single fail-open pattern taints the whole filter (no filtering applied).
    expect(allowedSinkShapes(['call <form-data>().append', 'call <x>.**']).wildcard).toBe(true);
  });
});

describe('sinkShapeAllowed (call node vs allowed shapes)', () => {
  const member = (name) => ({ callee: { type: 'MemberExpression', computed: false, property: { type: 'Identifier', name } } });
  const bare = (name) => ({ callee: { type: 'Identifier', name } });

  it('accepts a NAMED-import bare call whose identifier is a vulnerable method', () => {
    // `import { processColor } from 'pkg'; processColor(x)` — same access path as
    // `<pkg>.processColor`, only the call syntax differs.
    const f = allowedSinkShapes(['call <react-native-reanimated>.processColor']);
    expect(sinkShapeAllowed(bare('processColor'), f)).toBe(true);
    expect(sinkShapeAllowed(member('processColor'), f)).toBe(true); // `x.processColor()` too
    expect(sinkShapeAllowed(bare('unrelated'), f)).toBe(false);
  });

  it('still drops the approx-conflated wrong-method call (the form-data case)', () => {
    const f = allowedSinkShapes(['call <form-data>().append']);
    expect(sinkShapeAllowed(member('append'), f)).toBe(true);
    expect(sinkShapeAllowed(member('get'), f)).toBe(false); // axios .get() approx conflates
    expect(sinkShapeAllowed(bare('get'), f)).toBe(false);
    // The sink is `.append` (member); a bare `FormData()` is NOT the sink here.
    expect(sinkShapeAllowed(bare('FormData'), f)).toBe(false);
  });

  it('a wildcard filter keeps everything', () => {
    const f = allowedSinkShapes(['import <semver>']);
    expect(sinkShapeAllowed(bare('anything'), f)).toBe(true);
  });
});
