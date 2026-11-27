import { describe, expect, it } from 'vitest';
import { apiProbeFor, proveApiAbsent, terminalMember, terminalMembers } from '../../src/reachability/analysis/api-absence.js';
import type { ApiUsageIndex } from '../../src/reachability/analysis/api-usage-probe.js';
import type { VulnerableFunctionSpec } from '../../src/reachability/spec/schema.js';

function spec(apiPattern: string | string[], pkg = 'joi'): VulnerableFunctionSpec {
  return { advisoryId: 'ADV', aliases: [], package: pkg, versionRange: '<1', apiPattern };
}

function usage(over: Partial<ApiUsageIndex> = {}): ApiUsageIndex {
  return { filesScanned: 42, names: {}, dynamicDispatch: {}, importers: { joi: 1 }, ...over };
}

describe('terminalMember — the name a pattern ends in', () => {
  it('reads the last member of exact and wildcard paths, ignoring filters', () => {
    expect(terminalMember('call <joi>**.rename')).toBe('rename');
    expect(terminalMember('call <joi>.object().rename')).toBe('rename');
    expect(terminalMember('call <joi>.default.string().isoDate')).toBe('isoDate');
    expect(terminalMember('read <x>.y [1,]')).toBe('y');
    expect(terminalMember('call <joi>**.validate [2,]')).toBe('validate');
    expect(terminalMember('callR <@scope/pkg>.a.b')).toBe('b');
  });

  it('has none for a bare package, a call result, a wildcard end or an import', () => {
    expect(terminalMember('call <pkg>')).toBeUndefined();
    expect(terminalMember('call <pkg>.f()')).toBeUndefined();
    expect(terminalMember('call <pkg>**')).toBeUndefined();
    expect(terminalMember('import <pkg>')).toBeUndefined();
    expect(terminalMember('component <pkg>.X')).toBeUndefined();
  });

  it('terminalMembers needs EVERY pattern to end in a name (any pattern may be the one that matches)', () => {
    expect(terminalMembers(['call <joi>**.rename', 'call <joi>.object().rename'])).toEqual(['rename']);
    expect(terminalMembers(['call <joi>**.rename', 'call <joi>'])).toBeUndefined();
  });

  it('apiProbeFor unions the names of applicable specs and tracks their packages', () => {
    const probe = apiProbeFor([spec('call <joi>**.rename'), spec('call <lodash>.template', 'lodash'), spec('call <x>', 'x')]);
    expect([...probe.names].sort()).toEqual(['rename', 'template']);
    expect([...probe.packages].sort()).toEqual(['joi', 'lodash']);
  });
});

describe('proveApiAbsent — a method nothing names cannot be called', () => {
  it('is PROVEN when the name is spelled only inside the package itself', () => {
    const r = proveApiAbsent(
      spec(['call <joi>**.rename', 'call <joi>.object().rename']),
      usage({ names: { rename: { joi: { count: 7, files: ['node_modules/joi/lib/types/keys.js'] } } } }),
      true,
    );
    expect(r).toEqual({ kind: 'proven', names: ['rename'], filesScanned: 42 });
  });

  it('is BLOCKED by the name spelled in the app or in another package, naming the file', () => {
    const inApp = proveApiAbsent(
      spec('call <joi>**.message'),
      usage({ names: { message: { '<app>': { count: 2, files: ['src/Form.jsx'] } } } }),
      true,
    );
    expect(inApp.kind).toBe('blocked');
    expect((inApp as { blocker: string }).blocker).toContain('`message` is spelled in the app (src/Form.jsx, +1 more)');
    const inDep = proveApiAbsent(
      spec('call <joi>**.email'),
      usage({ names: { email: { 'react-dom': { count: 1, files: ['node_modules/react-dom/cjs/x.js'] } } } }),
      true,
    );
    expect((inDep as { blocker: string }).blocker).toContain('spelled in react-dom');
  });

  it('is BLOCKED by dynamic dispatch or eval in a file that imports the package', () => {
    const r = proveApiAbsent(spec('call <joi>**.rename'), usage({ dynamicDispatch: { joi: { count: 1, files: ['src/schema.js'] } } }), true);
    expect(r.kind).toBe('blocked');
    expect((r as { blocker: string }).blocker).toContain('computed name or uses eval (src/schema.js)');
  });

  it('is NOT APPLICABLE without a bounded closure, without a probe, or for a pattern with no member', () => {
    expect(proveApiAbsent(spec('call <joi>**.rename'), usage(), false).kind).toBe('not-applicable');
    expect(proveApiAbsent(spec('call <joi>**.rename'), undefined, true).kind).toBe('not-applicable');
    expect(proveApiAbsent(spec(['call <joi>**.rename', 'call <joi>']), usage(), true).kind).toBe('not-applicable');
  });
});
