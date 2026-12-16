import { describe, expect, it } from 'vitest';
import { apiProbeFor, memberOffResult, proveApiAbsent, terminalMember, terminalMembers } from '../../src/reachability/analysis/api-absence.js';
import { ApiUsageCollector, type ApiUsageIndex } from '../../src/reachability/analysis/api-usage-probe.js';
import type { VulnerableFunctionSpec } from '../../src/reachability/spec/schema.js';

function spec(apiPattern: string | string[], pkg = 'joi'): VulnerableFunctionSpec {
  return { advisoryId: 'ADV', aliases: [], package: pkg, versionRange: '<1', apiPattern };
}

/** What the hand-built indexes below say their probe looked for: every name and package these tests prove. */
const PROBED = { names: ['createConnection', 'email', 'message', 'rename', 'template'], packages: ['joi', 'lodash', 'node-forge', 'x'] };

function usage(over: Partial<ApiUsageIndex> = {}): ApiUsageIndex {
  return { filesScanned: 42, names: {}, namesInImporters: {}, dynamicDispatch: {}, importers: { joi: 1 }, probed: PROBED, ...over };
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
    // `call <x>` names no member but a module binding: its package is probed for the binding-absence proof.
    expect([...probe.packages].sort()).toEqual(['joi', 'lodash', 'x']);
  });
});

describe('proveApiAbsent — a method nothing names cannot be called', () => {
  it('is PROVEN when the name is spelled only inside the package itself', () => {
    const r = proveApiAbsent(
      spec(['call <joi>**.rename', 'call <joi>.object().rename']),
      usage({ names: { rename: { joi: { count: 7, files: ['node_modules/joi/lib/types/keys.js'] } } } }),
      true,
    );
    expect(r).toEqual({ kind: 'proven', names: ['rename'], filesScanned: 42, by: 'api-absence', bindings: [] });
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

  it('names the blocking construct when the probe recorded its kind', () => {
    const usage = { filesScanned: 3, names: {}, dynamicDispatch: { joi: { count: 2, files: ['src/nav.js'], kinds: ['export-all', 'opaque-use'] } }, importers: { joi: 1 }, probed: PROBED };
    const r = proveApiAbsent(spec('call <joi>.rename'), usage, true);
    expect(r.kind).toBe('blocked');
    expect((r as { blocker: string }).blocker).toBe('a file that imports "joi" re-exports it wholesale (export *) or passes its namespace around as a value (src/nav.js, +1 more)');
  });

  it('is NOT APPLICABLE without a bounded closure, without a probe, or for a pattern with no member', () => {
    expect(proveApiAbsent(spec('call <joi>**.rename'), usage(), false).kind).toBe('not-applicable');
    expect(proveApiAbsent(spec('call <joi>**.rename'), undefined, true).kind).toBe('not-applicable');
    expect(proveApiAbsent(spec(['call <joi>**.rename', 'call <joi>']), usage(), true).kind).toBe('not-applicable');
  });
});

describe('the blocking scan is scoped to the app and the importers of the package (2026-12-04, U3)', () => {
  // 78 corpus findings were blocked by a name spelled in react-dom's bundle (`create`,
  // `get`, `set`, …), which does not import the package: a member that hangs off the
  // MODULE PATH is reachable only through a binding of the module.
  it('memberOffResult tells a module-path member from one reached through a call result or a wildcard', () => {
    expect(memberOffResult('call <node-forge>.tls.createConnection')).toBe(false);
    expect(memberOffResult('call <lodash>.default.template')).toBe(false);
    expect(memberOffResult('read <x>.y [1,]')).toBe(false);
    expect(memberOffResult('call <node-forge>.tls.createConnection().process')).toBe(true);
    expect(memberOffResult('call <joi>.object().rename')).toBe(true);
    expect(memberOffResult('call <joi>**.rename')).toBe(true);
  });

  it('is PROVEN when a module-path member is spelled only in a package that does not import the package', () => {
    const r = proveApiAbsent(
      spec('call <node-forge>.tls.createConnection', 'node-forge'),
      usage({ names: { createConnection: { 'react-dom': { count: 3, files: ['node_modules/react-dom/cjs/react-dom.development.js'] } } } }),
      true,
    );
    expect(r.kind).toBe('proven');
  });

  it('is BLOCKED when the member is spelled in a file that imports the package, naming it', () => {
    const r = proveApiAbsent(
      spec('call <node-forge>.tls.createConnection', 'node-forge'),
      usage({
        names: { createConnection: { 'tls-plugin': { count: 1, files: ['node_modules/tls-plugin/index.js'] } } },
        namesInImporters: { createConnection: { 'node-forge': { count: 1, files: ['node_modules/tls-plugin/index.js'] } } },
      }),
      true,
    );
    expect(r.kind).toBe('blocked');
    expect((r as { blocker: string }).blocker).toBe('`createConnection` is spelled in a file that imports "node-forge" (node_modules/tls-plugin/index.js)');
  });

  it('keeps the everywhere rule for a member reached through a call result, and for a probe without the scoped index', () => {
    const byReactDom = { names: { rename: { 'react-dom': { count: 1, files: ['node_modules/react-dom/x.js'] } } } };
    expect(proveApiAbsent(spec('call <joi>.object().rename'), usage(byReactDom), true).kind).toBe('blocked');
    const legacy = { ...usage(byReactDom) } as Partial<ApiUsageIndex>;
    delete legacy.namesInImporters;
    expect(proveApiAbsent(spec('call <joi>.rename'), legacy as ApiUsageIndex, true).kind).toBe('blocked');
  });

  it('the collector records a spelling under the probed packages the file imports, outside those packages', () => {
    const c = new ApiUsageCollector({ packages: new Set(['node-forge']), names: new Set(['createConnection']) }, '/p');
    const probe = (names: string[]) => ({ names: new Set(names), dynamicDispatch: false, evalLike: false, exportAllFrom: [], opaque: {} });
    c.record('/p/node_modules/react-dom/cjs/react-dom.js', probe(['createConnection']), ['scheduler']);
    c.record('/p/node_modules/tls-plugin/index.js', probe(['createConnection']), ['node-forge']);
    c.record('/p/node_modules/node-forge/lib/tls.js', probe(['createConnection']), ['node-forge']);
    // The package's own file requiring itself by name is not an importer and never a dynamic-dispatch blocker.
    c.record('/p/node_modules/node-forge/lib/index.js', { ...probe([]), dynamicDispatch: true }, ['node-forge']);
    const idx = c.toIndex();
    expect(idx.importers['node-forge']).toBe(1);
    expect(idx.dynamicDispatch['node-forge']).toBeUndefined();
    expect(Object.keys(idx.names.createConnection!).sort()).toEqual(['node-forge', 'react-dom', 'tls-plugin']);
    expect(idx.namesInImporters.createConnection).toEqual({ 'node-forge': { count: 1, files: ['node_modules/tls-plugin/index.js'] } });
  });
});
