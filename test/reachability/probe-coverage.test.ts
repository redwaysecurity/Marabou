import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { apiProbeFor, notProbed, proveApiAbsent } from '../../src/reachability/analysis/api-absence.js';
import type { ApiUsageIndex } from '../../src/reachability/analysis/api-usage-probe.js';
import { computeLoadClosure } from '../../src/reachability/analysis/load-closure.js';
import { analyzeScriptContexts, findingContexts } from '../../src/reachability/scripts/contexts.js';
import type { VulnerableFunctionSpec } from '../../src/reachability/spec/schema.js';

/**
 * A probe index answers only for what its probe looked for (1.2.1).
 *
 * `usage.names[name]` is empty both for a name searched and found nowhere and
 * for a name never searched. The proofs read the second as the first: a closure
 * probed for one spec set "proved" absent the API of a spec outside it. Every
 * path built its probe from a superset of the specs it proved, except the
 * server's cached script analysis (keyed by the NUMBER of specs) — and any
 * closure shared between analyses would have been the next.
 */
const project = fs.realpathSync(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures/script-probe-coverage'));
const lodash = (member: string): VulnerableFunctionSpec => ({ advisoryId: `ADV-${member}`, aliases: [], package: 'lodash', versionRange: '*', apiPattern: `call <lodash>.${member}` });
const template = lodash('template'); // what the app file and the script call
const other = lodash('zipObjectDeep'); // same package, a name nothing spells
const installed = new Set(['lodash']);

describe('script contexts: a spec the cached analysis was not probed for', () => {
  it('keeps the context `unknown` — the script calls the API — instead of proving absence', async () => {
    const stale = await analyzeScriptContexts(project, [other], { installed });
    const contexts = findingContexts(stale, template);
    expect(contexts, 'no context attached: every script "proved" the API absent').toBeDefined();
    const seed = contexts!.find((c) => c.context === 'script:seed')!;
    expect(seed.verdict).toBe('unknown');
  });

  it('is unchanged when the analysis was probed for the spec', async () => {
    const own = await analyzeScriptContexts(project, [template, other], { installed });
    const seed = findingContexts(own, template)!.find((c) => c.context === 'script:seed')!;
    expect(seed.verdict).toBe('unknown');
    expect(seed.reason).toMatch(/`template` is spelled in the app/);
    // And the proof still proves: nothing spells `zipObjectDeep`, so that advisory carries no context.
    expect(findingContexts(own, other)).toBeUndefined();
  });
});

describe('the app verdict: a load closure probed for another spec set', () => {
  const entry = path.join(project, 'src/render.js');

  it('is NOT APPLICABLE for a name its probe never looked for, although the app calls it', async () => {
    const closure = await computeLoadClosure([entry], project, { apiProbe: apiProbeFor([other]) });
    expect(closure.bounded).toBe(true);
    expect(closure.apiUsage?.probed).toEqual({ names: ['zipObjectDeep'], packages: ['lodash'] });
    const r = proveApiAbsent(template, closure.apiUsage, closure.bounded);
    expect(r).toEqual({ kind: 'not-applicable', why: 'the API-usage probe did not look for `template`' });
    // The spec it WAS probed for is still proven.
    expect(proveApiAbsent(other, closure.apiUsage, closure.bounded).kind).toBe('proven');
  });

  it('is BLOCKED, as before, when its probe looked for the name', async () => {
    const closure = await computeLoadClosure([entry], project, { apiProbe: apiProbeFor([template, other]) });
    const r = proveApiAbsent(template, closure.apiUsage, closure.bounded);
    expect(r.kind).toBe('blocked');
    expect((r as { blocker: string }).blocker).toMatch(/`template` is spelled in the app \(src\/render\.js\)/);
  });
});

describe('proveApiAbsent reads only what the probe covered', () => {
  const index = (probed?: ApiUsageIndex['probed']): ApiUsageIndex => ({
    filesScanned: 10,
    names: {},
    namesInImporters: {},
    dynamicDispatch: {},
    importers: {},
    bindings: { lodash: { specs: {}, hasExportsMap: false } },
    ...(probed ? { probed } : {}),
  });

  it('a member name outside the probe', () => {
    expect(proveApiAbsent(template, index({ names: ['merge'], packages: ['lodash'] }), true)).toEqual({ kind: 'not-applicable', why: 'the API-usage probe did not look for `template`' });
  });

  it('a package outside the probe: its importers and dynamic dispatch were never tracked', () => {
    expect(proveApiAbsent(template, index({ names: ['template'], packages: ['axios'] }), true)).toEqual({ kind: 'not-applicable', why: 'the API-usage probe did not track "lodash"' });
  });

  it('a binding pattern whose module was not tracked', () => {
    const bare: VulnerableFunctionSpec = { ...template, apiPattern: 'call <lodash/template>' };
    expect(proveApiAbsent(bare, index({ names: [], packages: ['axios'] }), true).kind).toBe('not-applicable');
    expect(proveApiAbsent(bare, index({ names: [], packages: ['lodash'] }), true).kind).toBe('proven');
  });

  it('an index that does not say what it looked for proves nothing', () => {
    expect(proveApiAbsent(template, index(), true)).toEqual({ kind: 'not-applicable', why: 'the API-usage probe does not say which names and packages it looked for' });
  });

  it('covered names and packages are proven as before', () => {
    expect(proveApiAbsent(template, index({ names: ['template'], packages: ['lodash'] }), true).kind).toBe('proven');
    expect(notProbed(index({ names: ['template'], packages: ['lodash'] }), ['template'], ['lodash'])).toBeUndefined();
  });

  it('the index a closure builds lists exactly what `apiProbeFor` asked for', () => {
    const probe = apiProbeFor([template, other, { ...template, advisoryId: 'B', apiPattern: 'call <axios>' , package: 'axios' }]);
    expect([...probe.names].sort()).toEqual(['template', 'zipObjectDeep']);
    expect([...probe.packages].sort()).toEqual(['axios', 'lodash']);
  });
});
