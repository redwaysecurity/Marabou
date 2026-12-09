import { describe, expect, it } from 'vitest';
import type { DependencyScope, InventoryReport, VulnerableDependency } from '../../src/core/index.js';
import type { VulnerableFunctionSpec } from '../../src/reachability/index.js';
import {
  builtinCandidates,
  deriveCandidates,
  devOnlyReport,
  packageScope,
  resolveSpecsForPackage,
  staticLoadNotReachableReport,
} from '../../src/server/candidates.js';

function dep(name: string, version: string, osvIds: string[], scope: DependencyScope = 'prod'): VulnerableDependency {
  return {
    name,
    version,
    isDirect: true,
    isTransitive: false,
    scope,
    pathInTree: ['<app>', name],
    vulnerabilities: osvIds.map((id) => ({
      osvId: id,
      aliases: [`CVE-${id}`],
      summary: `${name} advisory ${id}`,
      affectedRanges: [],
      references: [],
    })),
  };
}

function inventory(deps: VulnerableDependency[]): InventoryReport {
  return {
    project: '/proj',
    generatedAt: '2026-01-01T00:00:00Z',
    lockfileType: 'npm',
    dependencyCount: deps.length,
    vulnerableCount: deps.filter((d) => d.vulnerabilities.length > 0).length,
    dependencies: deps,
  };
}

function spec(pkg: string, versionRange: string, advisoryId = `SPEC-${pkg}`): VulnerableFunctionSpec {
  return { advisoryId, aliases: [], package: pkg, versionRange, apiPattern: `call <${pkg}>.x` };
}

describe('deriveCandidates', () => {
  it('uses function-level precision when a curated in-range spec exists', () => {
    const inv = inventory([dep('lodash', '4.17.15', ['GHSA-abc'])]);
    const [c] = deriveCandidates(inv, [spec('lodash', '<4.17.21')], new Map([['lodash', ['4.17.15']]]));
    expect(c?.package).toBe('lodash');
    expect(c?.hasCuratedSpec).toBe(true);
    expect(c?.precision).toBe('function');
    expect(c?.analyzable).toBe(true);
    expect(c?.advisories.map((a) => a.advisoryId)).toEqual(['GHSA-abc']);
  });

  it('is NOT analyzable when no associated spec exists (deep analyze requires a spec)', () => {
    const inv = inventory([dep('ws', '7.0.0', ['GHSA-ws'])]);
    const [c] = deriveCandidates(inv, [], new Map([['ws', ['7.0.0']]]));
    expect(c?.hasCuratedSpec).toBe(false);
    expect(c?.specs).toEqual([]);
    expect(c?.analyzable).toBe(false); // no curated/uploaded spec → not analyzable
  });

  it('is NOT analyzable when the only curated spec is out of range', () => {
    const inv = inventory([dep('lodash', '4.17.21', ['GHSA-abc'])]);
    const [c] = deriveCandidates(inv, [spec('lodash', '<4.17.21')], new Map([['lodash', ['4.17.21']]]));
    expect(c?.hasCuratedSpec).toBe(false);
    expect(c?.analyzable).toBe(false);
  });

  it('flags dev-only packages and produces a definitive not-reachable report', () => {
    const inv = inventory([dep('braces', '3.0.1', ['GHSA-braces'], 'dev')]);
    const [c] = deriveCandidates(inv, [], new Map([['braces', ['3.0.1']]]));
    expect(c?.scope).toBe('dev');

    expect(packageScope(inv, 'braces')).toBe('dev');
    const report = devOnlyReport(inv, 'braces', '/proj');
    expect(report.analysisReduced).toBe(false); // Stage-1 fact, not a reduced Jelly result
    expect(report.summary['not-reachable']).toBe(1);
    expect(report.findings[0]?.verdict).toBe('not-reachable');
    expect(report.findings[0]?.reason).toMatch(/dev-only/i);
  });

  it('builds a definitive not-reachable report from the static load-closure proof', () => {
    // One finding per spec, all not-reachable, sound (analysisReduced false).
    const specs = [spec('tar', '<7', 'GHSA-tar-1'), spec('tar', '<7', 'GHSA-tar-2')];
    const report = staticLoadNotReachableReport('tar', '/proj', specs, ['6.2.1']);
    expect(report.analysisReduced).toBe(false);
    expect(report.summary['not-reachable']).toBe(2);
    expect(report.findings.map((f) => f.advisoryId)).toEqual(['GHSA-tar-1', 'GHSA-tar-2']);
    expect(report.findings.every((f) => f.verdict === 'not-reachable' && !f.confirmed)).toBe(true);
    expect(report.findings[0]?.reason).toMatch(/static import\/require closure/i);
    expect(report.findings[0]?.installedVersions).toEqual(['6.2.1']);
  });

  it('treats a package as prod when any vulnerable entry is prod', () => {
    const inv = inventory([dep('semver', '6.0.0', ['GHSA-semver'], 'prod')]);
    expect(packageScope(inv, 'semver')).toBe('prod');
    expect(deriveCandidates(inv, [], new Map([['semver', ['6.0.0']]]))[0]?.scope).toBe('prod');
  });

  it('collects multiple advisories and sorts curated (function) first', () => {
    const inv = inventory([
      dep('ws', '7.0.0', ['GHSA-ws']), // package-level
      dep('lodash', '4.17.15', ['GHSA-1', 'GHSA-2']), // curated
    ]);
    const cands = deriveCandidates(inv, [spec('lodash', '<4.17.21')], new Map([['lodash', ['4.17.15']]]));
    expect(cands.map((c) => c.package)).toEqual(['lodash', 'ws']);
    expect(cands[0]?.advisories.map((a) => a.advisoryId)).toEqual(['GHSA-1', 'GHSA-2']);
    // Only lodash (has a spec) is analyzable; ws (no spec) is not.
    expect(cands.find((c) => c.package === 'lodash')?.analyzable).toBe(true);
    expect(cands.find((c) => c.package === 'ws')?.analyzable).toBe(false);
  });

  it('lists only associated (uploaded) specs in the dropdown and gates analyzable on them', () => {
    const inv = inventory([dep('lodash', '4.17.15', ['GHSA-abc']), dep('ws', '7.0.0', ['GHSA-ws'])]);
    const cands = deriveCandidates(inv, [spec('lodash', '<4.17.21', 'GHSA-abc')], new Map([['lodash', ['4.17.15']], ['ws', ['7.0.0']]]));
    const lodash = cands.find((c) => c.package === 'lodash');
    const ws = cands.find((c) => c.package === 'ws');
    // lodash has an uploaded curated spec → offered + analyzable.
    expect(lodash?.specs).toEqual([{ advisoryId: 'GHSA-abc', aliases: [], precision: 'function', source: 'curated' }]);
    expect(lodash?.analyzable).toBe(true);
    // ws has no uploaded spec → empty dropdown AND not analyzable.
    expect(ws?.specs).toEqual([]);
    expect(ws?.analyzable).toBe(false);
  });

  it('carries the per-package confirmed-exploitable count (0 when unanalyzed)', () => {
    const inv = inventory([dep('lodash', '4.17.15', ['GHSA-abc']), dep('ws', '7.0.0', ['GHSA-ws'])]);
    const confirmed = new Map([['lodash', 2]]);
    const cands = deriveCandidates(inv, [], new Map([['lodash', ['4.17.15']], ['ws', ['7.0.0']]]), confirmed);
    expect(cands.find((c) => c.package === 'lodash')?.confirmedCount).toBe(2);
    expect(cands.find((c) => c.package === 'ws')?.confirmedCount).toBe(0);
  });
});

describe('resolveSpecsForPackage — per-package spec selection', () => {
  const specs = [spec('lodash', '<4.17.21', 'GHSA-1'), spec('lodash', '<4.17.21', 'GHSA-2')];
  const installed = ['4.17.15'];

  it('runs all applicable specs by default', () => {
    const r = resolveSpecsForPackage(specs, 'lodash', installed);
    expect(r.specs.map((s) => s.advisoryId)).toEqual(['GHSA-1', 'GHSA-2']);
  });

  it('keeps every advisory: a function-level spec never suppresses another advisory’s import-level spec', () => {
    // One pinpointed advisory plus three that only have `import <next>` specs
    // (framework-runtime advisories): all four run, the function-level one as is.
    const mixed = [
      spec('next', '<16.2.5', 'GHSA-fn'),
      { ...spec('next', '<16.2.5', 'GHSA-imp-1'), apiPattern: ['import <next/*>'] },
      { ...spec('next', '<16.2.5', 'GHSA-imp-2'), apiPattern: ['import <next>'] },
      { ...spec('next', '<16.2.5', 'GHSA-imp-3'), apiPattern: 'import <next/*>' },
    ];
    const r = resolveSpecsForPackage(mixed, 'next', ['16.2.4']);
    expect(r.specs.map((s) => s.advisoryId)).toEqual(['GHSA-fn', 'GHSA-imp-1', 'GHSA-imp-2', 'GHSA-imp-3']);
    expect(r.precision).toBe('function');
  });

  it('prefers the function-level spec when the SAME advisory has both', () => {
    const both = [
      { ...spec('lodash', '<4.17.21', 'GHSA-1'), apiPattern: ['import <lodash>'] },
      spec('lodash', '<4.17.21', 'GHSA-1'),
      { ...spec('lodash', '<4.17.21', 'GHSA-2'), apiPattern: ['import <lodash>'] },
    ];
    const r = resolveSpecsForPackage(both, 'lodash', installed);
    expect(r.specs.map((s) => [s.advisoryId, s.apiPattern])).toEqual([
      ['GHSA-1', spec('lodash', '<4.17.21', 'GHSA-1').apiPattern],
      ['GHSA-2', ['import <lodash>']],
    ]);
  });

  it('runs only the selected advisory when advisoryIds is given', () => {
    const r = resolveSpecsForPackage(specs, 'lodash', installed, ['GHSA-2']);
    expect(r.specs.map((s) => s.advisoryId)).toEqual(['GHSA-2']);
  });

  it('yields no specs when the package has no spec (route → 422)', () => {
    expect(resolveSpecsForPackage([], 'lodash', installed).specs).toEqual([]);
    expect(resolveSpecsForPackage(specs, 'lodash', installed, ['GHSA-nope']).specs).toEqual([]);
  });
});

describe('builtinCandidates — spec-less built-in findings surface on the project page', () => {
  it('synthesizes a non-analyzable candidate per sentinel package, with correct counts', () => {
    const vulns = [
      { package: '<dom>', advisoryId: 'MARABOU-DOM-XSS', verdict: 'used-in-app', confirmed: true },
      { package: 'dompurify', advisoryId: 'GHSA-x', verdict: 'reachable', confirmed: true },
      { package: '<webview>', advisoryId: 'MARABOU-RN-WEBVIEW-INJECT', verdict: 'used-in-app', confirmed: false },
    ];
    const out = builtinCandidates(vulns);
    // Only the sentinel packages — never the real npm package (that is deriveCandidates').
    expect(out.map((c) => c.package).sort()).toEqual(['<dom>', '<webview>']);
    const dom = out.find((c) => c.package === '<dom>')!;
    expect(dom.analyzable).toBe(false);
    expect(dom.specs).toEqual([]);
    expect(dom.confirmedCount).toBe(1);
    // reachableCount INCLUDES the confirmed one (same contract as deriveCandidates,
    // so the web's reachable-minus-confirmed split stays correct).
    expect(dom.reachableCount).toBe(1);
    expect(dom.advisories.map((a) => a.advisoryId)).toEqual(['MARABOU-DOM-XSS']);
    const wv = out.find((c) => c.package === '<webview>')!;
    expect(wv.confirmedCount).toBe(0);
    expect(wv.reachableCount).toBe(1); // used-in-app, unconfirmed
  });

  it('returns nothing when there are no built-in findings', () => {
    expect(builtinCandidates([{ package: 'lodash', advisoryId: 'X', verdict: 'reachable', confirmed: true }])).toEqual([]);
  });
});
