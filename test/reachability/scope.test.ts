import { describe, expect, it } from 'vitest';
import {
  analysisScopePackages,
  devOnlyReportFromSpecs,
  packageScopeByName,
  prodPathPackages,
} from '../../src/reachability/per-package/scope.js';
import { callerPackages, type ReverseDepEdges } from '../../src/reachability/dep-graph.js';
import type { InventoryReport } from '../../src/core/index.js';
import type { VulnerableFunctionSpec } from '../../src/reachability/index.js';

function dep(name: string, scope: 'prod' | 'dev', pathInTree: string[]) {
  return {
    name,
    version: '1.0.0',
    isDirect: pathInTree.length <= 2,
    isTransitive: pathInTree.length > 2,
    scope,
    pathInTree,
    // Empty — the CLI runs inventory with skipOsv, so there are no vulnerabilities.
    vulnerabilities: [],
  };
}

function inventory(): InventoryReport {
  return {
    project: '/proj',
    generatedAt: '2020-01-01T00:00:00Z',
    lockfileType: 'npm',
    dependencyCount: 4,
    vulnerableCount: 0,
    dependencies: [
      dep('lodash', 'prod', ['<app>', 'lodash']),
      dep('tmp', 'dev', ['<app>', 'jest', 'tmp']),
      dep('babel', 'dev', ['<app>', 'babel']),
      // A package present as BOTH prod and dev — must classify prod.
      dep('mixed', 'prod', ['<app>', 'mixed']),
      dep('mixed', 'dev', ['<app>', 'jest', 'mixed']),
    ],
  };
}

describe('packageScopeByName (OSV-independent, skipOsv-safe)', () => {
  it('returns dev when every graph entry for the package is dev — with empty vulnerabilities', () => {
    expect(packageScopeByName(inventory(), 'tmp')).toBe('dev');
    expect(packageScopeByName(inventory(), 'babel')).toBe('dev');
  });

  it('returns prod for a prod package and for a package present in both scopes', () => {
    expect(packageScopeByName(inventory(), 'lodash')).toBe('prod');
    expect(packageScopeByName(inventory(), 'mixed')).toBe('prod');
  });

  it('returns prod for an unknown package (no entries)', () => {
    expect(packageScopeByName(inventory(), 'absent')).toBe('prod');
  });
});

describe('prodPathPackages', () => {
  it('collects the prod path to the package (excluding the app sentinel)', () => {
    expect(prodPathPackages(inventory(), 'lodash').sort()).toEqual(['lodash']);
  });

  it('MISSES a caller when the package is hoisted — the defect analysisScopePackages fixes', () => {
    // `form-data` is BOTH a direct dep and a dep of `axios`. normalizeTree keeps one
    // path per name@version (BFS-first ⇒ shortest), so the surviving path is
    // `<app> → form-data` and `axios` — the package that actually calls the
    // vulnerable code — never enters the scope.
    expect(prodPathPackages(hoistedInventory(), 'form-data')).toEqual(['form-data']);
  });
});

/** `dep -> parents`, the shape `buildReverseDependencyEdges` produces. */
function edges(entries: Record<string, string[]>): ReverseDepEdges {
  return new Map(Object.entries(entries).map(([dep, parents]) => [dep, new Set(parents)]));
}

function hoistedInventory(): InventoryReport {
  return {
    ...inventory(),
    dependencies: [
      dep('form-data', 'prod', ['<app>', 'form-data']),
      dep('axios', 'prod', ['<app>', 'axios']),
      // A dev-only caller of the same package: must NOT enter the analysis scope.
      dep('jest-mock-server', 'dev', ['<app>', 'jest-mock-server']),
    ],
  };
}

describe('callerPackages', () => {
  it('walks up to every transitive caller, including the target itself', () => {
    const rev = edges({ 'form-data': ['axios'], axios: ['@acme/http'] });
    expect([...callerPackages(rev, 'form-data')].sort()).toEqual(['@acme/http', 'axios', 'form-data']);
  });

  it('excludes a package AND stops traversing through it', () => {
    // `dev-tool` is excluded, so `only-via-dev` — reachable only through it — is
    // not pulled in either. Mirrors prodPathPackages keeping prod paths only.
    const rev = edges({ target: ['dev-tool'], 'dev-tool': ['only-via-dev'] });
    const out = callerPackages(rev, 'target', (n) => n === 'dev-tool');
    expect([...out]).toEqual(['target']);
  });

  it('terminates on a dependency cycle', () => {
    const rev = edges({ a: ['b'], b: ['c'], c: ['a'] });
    expect([...callerPackages(rev, 'a')].sort()).toEqual(['a', 'b', 'c']);
  });

  it('returns just the target when nothing declares it', () => {
    expect([...callerPackages(edges({}), 'lonely')]).toEqual(['lonely']);
  });
});

describe('analysisScopePackages', () => {
  it('adds the hoisted package\'s real caller, which the path alone drops', () => {
    const rev = edges({ 'form-data': ['axios', 'jest-mock-server'] });
    const scope = analysisScopePackages(hoistedInventory(), rev, 'form-data').sort();
    expect(scope).toContain('axios'); // the regression this exists to prevent
    expect(scope).toEqual(['axios', 'form-data']);
  });

  it('leaves dev-only callers out of the scope', () => {
    const rev = edges({ 'form-data': ['jest-mock-server'] });
    expect(analysisScopePackages(hoistedInventory(), rev, 'form-data')).toEqual(['form-data']);
  });

  it('degrades to the prod path when the edges are unavailable', () => {
    expect(analysisScopePackages(hoistedInventory(), undefined, 'form-data')).toEqual(['form-data']);
  });

  it('keeps the prod path even when it is not in the caller closure', () => {
    // Path-derived intermediates and caller-derived ancestors are unioned, not
    // one replacing the other.
    const inv = { ...inventory(), dependencies: [dep('tmp2', 'prod', ['<app>', 'mid', 'tmp2'])] };
    const scope = analysisScopePackages(inv, edges({ tmp2: ['other'] }), 'tmp2').sort();
    expect(scope).toEqual(['mid', 'other', 'tmp2']);
  });
});

describe('devOnlyReportFromSpecs', () => {
  it('builds one not-reachable finding per spec advisory, without OSV data', () => {
    const specs: VulnerableFunctionSpec[] = [
      { advisoryId: 'GHSA-1', aliases: ['CVE-1'], package: 'tmp', versionRange: '<1', apiPattern: 'call <tmp>.x' },
      { advisoryId: 'GHSA-2', aliases: [], package: 'tmp', versionRange: '<1', apiPattern: 'call <tmp>.y' },
    ];
    const rep = devOnlyReportFromSpecs('tmp', '/proj', specs, ['0.9.0']);
    expect(rep.findings).toHaveLength(2);
    expect(rep.findings.every((f) => f.verdict === 'not-reachable')).toBe(true);
    expect(rep.summary['not-reachable']).toBe(2);
    expect(rep.analysisReduced).toBe(false); // sound Stage-1 fact
    expect(rep.findings[0]!.reason).toMatch(/dev-only dependency/);
    expect(rep.findings.map((f) => f.advisoryId)).toEqual(['GHSA-1', 'GHSA-2']);
  });
});

import { analysisScope, configNamedPackages } from '../../src/reachability/per-package/scope.js';
import { promises as fsp } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

/**
 * The scope decision: prod path ∪ callers, callers the bounded load closure
 * omits pruned (config-named ones kept), the rest ranked by distance from the
 * app and capped. A hoisted utility's caller closure can be a whole dependent
 * family (lodash under a 28-package charting library on the 2026-12-02 audit
 * project, >8 GB in Jelly on either surface); the cap keeps one such package
 * from taking the run with it, and marks the analysis reduced.
 */
describe('analysisScope — pruning and the cap', () => {
  const inv = (): InventoryReport => ({
    project: '/proj',
    generatedAt: '2020-01-01T00:00:00Z',
    lockfileType: 'npm',
    dependencyCount: 6,
    vulnerableCount: 0,
    dependencies: [
      dep('util', 'prod', ['<app>', 'util']),
      dep('direct-user', 'prod', ['<app>', 'direct-user']),
      dep('chart', 'prod', ['<app>', 'chart']),
      dep('chart-a', 'prod', ['<app>', 'chart', 'chart-a']),
      dep('chart-b', 'prod', ['<app>', 'chart', 'chart-b']),
      dep('plugin', 'prod', ['<app>', 'tool', 'plugin']),
    ],
  });
  // Reverse edges: who depends on `util`.
  const rev: ReverseDepEdges = new Map([
    ['util', new Set(['direct-user', 'chart-a', 'chart-b', 'plugin'])],
    ['chart-a', new Set(['chart'])],
    ['chart-b', new Set(['chart'])],
  ]);

  it('without closure or cap: prod path ∪ full caller closure, as before', () => {
    const d = analysisScope(inv(), rev, 'util', {});
    expect(d.prodPath).toEqual(['util']);
    expect(new Set(d.packages)).toEqual(new Set(['util', 'direct-user', 'chart-a', 'chart-b', 'chart', 'plugin']));
    expect(d.capped).toBe(false);
    expect(d.prunedByClosure).toEqual([]);
    expect(analysisScopePackages(inv(), rev, 'util').sort()).toEqual([...d.packages].sort());
  });

  it('prunes a caller the bounded closure omits, keeps one a config file names', () => {
    const d = analysisScope(inv(), rev, 'util', {
      loadClosure: { bounded: true, loadedPackages: new Set(['util', 'direct-user', 'chart', 'chart-a']) },
      configNamed: new Set(['plugin']),
    });
    expect(d.prunedByClosure).toEqual(['chart-b']);
    expect(d.keptByConfig).toEqual(['plugin']);
    expect(d.packages).not.toContain('chart-b');
    expect(d.packages).toContain('plugin');
    expect(d.capped).toBe(false);
  });

  it('prunes nothing when the closure is unbounded', () => {
    const d = analysisScope(inv(), rev, 'util', { loadClosure: { bounded: false, loadedPackages: new Set() } });
    expect(d.prunedByClosure).toEqual([]);
    expect(d.packages).toHaveLength(6);
  });

  it('caps by distance from the app — the direct dependent stays, the family leaves — and never cuts the prod path', () => {
    const d = analysisScope(inv(), rev, 'util', { cap: 3 });
    expect(d.cap).toBe(3);
    expect(d.capped).toBe(true);
    // util (prod path) + the two nearest callers (depth 2: chart, direct-user).
    expect(d.packages).toEqual(['util', 'chart', 'direct-user']);
    // Dropped, farthest first.
    expect(d.dropped).toEqual(['plugin', 'chart-b', 'chart-a']);
    const tight = analysisScope(inv(), rev, 'util', { cap: 1 });
    expect(tight.packages).toEqual(['util']);
    expect(tight.capped).toBe(true);
  });

  it('a cap of 0 or undefined is no cap', () => {
    expect(analysisScope(inv(), rev, 'util', { cap: 0 }).capped).toBe(false);
    expect(analysisScope(inv(), rev, 'util', { cap: 0 }).cap).toBeUndefined();
  });

  it('is not capped when the scope already fits', () => {
    const d = analysisScope(inv(), rev, 'util', { cap: 10 });
    expect(d.capped).toBe(false);
    expect(d.packages).toHaveLength(6);
  });
});

describe('configNamedPackages', () => {
  it('finds installed packages that a build config names by string, and nothing else', async () => {
    const dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'marabou-cfg-'));
    try {
      await fsp.writeFile(
        path.join(dir, 'next.config.js'),
        "module.exports = { webpack: (c) => { c.module.rules.push({ test: /\\.html$/, use: 'html-loader' }); return c; }, images: { domains: ['cdn.example.test'] } };\n",
      );
      await fsp.writeFile(path.join(dir, 'package.json'), JSON.stringify({ name: 'x', babel: { plugins: ['babel-plugin-styled-components', './local-plugin'] } }));
      const inventory: InventoryReport = {
        ...inv0(),
        dependencies: [dep('html-loader', 'prod', ['<app>', 'html-loader']), dep('babel-plugin-styled-components', 'prod', ['<app>', 'babel-plugin-styled-components']), dep('lodash', 'prod', ['<app>', 'lodash'])],
      };
      const named = await configNamedPackages(dir, inventory);
      expect([...named].sort()).toEqual(['babel-plugin-styled-components', 'html-loader']);
    } finally {
      await fsp.rm(dir, { recursive: true, force: true });
    }
  });
  it('is empty when there is no config', async () => {
    const dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'marabou-cfg-'));
    try {
      expect((await configNamedPackages(dir, inv0())).size).toBe(0);
    } finally {
      await fsp.rm(dir, { recursive: true, force: true });
    }
  });
  function inv0(): InventoryReport {
    return { project: '/proj', generatedAt: '2020-01-01T00:00:00Z', lockfileType: 'npm', dependencyCount: 0, vulnerableCount: 0, dependencies: [] };
  }
});
