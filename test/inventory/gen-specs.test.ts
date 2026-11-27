import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { generateSpecScaffold, versionRangeFromVuln } from '../../src/inventory/gen-specs.js';
import { loadSpecs } from '../../src/reachability/spec/loader.js';
import type { InventoryReport, Vulnerability } from '../../src/core/index.js';

function vuln(partial: Partial<Vulnerability> = {}): Vulnerability {
  return {
    osvId: 'GHSA-xxxx',
    aliases: ['CVE-2020-1'],
    summary: 'Prototype pollution',
    affectedRanges: [{ type: 'SEMVER', package: 'lodash', introduced: '0', fixed: '4.17.19' }],
    references: [{ type: 'ADVISORY', url: 'https://example.com/a' }],
    ...partial,
  };
}

function report(): InventoryReport {
  return {
    project: '/proj',
    generatedAt: '2020-01-01T00:00:00Z',
    lockfileType: 'npm',
    dependencyCount: 2,
    vulnerableCount: 1,
    dependencies: [
      {
        name: 'lodash',
        version: '4.17.15',
        isDirect: true,
        isTransitive: false,
        scope: 'prod',
        pathInTree: ['<app>', 'lodash'],
        vulnerabilities: [vuln()],
      },
      {
        name: 'safe',
        version: '1.0.0',
        isDirect: false,
        isTransitive: true,
        scope: 'dev',
        pathInTree: ['<app>', 'safe'],
        vulnerabilities: [],
      },
    ],
  };
}

describe('versionRangeFromVuln', () => {
  it('builds a semver range for the matching package only', () => {
    const v = vuln({
      affectedRanges: [
        { type: 'SEMVER', package: 'lodash', introduced: '0', fixed: '4.17.19' },
        { type: 'SEMVER', package: 'lodash-es', introduced: '0', fixed: '1.0.0' }, // other pkg
      ],
    });
    expect(versionRangeFromVuln(v, 'lodash')).toBe('<4.17.19');
  });

  it('falls back to * when there are no ranges', () => {
    expect(versionRangeFromVuln(vuln({ affectedRanges: [] }), 'lodash')).toBe('*');
  });

  it('uses >= for a non-zero introduced and <= for last_affected', () => {
    const v = vuln({ affectedRanges: [{ type: 'SEMVER', package: 'p', introduced: '1.2.0', lastAffected: '1.9.0' }] });
    expect(versionRangeFromVuln(v, 'p')).toBe('>=1.2.0 <=1.9.0');
  });
});

describe('generateSpecScaffold', () => {
  let tmp: string;
  beforeEach(async () => {
    tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-gen-'));
  });
  afterEach(async () => {
    await fs.rm(tmp, { recursive: true, force: true });
  });

  it('emits one entry per vulnerability, skipping clean deps', () => {
    const yaml = generateSpecScaffold(report());
    expect(yaml).toContain('advisoryId: GHSA-xxxx');
    expect(yaml).toContain('package: lodash');
    expect(yaml).toContain('apiPattern: import <lodash>');
    expect(yaml).not.toContain('safe'); // no vulns -> excluded
  });

  it('pre-fills description from the OSV advisory details, round-tripping through the loader', async () => {
    const r = report();
    r.dependencies[0]!.vulnerabilities = [
      vuln({ details: 'lodash is vulnerable to prototype pollution.\n\nSecond paragraph of detail.' }),
    ];
    const yaml = generateSpecScaffold(r);
    expect(yaml).toContain('description:');
    const file = path.join(tmp, 'desc.yaml');
    await fs.writeFile(file, yaml);
    const specs = await loadSpecs(file);
    expect(specs[0]!.description).toContain('prototype pollution');
    expect(specs[0]!.description).toContain('Second paragraph');
  });

  it('omits description when the advisory has no details', () => {
    const yaml = generateSpecScaffold(report());
    expect(yaml).not.toContain('description:');
  });

  it('produces a scaffold that round-trips through the spec loader', async () => {
    const file = path.join(tmp, 'scaffold.yaml');
    await fs.writeFile(file, generateSpecScaffold(report()));
    const specs = await loadSpecs(file);
    expect(specs).toHaveLength(1);
    expect(specs[0]!.package).toBe('lodash');
    expect(specs[0]!.versionRange).toBe('<4.17.19');
    expect(specs[0]!.apiPattern).toBe('import <lodash>');
  });

  it('honors --prod-only / --direct-only filters', () => {
    const r = report();
    r.dependencies[0]!.scope = 'dev';
    expect(generateSpecScaffold(r, { prodOnly: true })).toContain('No known vulnerabilities');
  });

  it('pre-fills request + instance (create()) patterns for a known HTTP-client lib', async () => {
    const r = report();
    r.dependencies[0] = {
      name: 'axios',
      version: '0.21.1',
      isDirect: true,
      isTransitive: false,
      scope: 'prod',
      pathInTree: ['<app>', 'axios'],
      vulnerabilities: [vuln({ affectedRanges: [{ type: 'SEMVER', package: 'axios', introduced: '0', fixed: '1.0.0' }] })],
    };
    const yaml = generateSpecScaffold(r);
    // Instance form catches configured clients (`const api = axios.create(); api.get(x)`).
    expect(yaml).toContain('call <axios>.get');
    expect(yaml).toContain('call <axios>.create().get');
    expect(yaml).not.toContain('apiPattern: import <axios>');

    const file = path.join(tmp, 'axios.yaml');
    await fs.writeFile(file, yaml);
    const specs = await loadSpecs(file);
    const patterns = specs[0]!.apiPattern as string[];
    expect(Array.isArray(patterns)).toBe(true);
    expect(patterns).toContain('call <axios>.create().get');
  });
});
