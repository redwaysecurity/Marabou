import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { loadSpecs, loadSpecsFromPath, SpecError } from '../../src/reachability/spec/loader.js';
import { specsToJellyVulnFile, crossPackageAffected } from '../../src/reachability/spec/to-jelly.js';

const fixtureSpecs = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/rn-vulnerable-app/specs.yaml',
);

describe('loadSpecs', () => {
  let tmp: string;
  beforeEach(async () => {
    tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-spec-'));
  });
  afterEach(async () => {
    await fs.rm(tmp, { recursive: true, force: true });
  });

  it('loads and validates the YAML fixture spec', async () => {
    const specs = await loadSpecs(fixtureSpecs);
    expect(specs).toHaveLength(3);
    expect(specs[0]!.advisoryId).toBe('GHSA-35jh-r3h4-6jhm');
    expect(specs[0]!.package).toBe('lodash');
    expect(specs[0]!.apiPattern).toBe('call <lodash>.template');
  });

  it('accepts JSON too (yaml parser is a JSON superset)', async () => {
    const f = path.join(tmp, 'specs.json');
    await fs.writeFile(
      f,
      JSON.stringify([
        { advisoryId: 'X', package: 'lodash', versionRange: '<1.0.0', apiPattern: 'call <lodash>.foo' },
      ]),
    );
    const specs = await loadSpecs(f);
    expect(specs[0]!.aliases).toEqual([]); // default applied
  });

  it('throws SpecError on a missing file', async () => {
    await expect(loadSpecs(path.join(tmp, 'nope.yaml'))).rejects.toBeInstanceOf(SpecError);
  });

  it('throws SpecError when required fields are missing', async () => {
    const f = path.join(tmp, 'bad.yaml');
    await fs.writeFile(f, '- package: lodash\n');
    await expect(loadSpecs(f)).rejects.toBeInstanceOf(SpecError);
  });
});

describe('loadSpecsFromPath (file or directory)', () => {
  let tmp: string;
  beforeEach(async () => {
    tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-specdir-'));
  });
  afterEach(async () => {
    await fs.rm(tmp, { recursive: true, force: true });
  });
  const spec = (advisoryId: string, pkg: string) =>
    `- advisoryId: ${advisoryId}\n  package: ${pkg}\n  versionRange: "<1.0.0"\n  apiPattern: "call <${pkg}>.x"\n`;

  it('passes through to loadSpecs for a single file', async () => {
    const f = path.join(tmp, 'one.yaml');
    await fs.writeFile(f, spec('A', 'lodash'));
    const specs = await loadSpecsFromPath(f);
    expect(specs.map((s) => s.advisoryId)).toEqual(['A']);
  });

  it('loads and merges every YAML/JSON spec in a directory', async () => {
    await fs.writeFile(path.join(tmp, 'a.yaml'), spec('A', 'lodash'));
    await fs.writeFile(path.join(tmp, 'b.yml'), spec('B', 'axios'));
    await fs.writeFile(path.join(tmp, 'c.json'), JSON.stringify([{ advisoryId: 'C', package: 'qs', versionRange: '<1', apiPattern: 'call <qs>.parse' }]));
    await fs.writeFile(path.join(tmp, 'notes.txt'), 'ignored'); // non-spec file
    const specs = await loadSpecsFromPath(tmp);
    expect(specs.map((s) => s.advisoryId).sort()).toEqual(['A', 'B', 'C']);
  });

  it('is tolerant: skips an unparseable spec file but keeps the valid ones', async () => {
    await fs.writeFile(path.join(tmp, 'ok.yaml'), spec('OK', 'lodash'));
    await fs.writeFile(path.join(tmp, 'broken.yaml'), '- package: lodash\n'); // missing required fields
    const specs = await loadSpecsFromPath(tmp);
    expect(specs.map((s) => s.advisoryId)).toEqual(['OK']);
  });

  it('throws SpecError when a directory yields no valid specs', async () => {
    await fs.writeFile(path.join(tmp, 'broken.yaml'), '- package: lodash\n');
    await expect(loadSpecsFromPath(tmp)).rejects.toBeInstanceOf(SpecError);
  });

  it('throws SpecError on a missing path', async () => {
    await expect(loadSpecsFromPath(path.join(tmp, 'nope'))).rejects.toBeInstanceOf(SpecError);
  });
});

describe('specsToJellyVulnFile', () => {
  it('maps specs to Jelly vulnerability entries with unique ids and patterns', async () => {
    const specs = await loadSpecs(fixtureSpecs);
    const { vulnFile, idToSpec } = specsToJellyVulnFile(specs);
    expect(vulnFile).toHaveLength(3);
    expect(vulnFile[0]!.osv.id).toBe('m0');
    expect(vulnFile[0]!.osv.affected[0]!.package.name).toBe('lodash');
    expect(vulnFile[0]!.patterns).toEqual(['call <lodash>.template']);
    // permissive range so Jelly always pattern-matches; Marabou gates the version.
    expect(vulnFile[0]!.osv.affected[0]!.ranges[0]!.events[0]!.introduced).toBe('0');
    expect(idToSpec.get('m0')!.advisoryId).toBe('GHSA-35jh-r3h4-6jhm');
  });

  it('normalizes an array apiPattern', () => {
    const { vulnFile } = specsToJellyVulnFile([
      {
        advisoryId: 'X',
        aliases: [],
        package: 'p',
        versionRange: '*',
        apiPattern: ['call <p>.a', 'call <p>.b'],
      },
    ]);
    expect(vulnFile[0]!.patterns).toEqual(['call <p>.a', 'call <p>.b']);
  });
});

import { specIsInformational, type VulnerableFunctionSpec } from '../../src/reachability/spec/schema.js';

describe('specIsInformational', () => {
  const spec = (apiPattern: string | string[], informational?: boolean): VulnerableFunctionSpec => ({
    advisoryId: 'X',
    aliases: [],
    package: 'p',
    versionRange: '*',
    apiPattern,
    ...(informational === undefined ? {} : { informational }),
  });

  it('derives TRUE for presence-only patterns (import/read/component)', () => {
    expect(specIsInformational(spec('import <p>'))).toBe(true);
    expect(specIsInformational(spec('import <next/*>'))).toBe(true);
    expect(specIsInformational(spec('read <p>.x'))).toBe(true);
    expect(specIsInformational(spec('component <p>.Editor'))).toBe(true);
    expect(specIsInformational(spec(['component <p>.A', 'import <p>']))).toBe(true);
  });

  it('derives FALSE when any pattern is a call (taint-traceable sink)', () => {
    expect(specIsInformational(spec('call <p>.method'))).toBe(false);
    expect(specIsInformational(spec(['import <p>', 'call <p>.method']))).toBe(false);
    expect(specIsInformational(spec('call <p>'))).toBe(false);
  });

  it('honors an explicit informational flag over the derivation', () => {
    expect(specIsInformational(spec('call <p>.method', true))).toBe(true);
    expect(specIsInformational(spec('import <p>', false))).toBe(false);
  });
});

describe('spec hygiene: a module subpath ending in .js is rejected (2026-12-07)', async () => {
  const { apiPatternSchema, jsSubpathModules, vulnerableFunctionSpecSchema } = await import('../../src/reachability/spec/schema.js');

  it('finds .js subpaths in every brace alternative, and leaves package names ending in .js alone', () => {
    expect(jsSubpathModules('call <lodash/trim.js>')).toEqual(['lodash/trim.js']);
    expect(jsSubpathModules('call <lodash/{trim,toNumber}.js>')).toEqual(['lodash/trim.js', 'lodash/toNumber.js']);
    expect(jsSubpathModules('call <lodash/{trim.js,toNumber}>')).toEqual(['lodash/trim.js']);
    expect(jsSubpathModules('call <@scope/pkg/lib/x.js>.f')).toEqual(['@scope/pkg/lib/x.js']);
    expect(jsSubpathModules('call <chart.js>')).toEqual([]);
    expect(jsSubpathModules('call <@scope/pkg.js>')).toEqual([]);
    expect(jsSubpathModules('call <highlight.js/lib/core>.highlight')).toEqual([]);
    expect(jsSubpathModules('call <lodash/trim>')).toEqual([]);
    expect(jsSubpathModules('call <lodash/template.json>')).toEqual([]);
  });

  it('the schema rejects such a pattern with a message naming the fix, and accepts the extensionless form', () => {
    const bad = apiPatternSchema.safeParse('call <lodash/trim.js>');
    expect(bad.success).toBe(false);
    expect(bad.error?.issues[0]?.message).toContain('write "lodash/trim" instead');
    expect(apiPatternSchema.safeParse('call <lodash/trim>').success).toBe(true);
    expect(apiPatternSchema.safeParse('call <chart.js>.Chart').success).toBe(true);
    const spec = vulnerableFunctionSpecSchema.safeParse({
      advisoryId: 'X', package: 'lodash', versionRange: '<5', apiPattern: ['call <lodash>.trim', 'call <lodash/trim.js>'],
    });
    expect(spec.success).toBe(false);
  });

  it('a spec file carrying one is refused by the loader, naming the file', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-jsext-'));
    const file = path.join(dir, 'bad.yaml');
    await fs.writeFile(file, '- advisoryId: X\n  package: lodash\n  versionRange: "<5"\n  apiPattern: ["call <lodash/trim.js>"]\n');
    await expect(loadSpecs(file)).rejects.toThrow(/ends in "\.js", which never matches/);
    await fs.rm(dir, { recursive: true, force: true });
  });
});

describe('to-jelly: a pattern naming another package is matched only when asked (script passes)', async () => {
  const { patternPackages } = await import('../../src/reachability/spec/to-jelly.js');
  const traverse = { advisoryId: 'GHSA-67hx-6x53-jw92', aliases: [], package: '@babel/traverse', versionRange: '<7.23.2', apiPattern: ['call <@babel/core>.transformAsync', 'call <@babel/traverse>**.evaluate'] };

  it('patternPackages lists the packages the patterns name', () => {
    expect(patternPackages(traverse).sort()).toEqual(['@babel/core', '@babel/traverse']);
    expect(patternPackages({ ...traverse, package: 'lodash', apiPattern: 'call <lodash/{trim,toNumber}>' })).toEqual(['lodash']);
  });

  it('every package a pattern names is declared affected, in the app runtime too — Jelly filters matches by it', () => {
    const names = (spec: typeof traverse) => specsToJellyVulnFile([spec]).vulnFile[0]!.osv.affected.map((a) => a.package.name);
    expect(names(traverse)).toEqual(['@babel/traverse', '@babel/core']);
    expect(names({ ...traverse, package: 'react-router', apiPattern: 'call <react-router-dom>.redirect' })).toEqual(['react-router', 'react-router-dom']);
    // A spec naming only its own package is unchanged.
    expect(names({ ...traverse, package: 'lodash', apiPattern: 'call <lodash>.template' })).toEqual(['lodash']);
  });

  it('a spec with an exclusion pattern keeps its own package only — a wider filter could remove a match there', () => {
    const excl = { ...traverse, package: 'protobufjs', apiPattern: ['call (<protobufjs>**.create \\ <other-pkg>**.Reader.create)'] };
    expect(crossPackageAffected(excl)).toEqual([]);
    expect(specsToJellyVulnFile([excl]).vulnFile[0]!.osv.affected.map((a) => a.package.name)).toEqual(['protobufjs']);
    expect(crossPackageAffected(traverse)).toEqual(['@babel/core']);
  });
});

