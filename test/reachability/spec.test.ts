import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { loadSpecs, loadSpecsFromPath, SpecError } from '../../src/reachability/spec/loader.js';
import { specsToJellyVulnFile } from '../../src/reachability/spec/to-jelly.js';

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
