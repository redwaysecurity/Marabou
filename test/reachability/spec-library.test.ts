import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import semver from 'semver';
import { parse as parseYaml } from 'yaml';
import {
  AccessPathPatternCanonicalizer,
  parseDetectionPattern,
} from '@cs-au-dk/jelly/lib/patternmatching/patternparser.js';
import { specFileSchema, specPatterns } from '../../src/reachability/spec/schema.js';

/**
 * Lint for the CURATED spec library (`examples/CVE-*.yaml`) — the specs seeded
 * into the global "internal repository" and shipped with the tool.
 *
 * A spec is INERT if its apiPattern is syntactically valid YAML/zod but does not
 * parse under Jelly's detection-pattern grammar: it then matches ZERO call sites
 * silently, producing a false "nothing reachable". zod cannot catch this — only
 * running each pattern through Jelly's own `parseDetectionPattern` can. This test
 * is that gate, plus cheap consistency checks (filename↔alias, semver range).
 */
const examplesDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../examples');
const files = readdirSync(examplesDir)
  .filter((f) => /^CVE-.*\.ya?ml$/i.test(f))
  .sort();

function load(file: string) {
  return specFileSchema.parse(parseYaml(readFileSync(path.join(examplesDir, file), 'utf8')));
}

describe('curated spec library (examples/CVE-*.yaml)', () => {
  it('discovers the curated specs', () => {
    // Guards against a broken glob/rename silently emptying the library.
    expect(files.length).toBeGreaterThan(80);
  });

  describe.each(files)('%s', (file) => {
    it('parses (YAML + zod schema)', () => {
      expect(() => load(file)).not.toThrow();
    });

    it('filename CVE appears as an alias', () => {
      const cve = file.replace(/\.ya?ml$/i, '');
      const aliases = load(file).flatMap((s) => s.aliases);
      expect(aliases, `${file}: aliases=${JSON.stringify(aliases)}`).toContain(cve);
    });

    it('every versionRange is a valid semver range', () => {
      for (const s of load(file)) {
        expect(
          semver.validRange(s.versionRange),
          `${s.advisoryId}: invalid range "${s.versionRange}"`,
        ).not.toBeNull();
      }
    });

    it('every apiPattern parses under Jelly', () => {
      const c = new AccessPathPatternCanonicalizer();
      for (const s of load(file)) {
        for (const p of specPatterns(s)) {
          // A malformed access-path pattern throws here (and would match nothing
          // at analysis time) — fail loudly instead of matching silently.
          expect(() => parseDetectionPattern(p, c), `${s.advisoryId}: "${p}"`).not.toThrow();
        }
      }
    });
  });
});
