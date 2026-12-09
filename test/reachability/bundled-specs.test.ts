import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { loadSpecsFromPath } from '../../src/reachability/spec/loader.js';
import { specPatterns } from '../../src/reachability/spec/schema.js';

const examples = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../examples');

/**
 * Spec coverage on the corpus (2026-12-04 blind-spot analysis, B5): OSV flagged
 * 465 distinct (package, advisory) pairs across the 257 scans and five had no
 * spec — one critical. They are bundled now; this pins them, and the one spec
 * whose package-level pattern reported presence as reachable (B2).
 */
describe('bundled specs close the corpus coverage gaps', () => {
  it.each([
    ['cross-spawn', 'GHSA-ghv9-86vm-4v8m', '7.0.4'],
    ['react-router', 'GHSA-2rq8-3rm6-2w8f', '7.9.5'],
    ['react-router', 'GHSA-qhgm-jj2j-75wj', '7.9.5'],
    ['react-router', 'GHSA-mjj8-rxh9-q8f5', '7.17.0'],
    ['glob', 'GHSA-qxr8-q827-836c', '13.0.6'],
  ])('%s %s has a bundled spec that applies to %s', async (pkg, advisory, installed) => {
    const specs = await loadSpecsFromPath(examples);
    const s = specs.find((x) => x.package === pkg && (x.advisoryId === advisory || (x.aliases ?? []).includes(advisory)));
    expect(s, `${pkg} ${advisory}`).toBeDefined();
    const { isApplicable } = await import('../../src/reachability/index.js');
    expect(isApplicable(s!, [installed])).toBe(true);
  });

  it('CVE-2020-1920 (react-native) is a function-level spec, so presence alone no longer reads reachable', async () => {
    const specs = await loadSpecsFromPath(examples);
    const s = specs.find((x) => x.advisoryId === 'GHSA-7f53-fmmv-mfjv')!;
    expect(specPatterns(s).some((p) => p.startsWith('call '))).toBe(true);
    expect(s.informational).toBe(true);
  });
});
