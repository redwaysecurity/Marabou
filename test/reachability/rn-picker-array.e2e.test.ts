import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * Multi-select picker consumption: `(response.assets ?? []).map(image => image.uri)`
 * — the awaited picker result iterated with array methods (the dominant modern RN
 * shape, from the Bluesky corpus audit). The `.map` callback param is a picked
 * asset; its `.uri` must reach the vulnerable `_.template` call and confirm.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/rn-picker-array',
);

describe('array-consumed picker taint (end-to-end with Jelly)', () => {
  it(
    'a (response.assets ?? []).map(a => a.uri) value reaches lodash.template',
    async () => {
      const report = await runReachability({
        projectPath: fixture,
        specsPath: path.join(fixture, 'spec.yaml'),
        taint: true,
        platform: 'react-native',
      });
      const f = report.findings.find((x) => x.package === 'lodash');
      expect(f).toBeDefined();
      expect(f!.taint?.status).toBe('reaches');
      expect(f!.confirmed).toBe(true);
    },
    120_000,
  );
});
