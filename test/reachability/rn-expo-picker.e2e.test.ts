import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * Expo Promise picker (expo-image-picker): `const r = await launchImageLibraryAsync()`
 * → `r.assets[0].uri` (incl. an intermediate binding) is user input and must reach
 * the vulnerable `_.template` call.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/rn-expo-picker',
);

describe('Expo image-picker taint (end-to-end with Jelly)', () => {
  it(
    'awaited launchImageLibraryAsync asset reaches lodash.template',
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
