import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * Native file/image input: a picked image (`response.assets[i].base64` from
 * react-native-image-picker) and a read file (`RNFS.readFile`) are user-
 * controlled; both must reach the vulnerable `_.template` and confirm.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/rn-file-picker',
);

describe('RN file/image picker taint (end-to-end with Jelly)', () => {
  it(
    'picked image base64 and RNFS.readFile content reach lodash.template',
    async () => {
      const report = await runReachability({
        projectPath: fixture,
        specsPath: path.join(fixture, 'spec.yaml'),
        taint: true,
        platform: 'react-native',
      });
      const f = report.findings.find((x) => x.package === 'lodash');
      expect(f).toBeDefined();
      expect(['reachable', 'used-in-app']).toContain(f!.verdict);
      expect(f!.taint?.status).toBe('reaches');
      expect(f!.confirmed).toBe(true);
      const src = (f!.taint?.sources ?? []).join(' ');
      expect(src).toMatch(/picked file|launchImageLibrary/);
      expect(src).toMatch(/readFile/);
    },
    120_000,
  );
});
