import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * Web file input: an uploaded file read via FileReader — its content
 * (`reader.result`) is user-controlled and must reach the vulnerable
 * `_.template` call and confirm.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/web-file-input',
);

describe('web file-input taint (end-to-end with Jelly)', () => {
  it(
    'FileReader result reaches lodash.template',
    async () => {
      const report = await runReachability({
        projectPath: fixture,
        specsPath: path.join(fixture, 'spec.yaml'),
        taint: true,
        platform: 'web',
      });
      const f = report.findings.find((x) => x.package === 'lodash');
      expect(f).toBeDefined();
      expect(['reachable', 'used-in-app']).toContain(f!.verdict);
      expect(f!.taint?.status).toBe('reaches');
      expect(f!.confirmed).toBe(true);
      expect((f!.taint?.sources ?? []).join(' ')).toMatch(/FileReader|result|file/);
    },
    120_000,
  );
});
