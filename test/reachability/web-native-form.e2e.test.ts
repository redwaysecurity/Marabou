import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * Native HTML form (no react-hook-form/Formik): a `<form onSubmit>` handler reads
 * the submitted values via `new FormData(e.currentTarget)` + `formData.get('tpl')`.
 * The typed value must reach the vulnerable `_.template` call and confirm.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/web-native-form',
);

describe('native form taint (end-to-end with Jelly)', () => {
  it(
    'a new FormData(e.currentTarget).get() value reaches lodash.template',
    async () => {
      const report = await runReachability({
        projectPath: fixture,
        specsPath: path.join(fixture, 'spec.yaml'),
        taint: true,
        platform: 'web',
      });
      const f = report.findings.find((x) => x.package === 'lodash');
      expect(f).toBeDefined();
      expect(f!.taint?.status).toBe('reaches');
      expect(f!.confirmed).toBe(true);
    },
    120_000,
  );
});
