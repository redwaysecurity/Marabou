import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/** Formik form values (via <Formik onSubmit> and useFormik) reach lodash.template. */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/web-formik-vulnerable-app',
);
const specs = path.join(fixture, 'specs.yaml');

describe('Formik taint (end-to-end with Jelly)', () => {
  it(
    'Formik onSubmit values reach lodash.template',
    async () => {
      const report = await runReachability({ projectPath: fixture, specsPath: specs, taint: true });
      const f = report.findings.find((x) => x.advisoryId === 'GHSA-35jh-r3h4-6jhm');
      expect(f).toBeDefined();
      expect(['reachable', 'used-in-app']).toContain(f!.verdict);
      expect(f!.taint?.status).toBe('reaches');
      expect(f!.confirmed).toBe(true);
    },
    120_000,
  );

  it(
    'the Formik invocation model turns used-in-app into reachable',
    async () => {
      // The integration counterpart of the unit tests: WITHOUT the model, nothing
      // in JavaScript calls the submit handler — Formik does, at runtime — so the
      // BFS stops and the finding sits at `used-in-app`. WITH it, the entry→handler
      // path is traced. Measured on this fixture: used-in-app → reachable.
      //
      // The second assertion is the one that matters for precision: the promotion
      // must not change WHAT is confirmed. A model that manufactured reachability
      // would show up here as a new confirmation, not as a better verdict.
      const opts = { projectPath: fixture, specsPath: specs, taint: true };
      const [off, on] = await Promise.all([
        runReachability({ ...opts, frameworkModels: false }),
        runReachability({ ...opts }),
      ]);
      const pick = (r: typeof off) => r.findings.find((x) => x.advisoryId === 'GHSA-35jh-r3h4-6jhm')!;

      expect(pick(off).verdict).toBe('used-in-app');
      expect(pick(on).verdict).toBe('reachable');
      expect(on.confirmedCount).toBe(off.confirmedCount);
      expect(on.findings.length).toBe(off.findings.length);
      // The evidence must admit that part of the path is asserted by a model
      // rather than observed in the JavaScript.
      expect(pick(on).reason.toLowerCase()).toContain('framework');
    },
    240_000,
  );
});
