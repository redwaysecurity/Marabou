import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * Next.js SERVER ACTION (`'use server'`) taint — the server-side counterpart of
 * the client form fixtures.
 *
 * A server action's params cross the client→server boundary, so they are
 * attacker-controlled. The canonical `useActionState` shape passes
 * `(prevState, formData)`; the submitted field is read with `formData.get('x')`
 * and coerced (`String(...)`) before flowing to a sink. Three source-side gaps had
 * to close for this to confirm: (1) a `'use server'` action's params are ALL
 * user input (not just a `formData`/`request`-named one) and `formData` may be the
 * SECOND param; (2) `formData.get(...)`/`.getAll(...)` on that base is a producer
 * whose result is the field value; (3) the `String(...)` coercion wrapper is
 * taint-transparent.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/web-next-server-action',
);

describe('Next server-action taint (end-to-end with Jelly)', () => {
  it(
    "String(formData.get('config')) in a 'use server' action reaches yaml.load",
    async () => {
      const report = await runReachability({
        projectPath: fixture,
        specsPath: path.join(fixture, 'spec.yaml'),
        taint: true,
        platform: 'web',
      });
      const f = report.findings.find((x) => x.package === 'js-yaml');
      expect(f).toBeDefined();
      expect(['reachable', 'used-in-app']).toContain(f!.verdict);
      expect(f!.taint?.status).toBe('reaches');
      expect(f!.confirmed).toBe(true);
    },
    120_000,
  );
});
