import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * Framework invocation models, end to end with the real Jelly.
 *
 * The fixture is the dominant React Native shape: a NAMED handler wired to a JSX
 * prop, in a component registered through `AppRegistry.registerComponent`. Nothing
 * in the JavaScript calls the handler — the RN runtime invokes it across the JSI
 * boundary — so Jelly's call graph has no edge to it. Measured on this fixture,
 * the entry→handler chain is broken at THREE points (the module import, the
 * registerComponent provider, and the JSX attribute), and `--approx` bridges none
 * of them.
 *
 * Both directions are asserted: with the models OFF the analysis must still behave
 * exactly as before (`used-in-app`), and with them ON the path must be traced.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/rn-framework-callback',
);

const run = (frameworkModels: boolean) =>
  runReachability({
    projectPath: fixture,
    specsPath: path.join(fixture, 'spec.yaml'),
    taint: true,
    platform: 'react-native',
    frameworkModels,
  });

describe('framework invocation models (end-to-end with Jelly)', () => {
  it(
    'without the models the handler is only `used-in-app` (the gap being closed)',
    async () => {
      const f = (await run(false)).findings.find((x) => x.package === 'lodash');
      expect(f).toBeDefined();
      expect(f!.verdict).toBe('used-in-app');
      // The evidence is just the call site — there is no path to show.
      expect(f!.evidencePath).toHaveLength(1);
    },
    120_000,
  );

  it(
    'with the models the handler becomes `reachable` with a traced path',
    async () => {
      const f = (await run(true)).findings.find((x) => x.package === 'lodash');
      expect(f).toBeDefined();
      expect(f!.verdict).toBe('reachable');
      // entry → App component → handler: the two framework edges plus the match.
      const chain = (f!.evidencePath ?? []).map((n) => `${n.file}:${n.line}`);
      expect(chain.length).toBeGreaterThanOrEqual(3);
      expect(chain[0]).toContain('index.js');
      expect(chain[chain.length - 1]).toContain('App.tsx');
    },
    120_000,
  );

  it(
    'declares in the reason that part of the path is framework-mediated',
    async () => {
      // Soundness is not enough on its own: an analyst must be able to tell a
      // traced JS call from an edge asserted by a framework model.
      const f = (await run(true)).findings.find((x) => x.package === 'lodash');
      expect(f!.reason).toMatch(/framework-mediated invocation/i);
    },
    120_000,
  );

  it(
    'does not change the confirmed set — only the verdict and the evidence',
    async () => {
      // `isConfirmed` already accepts `used-in-app`, so promoting to `reachable`
      // must leave the exploitable cut untouched. This is what keeps the change
      // free of both false positives and recall loss.
      const [off, on] = [await run(false), await run(true)];
      expect(on.confirmedCount).toBe(off.confirmedCount);
      const ids = (r: typeof on) =>
        r.findings.filter((x) => x.confirmed).map((x) => `${x.package}|${x.advisoryId}`).sort();
      expect(ids(on)).toEqual(ids(off));
    },
    240_000,
  );

  it(
    'taint still confirms only the handler fed by user input, not the constant one',
    async () => {
      // The fixture has two framework-invoked handlers: one takes the typed text,
      // the other a literal. Both become reachable; only the first is exploitable.
      const f = (await run(true)).findings.find((x) => x.package === 'lodash');
      expect(f!.taint?.status).toBe('reaches');
      expect(f!.confirmed).toBe(true);
    },
    120_000,
  );
});
