import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * Lazy loading + compiled rendering, end to end with the real Jelly.
 *
 * The fixture is a micro-frontend in miniature: a Next.js page that renders
 * nothing of its own and only `dynamic(() => import('@acme/ui'))`s a package
 * whose `dist/` is babel-compiled. Inside it, JSX has become
 * `_react["default"].createElement(…)` and `(0, _jsxRuntime.jsx)(…)`, and the
 * package lazily loads its own page with a compiled `dynamic()`. The vulnerable
 * `_.template` call sits three renders deep.
 *
 * Without the models the whole package hangs off no caller — the exact shape of
 * the dompurify findings on mfe_web, "used only in code not reachable",
 * collapsed to `unknown`. With them the chain is traced: page → UiModule
 * (dynamic) → Panel (createElement) → ReportPage (compiled dynamic + jsx).
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/web-next-dynamic-package',
);

const run = (frameworkModels: boolean) =>
  runReachability({
    projectPath: fixture,
    specsPath: path.join(fixture, 'spec.yaml'),
    taint: true,
    platform: 'web',
    appPackages: ['@acme/*'],
    frameworkModels,
  });

describe('next/dynamic + compiled rendering (end-to-end with Jelly)', () => {
  it(
    'promotes a call inside a lazily loaded, compiled package to reachable',
    async () => {
      const [off, on] = await Promise.all([run(false), run(true)]);
      const pick = (r: Awaited<ReturnType<typeof run>>) =>
        r.findings.find((x) => x.package === 'lodash')!;

      // Without the models, nothing reaches into the package.
      expect(pick(off).verdict).toBe('unknown');
      expect(pick(off).unknownReason?.cause).toBe('reduced-scope');
      // With them, the lazy load and the compiled renders are traced.
      expect(pick(on).verdict).toBe('reachable');

      // Precision invariant: a better verdict, never a new confirmation.
      expect(on.confirmedCount).toBe(off.confirmedCount);
      expect(on.findings.length).toBe(off.findings.length);

      // The evidence says the path leans on a model, not a traced JS call.
      expect(pick(on).reason.toLowerCase()).toContain('framework');
    },
    240_000,
  );
});
