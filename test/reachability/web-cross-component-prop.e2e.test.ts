import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * Cross-component DATA prop: a parent's user-controlled state is passed to a PLAIN
 * imported child (`<Preview html={draft}/>`), which sanitizes it. React invokes the
 * child at render — a flow Jelly does not model — so the prop→param edge needs the
 * react-prop bridge. Previously the bridge only fired for call-bound components
 * (dynamic/lazy/memo), so a plain child's prop flow was lost (`no-path`). The fix
 * resolves plain local/relatively-imported components too.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/web-cross-component-prop',
);

describe('cross-component data-prop taint (end-to-end with Jelly)', () => {
  it(
    'user input passed to a plain child component reaches the child sink',
    async () => {
      const report = await runReachability({
        projectPath: fixture,
        specsPath: path.join(fixture, 'spec.yaml'),
        taint: true,
        platform: 'web',
      });
      const f = report.findings.find((x) => x.package === 'dompurify');
      expect(f).toBeDefined();
      expect(f!.taint?.status).toBe('reaches');
      expect(f!.confirmed).toBe(true);
    },
    120_000,
  );
});
