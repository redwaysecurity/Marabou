import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * Next.js PROXY / MIDDLEWARE — the function a root file exports is called by the
 * Next server, for every matching request.
 *
 * `proxy.ts` (Next 16; `middleware.ts` before it) is imported by nothing and its
 * exported `proxy(req)` is called by nothing in the app. The file is an entry
 * (`entrypoints/next-root-files.ts`), so the BFS roots at its MODULE SCOPE; the
 * framework model `next-root-file-export` adds the edge module → `proxy`, which
 * turns "called in app code, no traced path" (`used-in-app`) into `reachable`.
 * `req.nextUrl.searchParams` is a request source under the name `req` as well as
 * `request`, so the flow is confirmed with the model on and off alike.
 */
const fixture = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures/web-next-proxy');

describe('Next proxy / middleware export is framework-invoked (end-to-end with Jelly)', () => {
  const run = (frameworkModels: boolean) =>
    runReachability({ projectPath: fixture, specsPath: path.join(fixture, 'spec.yaml'), taint: true, platform: 'web', frameworkModels });

  it(
    'model OFF: used-in-app; model ON: reachable through the framework edge — confirmed either way',
    async () => {
      const off = await run(false);
      const on = await run(true);
      const fOff = off.findings.find((x) => x.package === 'js-yaml')!;
      const fOn = on.findings.find((x) => x.package === 'js-yaml')!;
      expect(fOff.verdict).toBe('used-in-app');
      expect(fOn.verdict).toBe('reachable');
      // A path that crosses a modelled edge says so in the reason.
      expect(fOn.reason).toMatch(/documented framework\s+guarantee/);
      expect(fOn.evidencePath?.map((s) => s.file)).toEqual(['proxy.ts', 'proxy.ts']);
      for (const f of [fOff, fOn]) {
        expect(f.taint?.status).toBe('reaches');
        expect(f.taint?.sources).toContain('req.nextUrl.searchParams');
        expect(f.confirmed).toBe(true);
      }
      expect(on.confirmedCount).toBe(off.confirmedCount);
    },
    180_000,
  );
});
