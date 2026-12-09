import { fileURLToPath } from 'node:url';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';
import { resolveAppModuleClosure } from '../../src/reachability/entrypoints/resolve.js';
import { jellyBasedir, rebaseCallGraph } from '../../src/reachability/jelly/basedir.js';

/**
 * A workspace MEMBER analysed as the project (`packages/web` of a monorepo).
 * The vulnerable call lives in a sibling member (`@acme/render-lib`), linked from
 * the workspace root next to the hoisted `lodash`.
 *
 * Two things had to hold, and neither did: the app closure must follow the
 * sibling without `--app-packages`, and Jelly must be rooted at the workspace
 * root — rooted at the member it skips lodash AND the sibling as "outside
 * basedir", so the call is never linked.
 */
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures/web-workspace-member');
const project = path.join(root, 'packages/web');
const entry = path.join(project, 'src/main.js');

describe('workspace member as the project', () => {
  it('the app closure follows a sibling member without it being named, and never an installed package', async () => {
    const files = (await resolveAppModuleClosure([entry], project)).map((f) => path.relative(root, f));
    expect(files.sort()).toEqual(['packages/render-lib/index.js', 'packages/web/src/main.js']);
  });

  it('Jelly is rooted at the workspace root for a member, at the project otherwise; emitted paths stay project-relative', async () => {
    expect(await jellyBasedir(project)).toBe(await fs.realpath(root));
    expect(await jellyBasedir(root)).toBe(root);
    const other = path.resolve(root, '../web-framework-gate');
    expect(await jellyBasedir(other)).toBe(other);
    const cg = { files: ['packages/web/src/main.js', 'node_modules/lodash/index.js'], functions: {}, calls: {}, fun2fun: [], call2fun: [] };
    expect(rebaseCallGraph(cg, root, project).files).toEqual(['src/main.js', '../../node_modules/lodash/index.js']);
    expect(rebaseCallGraph(cg, root, root)).toBe(cg);
  });

  it('end to end: the sink in the sibling member is reachable from the member’s entry, with the input reaching it', async () => {
    const report = await runReachability({
      projectPath: project,
      specsPath: path.join(root, 'spec.yaml'),
      platform: 'web',
      entryPoints: [entry],
      includePackages: ['lodash'],
      taint: true,
    });
    const f = report.findings.find((x) => x.advisoryId === 'GHSA-35jh-r3h4-6jhm');
    expect(f?.verdict).toBe('reachable');
    expect((f?.evidencePath ?? []).map((s) => s.file)).toContain('workspace:packages/render-lib/index.js');
    expect(f?.taint?.status).toBe('reaches');
  }, 180_000);
});

