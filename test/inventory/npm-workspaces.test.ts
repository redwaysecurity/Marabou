import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { NpmLockfileParser } from '../../src/inventory/lockfile/npm-parser.js';

const fixture = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures/lockfiles/npm-workspaces');

/**
 * npm workspaces (2026-12-07, corpus COV-monorepo-workspaces): a member is a LINK
 * whose dependency edges live on its target, so the walk stopped at every member
 * and the inventory listed the two members and nothing else — no lodash, no OSV
 * lookup, a clean report for a vulnerable project.
 */
describe('NpmLockfileParser: workspace members contribute their dependencies', () => {
  it('lists the members AND what they depend on, as direct dependencies of the project', async () => {
    const deps = await new NpmLockfileParser().parse(fixture);
    const by = Object.fromEntries(deps.map((d) => [d.name, d]));
    expect(Object.keys(by).sort()).toEqual(['@acme/render-lib', '@acme/web', 'esbuild-stub', 'lodash', 'react']);
    expect(by.lodash).toMatchObject({ version: '4.17.20', scope: 'prod', isDirect: true });
    expect(by.lodash!.pathInTree).toEqual(['<app>', '@acme/render-lib', 'lodash']);
    expect(by.react).toMatchObject({ scope: 'prod', isDirect: true });
  });

  it("a member's devDependency is dev-scoped", async () => {
    const deps = await new NpmLockfileParser().parse(fixture);
    expect(deps.find((d) => d.name === 'esbuild-stub')).toMatchObject({ scope: 'dev', isDirect: true });
  });
});
