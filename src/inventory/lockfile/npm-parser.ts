import { promises as fs } from 'node:fs';
import path from 'node:path';
import Arborist from '@npmcli/arborist';
import { LockfileError, type NormalizedDependency } from '../../core/index.js';
import type { LockfileParser } from './parser.js';
import { normalizeTree, type GraphNode } from './graph.js';

/**
 * npm lockfile parser (package-lock.json v2/v3, npm-shrinkwrap.json).
 *
 * Uses Arborist's *virtual* tree, i.e. it reads the lockfile only — it does NOT
 * require node_modules to be installed and never hits the network. Arborist's
 * tree nodes already match the shared GraphNode shape (name/version/location/
 * isRoot/edgesOut), so we cast and hand the root to the shared normalizeTree.
 */
export class NpmLockfileParser implements LockfileParser {
  readonly type = 'npm' as const;

  async supports(projectPath: string): Promise<boolean> {
    for (const file of ['package-lock.json', 'npm-shrinkwrap.json']) {
      try {
        await fs.access(path.join(projectPath, file));
        return true;
      } catch {
        /* try next */
      }
    }
    return false;
  }

  async parse(projectPath: string): Promise<NormalizedDependency[]> {
    let root: GraphNode;
    try {
      const arb = new Arborist({ path: projectPath });
      // loadVirtual builds the tree from the lockfile alone.
      root = (await arb.loadVirtual()) as unknown as GraphNode;
    } catch (err) {
      throw new LockfileError(
        `Failed to parse npm lockfile in ${projectPath}: ${(err as Error).message}`,
        'Ensure package-lock.json is a valid npm v2/v3 lockfile (lockfileVersion 2 or 3).',
        { cause: err },
      );
    }

    return normalizeTree(root);
  }
}
