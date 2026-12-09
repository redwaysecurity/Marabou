import path from 'node:path';
import { canonicalPath } from '../../util/paths.js';
import { findWorkspaceRoot } from '../entrypoints/workspace-source.js';
import type { JellyCallGraph } from './types.js';

/**
 * The directory Jelly is rooted at (`-b`).
 *
 * Jelly SKIPS every module outside its basedir ("Skipping module … outside
 * basedir"). For a workspace member analysed as the project, everything that
 * matters is outside it: the hoisted `node_modules` at the workspace root and
 * the sibling members it imports. Rooted at the member, Jelly analyses the
 * member's own files and nothing they call (corpus COV-monorepo-workspaces,
 * 2026-12-07: lodash, react and the sibling library all skipped).
 *
 * So a project that lies inside a workspace is rooted at the workspace root.
 * Any other project keeps its own path, unchanged.
 */
export async function jellyBasedir(projectPath: string): Promise<string> {
  const project = await canonicalPath(projectPath);
  const root = await findWorkspaceRoot(project);
  return root !== project && project.startsWith(root + path.sep) ? root : projectPath;
}

/**
 * Jelly emits file paths relative to its basedir; every consumer resolves them
 * against the PROJECT path. Re-express them once, here, so nothing downstream
 * needs to know the two can differ.
 */
export function rebaseCallGraph(cg: JellyCallGraph, basedir: string, projectPath: string): JellyCallGraph {
  if (path.resolve(basedir) === path.resolve(projectPath)) return cg;
  const re = (f: string): string => path.relative(projectPath, path.resolve(basedir, f)).replace(/\\/g, '/');
  return { ...cg, files: cg.files.map(re), ...(cg.entries ? { entries: cg.entries.map(re) } : {}) };
}
