import { existsSync, readFileSync, realpathSync } from 'node:fs';
import path from 'node:path';

/**
 * How a file is written in a report: never as an absolute path of the analysis
 * machine.
 *
 *  - inside the project            → project-relative            `src/App.jsx`
 *  - elsewhere in the workspace    → `workspace:` + root-relative `workspace:packages/ui/index.js`
 *    (a sibling member, or a dependency hoisted to the workspace root)
 *  - anywhere else (rare: a link out of the repository) → project-relative with `..`
 *
 * The `workspace:` prefix IS the mark: every output (CLI, JSON, DB rows, flow
 * nodes, the web) carries the same string, so a reader can tell a member's file
 * from the project's own `packages/…` directory, and the path can be resolved
 * back with {@link fromReportPath}.
 *
 * Synchronous on purpose: paths are formatted deep inside sync code (the call
 * graph's identity mapping, the taint engine), and the workspace root is a
 * handful of `stat`s, cached per project.
 */
export const WORKSPACE_PREFIX = 'workspace:';

const NODE_MODULES_SEG = `${path.sep}node_modules${path.sep}`;
const rootCache = new Map<string, { project: string; root: string }>();

function real(p: string): string {
  const abs = path.resolve(p);
  try {
    return realpathSync(abs);
  } catch {
    return abs;
  }
}

function declaresWorkspaces(dir: string): boolean {
  if (existsSync(path.join(dir, 'pnpm-workspace.yaml'))) return true;
  try {
    return JSON.parse(readFileSync(path.join(dir, 'package.json'), 'utf8')).workspaces !== undefined;
  } catch {
    return false;
  }
}

/** The canonical project path and the workspace root governing it (the project itself when there is none). Mirrors `findWorkspaceRoot`. */
function roots(projectPath: string): { project: string; root: string } {
  const hit = rootCache.get(projectPath);
  if (hit) return hit;
  const project = real(projectPath);
  let root = project;
  for (let dir = project; ; ) {
    if (dir.includes(NODE_MODULES_SEG)) break;
    if (declaresWorkspaces(dir)) {
      root = dir;
      break;
    }
    const up = path.dirname(dir);
    if (up === dir) break;
    dir = up;
  }
  const out = { project, root };
  rootCache.set(projectPath, out);
  return out;
}

const inside = (parent: string, child: string): boolean => child === parent || child.startsWith(parent + path.sep);
const posix = (p: string): string => p.split(path.sep).join('/');

/** An absolute path as a report writes it. A path that is already relative (or already marked) is returned as is. */
export function toReportPath(file: string, projectPath: string): string {
  if (!path.isAbsolute(file)) return posix(file);
  const { project, root } = roots(projectPath);
  // Compare in real paths, but do not require the file to exist.
  const abs = inside(project, file) || inside(root, file) ? file : real(file);
  if (inside(project, abs)) return posix(path.relative(project, abs));
  if (root !== project && inside(root, abs)) return WORKSPACE_PREFIX + posix(path.relative(root, abs));
  return posix(path.relative(project, abs));
}

/**
 * An absolute path inside running text: a `/` that starts a token (not the
 * middle of a relative path, a URL or a scoped package name), at least one
 * directory, and no whitespace, quote, bracket or `:` — so the `:line:col` a
 * tool appends stays outside the match.
 */
const ABSOLUTE_IN_TEXT = /(?<![\w:/.@~-])\/(?:[^\s/'"`()<>,;:]+\/)+[^\s/'"`()<>,;:]*/g;

/**
 * Text that quotes another tool's output (Jelly's log tail in a worker-failure
 * reason), with every absolute path in it written as a report writes paths.
 * A report carries no absolute path, and prose is no exception.
 */
export function reportPathsInText(text: string, projectPath: string): string {
  return text.replace(ABSOLUTE_IN_TEXT, (file) => toReportPath(file, projectPath) || '.');
}

/** The absolute path a report path names. Accepts absolute input unchanged (older reports). */
export function fromReportPath(file: string, projectPath: string): string {
  if (file.startsWith(WORKSPACE_PREFIX)) return path.resolve(roots(projectPath).root, file.slice(WORKSPACE_PREFIX.length));
  return path.isAbsolute(file) ? file : path.resolve(projectPath, file);
}

/** The workspace root of a project, for callers that must bound access to it (the web's source viewer). */
export function workspaceRootOf(projectPath: string): string {
  return roots(projectPath).root;
}

export function isWorkspacePath(file: string): boolean {
  return file.startsWith(WORKSPACE_PREFIX);
}
