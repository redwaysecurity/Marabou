import { WORKSPACE_PREFIX, isWorkspacePath, workspaceRootOf } from '../util/report-paths.js';
import path from 'node:path';
import { promises as fs } from 'node:fs';
import { MarabouError } from '../core/index.js';

/** Directory names hidden from the tree listing (still openable by direct path). */
const HIDDEN_DIRS = new Set(['.git', 'node_modules']);

/** Max bytes served for a single file (guards the viewer against huge blobs). */
const MAX_FILE_BYTES = 2_000_000;

/**
 * Resolve a project-relative path to an absolute one, guaranteeing it stays
 * INSIDE `root` (blocks `../` traversal and absolute escapes). The single trust
 * boundary for all source-file access.
 */
export function resolveWithin(root: string, rel: string): string {
  // A report path marked `workspace:` names a file of the same repository outside
  // the project: a sibling workspace member or a dependency hoisted to the
  // workspace root. Its boundary is the workspace root, derived from the project's
  // own location — never from the request.
  if (isWorkspacePath(rel)) return resolveWithin(workspaceRootOf(root), rel.slice(WORKSPACE_PREFIX.length));
  const base = path.resolve(root);
  const abs = path.resolve(base, rel);
  const within = abs === base || abs.startsWith(base + path.sep);
  if (!within) {
    throw new MarabouError(
      `Path escapes the project root: ${rel}`,
      'Only files inside the analyzed project can be read.',
    );
  }
  return abs;
}

export interface TreeEntry {
  name: string;
  /** Path relative to the project root (POSIX-style, forward slashes). */
  path: string;
  type: 'file' | 'dir';
}

/** List one directory level (lazy tree). Hidden dirs are omitted; dirs first. */
export async function listDir(root: string, rel: string): Promise<TreeEntry[]> {
  const abs = resolveWithin(root, rel);
  const dirents = await fs.readdir(abs, { withFileTypes: true });
  const entries: TreeEntry[] = [];
  for (const d of dirents) {
    const isDir = d.isDirectory();
    if (isDir && HIDDEN_DIRS.has(d.name)) continue;
    if (d.name.startsWith('.') && d.name !== '.env.example') {
      // keep dotfiles out of the default view except harmless examples
      if (isDir) continue;
    }
    const relChild = path.posix.join(rel.replace(/\\/g, '/'), d.name);
    entries.push({ name: d.name, path: relChild, type: isDir ? 'dir' : 'file' });
  }
  entries.sort((a, b) => (a.type === b.type ? a.name.localeCompare(b.name) : a.type === 'dir' ? -1 : 1));
  return entries;
}

export interface SearchMatch {
  /** Project-relative path (POSIX). */
  file: string;
  /** 1-based line number of the match. */
  line: number;
  /** The full (trimmed) source line, for the results preview. */
  preview: string;
}

export interface SearchResult {
  query: string;
  matches: SearchMatch[];
  /** True when the result set hit the cap and more matches exist. */
  truncated: boolean;
}

const SEARCH_MAX_MATCHES = 300;
const SEARCH_MAX_FILE_BYTES = 1_000_000;

/**
 * Case-insensitive substring search across the project's OWN source (skips
 * node_modules/.git, sandboxed to the root). Returns one match per matching
 * line. Bounded by `SEARCH_MAX_MATCHES` so the response stays small.
 */
export async function searchSource(root: string, query: string): Promise<SearchResult> {
  const base = path.resolve(root);
  const needle = query.toLowerCase();
  const matches: SearchMatch[] = [];
  let truncated = false;

  async function walk(absDir: string): Promise<void> {
    if (truncated) return;
    let dirents;
    try {
      dirents = await fs.readdir(absDir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const d of dirents) {
      if (truncated) return;
      if (d.name.startsWith('.')) continue;
      if (d.isDirectory()) {
        if (HIDDEN_DIRS.has(d.name)) continue;
        await walk(path.join(absDir, d.name));
        continue;
      }
      if (!d.isFile()) continue;
      const abs = path.join(absDir, d.name);
      let stat;
      try {
        stat = await fs.stat(abs);
      } catch {
        continue;
      }
      if (stat.size > SEARCH_MAX_FILE_BYTES) continue;
      let content: string;
      try {
        content = await fs.readFile(abs, 'utf8');
      } catch {
        continue;
      }
      if (content.includes('\u0000')) continue; // skip binary
      if (!content.toLowerCase().includes(needle)) continue;
      const rel = path.relative(base, abs).replace(/\\/g, '/');
      const lines = content.split('\n');
      for (let i = 0; i < lines.length; i++) {
        if (lines[i]!.toLowerCase().includes(needle)) {
          matches.push({ file: rel, line: i + 1, preview: lines[i]!.trim().slice(0, 200) });
          if (matches.length >= SEARCH_MAX_MATCHES) {
            truncated = true;
            return;
          }
        }
      }
    }
  }

  await walk(base);
  return { query, matches, truncated };
}

const LANG_BY_EXT: Record<string, string> = {
  '.ts': 'typescript',
  '.tsx': 'typescript',
  '.js': 'javascript',
  '.jsx': 'javascript',
  '.mjs': 'javascript',
  '.cjs': 'javascript',
  '.json': 'json',
  '.md': 'markdown',
  '.css': 'css',
  '.html': 'html',
};

/** Read a file's content (guarded by size) + a language hint for the viewer. */
export async function readFileWithin(
  root: string,
  rel: string,
): Promise<{ path: string; language: string; content: string }> {
  const abs = resolveWithin(root, rel);
  let stat;
  try {
    stat = await fs.stat(abs);
  } catch (err) {
    // A missing file must read as a clean "not found", never a raw ENOENT 500.
    // Common cause: a deep-analysis evidence path points into a dependency's own
    // source (package-relative), so the file isn't at this project-relative path.
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      throw new MarabouError(
        `Source file not found: ${rel}`,
        'It may be a dependency-internal location from a deep analysis, or the file moved since the analysis ran.',
      );
    }
    throw err;
  }
  if (!stat.isFile()) throw new MarabouError(`Not a file: ${rel}`);
  if (stat.size > MAX_FILE_BYTES) {
    throw new MarabouError(`File too large to display (${stat.size} bytes): ${rel}`);
  }
  const content = await fs.readFile(abs, 'utf8');
  const language = LANG_BY_EXT[path.extname(abs).toLowerCase()] ?? 'plaintext';
  return { path: rel.replace(/\\/g, '/'), language, content };
}
