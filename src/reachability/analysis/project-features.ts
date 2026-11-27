import { promises as fs } from 'node:fs';
import path from 'node:path';
import type { ProjectFeature } from '../spec/schema.js';

/**
 * Detect framework CONVENTIONS a project uses, for the spec `requiresFeature` gate.
 * These are surfaces the `apiPattern` DSL can't express (a directive, a named export,
 * a file at a fixed path) — so a framework-runtime advisory whose relevance depends
 * on one (e.g. a Next.js middleware bypass) is gated on the convention instead.
 *
 * OVER-APPROXIMATION: detection deliberately OVER-detects (a loose text match marks a
 * feature present). The gate only ever DROPS a finding when a feature is confidently
 * ABSENT, so over-detecting keeps findings — never hides risk. `scanned` is false only
 * when the project couldn't be read at all, in which case the caller gates nothing.
 */
export interface ProjectFeatures {
  features: Set<ProjectFeature>;
  /** True when the source scan ran (project dir readable). False ⇒ gate nothing. */
  scanned: boolean;
}

const SOURCE_EXT = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs']);
const MIDDLEWARE_FILES = ['middleware.ts', 'middleware.js', 'src/middleware.ts', 'src/middleware.js'];
const APP_DIRS = ['app', 'src/app'];

// Loose, over-detecting content signals (see over-approximation note above).
const USE_SERVER_RE = /['"]use server['"]/;
const SSR_EXPORT_RE = /\bget(?:ServerSideProps|StaticProps)\b/;

async function exists(p: string): Promise<boolean> {
  try {
    await fs.access(p);
    return true;
  } catch {
    return false;
  }
}

async function isDir(p: string): Promise<boolean> {
  try {
    return (await fs.stat(p)).isDirectory();
  } catch {
    return false;
  }
}

/** Recursively list source files under a dir (skipping node_modules / dot dirs). */
async function walkSourceFiles(dir: string, out: string[] = [], budget = { n: 20000 }): Promise<string[]> {
  if (budget.n <= 0) return out;
  let entries;
  try {
    entries = await fs.readdir(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const e of entries) {
    if (e.name === 'node_modules' || e.name.startsWith('.')) continue;
    const full = path.join(dir, e.name);
    if (e.isDirectory()) await walkSourceFiles(full, out, budget);
    else if (SOURCE_EXT.has(path.extname(e.name)) && budget.n-- > 0) out.push(full);
  }
  return out;
}

/**
 * Compute the project's feature set. `appFiles` (the analysis closure) is scanned for
 * content signals when provided; otherwise the project is walked. File-existence
 * signals (middleware, app-router) always use `projectPath`.
 */
export async function detectProjectFeatures(
  projectPath: string,
  appFiles?: string[],
): Promise<ProjectFeatures> {
  const features = new Set<ProjectFeature>();

  // File-existence conventions (cheap, reliable).
  for (const mw of MIDDLEWARE_FILES) {
    if (await exists(path.join(projectPath, mw))) {
      features.add('middleware');
      break;
    }
  }
  for (const d of APP_DIRS) {
    if (await isDir(path.join(projectPath, d))) {
      features.add('app-router');
      break;
    }
  }

  // Content conventions: scan the closure if given, else walk the project.
  const files = appFiles?.length ? appFiles : await walkSourceFiles(projectPath);
  if (files.length === 0) {
    // Nothing to scan — report existence-based features but flag content scan as
    // not run (so the caller keeps content-gated findings like server-actions/ssr).
    return { features, scanned: false };
  }

  let scannedAny = false;
  for (const f of files) {
    if (features.has('server-actions') && features.has('ssr')) break;
    let code: string;
    try {
      code = await fs.readFile(f, 'utf8');
    } catch {
      continue;
    }
    scannedAny = true;
    if (!features.has('server-actions') && USE_SERVER_RE.test(code)) features.add('server-actions');
    if (!features.has('ssr') && SSR_EXPORT_RE.test(code)) features.add('ssr');
  }

  return { features, scanned: scannedAny };
}

/**
 * Whether a `requiresFeature` finding should be GATED OUT (treated not-applicable).
 * True ONLY when the scan ran AND the feature is confidently absent. Unknown or
 * un-scanned ⇒ never gate (keep the finding).
 */
export function featureGatedOut(requires: ProjectFeature | undefined, pf: ProjectFeatures): boolean {
  if (!requires) return false;
  if (!pf.scanned) return false;
  return !pf.features.has(requires);
}
