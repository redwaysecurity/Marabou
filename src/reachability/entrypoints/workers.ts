import { promises as fs } from 'node:fs';
import path from 'node:path';
import { extractImports } from '../analysis/import-extract.js';

/**
 * Worker scripts are ENTRY POINTS: a web worker, shared worker, service worker
 * or worklet starts running at its own top level, started by the browser, not
 * by a call the app's graph contains. The load closure already follows
 * `new Worker(new URL('./w.js', import.meta.url))` as a load edge, so the file
 * is analysed; without also rooting the call graph there, everything the worker
 * does reads `used-in-app` at best (corpus COV-workers, 2026-12-07).
 *
 * Only relative literals are resolved (the forms the closure follows as static
 * edges). Over-approximating entries only adds roots.
 */
const EXTS = ['', '.js', '.mjs', '.ts', '.tsx', '.jsx', '.cjs'];

export async function workerEntryFiles(appFiles: string[]): Promise<string[]> {
  const known = new Set(appFiles);
  const out = new Set<string>();
  for (const file of appFiles) {
    let code: string;
    try {
      code = await fs.readFile(file, 'utf8');
    } catch {
      continue;
    }
    if (!/Worker\s*\(|serviceWorker|addModule\s*\(|new\s+URL\s*\(/.test(code)) continue; // cheap pre-filter
    for (const spec of extractImports(code).workers ?? []) {
      const base = path.resolve(path.dirname(file), spec);
      const hit = EXTS.map((e) => base + e).find((c) => known.has(c));
      if (hit) out.add(hit);
    }
  }
  return [...out];
}

/** The entry points plus the worker scripts among the app's files. */
export async function withWorkerEntries(entryPoints: string[], appFiles: string[]): Promise<string[]> {
  const workers = await workerEntryFiles(appFiles);
  return workers.length ? [...new Set([...entryPoints, ...workers])] : entryPoints;
}
