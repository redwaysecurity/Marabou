import { promises as fs } from 'node:fs';
import path from 'node:path';

/**
 * The files Next.js runs by NAME, never through an import: the request
 * interceptor (`middleware`, renamed `proxy` in Next 16) and the startup hooks
 * (`instrumentation`, `instrumentation-client`). They sit at the project root or
 * in `src/`, and are resolved through `pageExtensions` — whose default includes
 * tsx and jsx, and a custom list gives `middleware.page.ts`.
 *
 * THE one matcher: entry enumeration, the `requiresFeature` gate, the exposure
 * detectors and the taint pass's server-file convention all read it. A stray
 * `middleware.test.ts` then reads as middleware, which only over-reports.
 */
export type NextRootFileKind = 'middleware' | 'instrumentation';

const NEXT_ROOT_FILE_RE = /^(?:src\/)?(middleware|proxy|instrumentation|instrumentation-client)\.(?:[\w-]+\.)*(?:ts|tsx|js|jsx|mjs|cjs|mts|cts)$/;

/** The kind of a project-relative (posix) path, or undefined. */
export function nextRootFileKind(rel: string): NextRootFileKind | undefined {
  const m = NEXT_ROOT_FILE_RE.exec(rel);
  if (!m) return undefined;
  return m[1] === 'middleware' || m[1] === 'proxy' ? 'middleware' : 'instrumentation';
}

/** A middleware / proxy file, by its project-relative (posix) path. */
export const isNextMiddlewareFile = (rel: string): boolean => nextRootFileKind(rel) === 'middleware';

/** Every such file a project has (absolute paths), read from the root and `src/`. */
export async function findNextRootFiles(projectPath: string): Promise<{ file: string; rel: string; kind: NextRootFileKind }[]> {
  const out: { file: string; rel: string; kind: NextRootFileKind }[] = [];
  for (const dir of ['', 'src']) {
    const entries = await fs.readdir(path.join(projectPath, dir), { withFileTypes: true }).catch(() => []);
    for (const e of entries) {
      if (e.isDirectory()) continue;
      const rel = dir ? `${dir}/${e.name}` : e.name;
      const kind = nextRootFileKind(rel);
      if (kind) out.push({ file: path.join(projectPath, dir, e.name), rel, kind });
    }
  }
  return out.sort((a, b) => a.rel.localeCompare(b.rel));
}
