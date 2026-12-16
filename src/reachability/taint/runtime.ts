import { fromReportPath } from '../../util/report-paths.js';
import { nextRootFileKind } from '../entrypoints/next-root-files.js';
import { detectWebFramework, type WebFramework } from '../entrypoints/web-routes.js';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';
import type { Node } from '@babel/types';

// @babel/traverse's CJS default is wrapped by Node's ESM interop; unwrap it.
type TraverseFn = (ast: unknown, visitors: unknown) => void;
const traverse = ((traverseModule as unknown as { default?: unknown }).default ??
  traverseModule) as unknown as TraverseFn;

const BABEL_PLUGINS = ['jsx', 'typescript'] as const;

/**
 * Execution runtime of a piece of web app code. In a meta-framework a single file
 * mixes both (a `loader` runs on the server, the default component in the
 * browser); a taint source can only reach a sink of the SAME runtime, so scoping
 * source→sink by runtime drops cross-runtime false flows (e.g. a server
 * `req.query` "reaching" a client sink through shared module state — the module
 * is not shared across the server/client boundary).
 */
export type Runtime = 'client' | 'server' | 'unknown';

/** Runtime of a source, from its taxonomy (`web-client:*` / `web-server:*`). */
export function sourceRuntime(taxonomy: string): Runtime {
  if (taxonomy.startsWith('web-client:')) return 'client';
  if (taxonomy.startsWith('web-server:')) return 'server';
  return 'unknown'; // RN, network, custom — no runtime split
}

/** A source runtime and a sink runtime can pair unless they are provably different. */
export function compatible(source: Runtime, sink: Runtime): boolean {
  return source === 'unknown' || sink === 'unknown' || source === sink;
}

/** Exported route handlers that run on the server (mirrors sources.ts). */
const ROUTE_EXPORTS = new Set([
  'loader', 'action', 'getServerSideProps', 'getStaticProps',
  'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'middleware',
  'load', 'actions',
]);

/**
 * A file's runtime by convention. Read from the PROJECT-RELATIVE path — never
 * the absolute one, where a checkout under `…/server/…` would make every file
 * server code and drop each client flow — and only for the framework that HAS
 * the convention: a `server/` folder means something to Nuxt and SvelteKit, a
 * `route.ts` under `app/` to Next.js (a Remix folder route `routes/x/route.tsx`
 * exports a client component), `pages/api/` to Next.js. Names no framework
 * shares (`+server`, `*.server.*`, `entry.server|client`) and the leading
 * directive decide anywhere. Undecided is `unknown`, which pairs with any source.
 */
function fileDefaultRuntime(rel: string, code: string, framework: WebFramework | undefined): Runtime {
  const base = rel.split('/').pop() ?? '';
  if (framework === 'next') {
    if (/^(?:src\/)?pages\/api\//.test(rel)) return 'server';
    if (/^(?:src\/)?app\/(?:.*\/)?route\.(?:[cm]?[jt]s)$/.test(rel)) return 'server'; // app-router route handler
    if (nextRootFileKind(rel) !== undefined) return 'server'; // middleware / proxy / instrumentation
  }
  if (framework === 'nuxt' && /(^|\/)server\//.test(rel)) return 'server';
  if (framework === 'sveltekit' && /(^|\/)lib\/server\//.test(rel)) return 'server';
  if (framework === 'remix' && /(^|\/)\.server\//.test(rel)) return 'server';
  if (/(^\+server|\.server)\.(t|j)sx?$/.test(base)) return 'server'; // SvelteKit +server / *.server
  if (/^entry\.server\./.test(base)) return 'server';
  if (/^entry\.client\./.test(base)) return 'client';
  // Leading directive.
  const head = code.slice(0, 300);
  if (/^\s*(?:\/\/[^\n]*\n|\/\*[\s\S]*?\*\/\s*)*['"]use server['"]/.test(head)) return 'server';
  if (/^\s*(?:\/\/[^\n]*\n|\/\*[\s\S]*?\*\/\s*)*['"]use client['"]/.test(head)) return 'client';
  return 'unknown';
}

interface Region {
  sl: number;
  el: number;
  runtime: Runtime;
}

/** Collect per-export runtime regions: route exports = server, default export =
 *  client — EXCEPT in a server-default file (`pages/api/*`, `/server/`, …), where
 *  the default export IS the server handler (`export default function handler(req,res)`).
 *  Without `fileDefault`, such a handler is wrongly tagged client and the runtime
 *  scope drops every server request→sink flow through it. */
function collectRegions(code: string, fileDefault: Runtime): Region[] {
  const defaultExportRuntime: Runtime = fileDefault === 'server' ? 'server' : 'client';
  let ast: unknown;
  try {
    ast = parse(code, { sourceType: 'module', errorRecovery: true, plugins: [...BABEL_PLUGINS] });
  } catch {
    return [];
  }
  const regions: Region[] = [];
  const add = (fn: any, runtime: Runtime): void => {
    if (fn?.loc) regions.push({ sl: fn.loc.start.line, el: fn.loc.end.line, runtime });
  };
  traverse(ast, {
    ExportNamedDeclaration(p: { node: Node }) {
      const n = p.node as Extract<Node, { type: 'ExportNamedDeclaration' }>;
      const d: any = n.declaration;
      if (!d) return;
      if (d.type === 'FunctionDeclaration' && d.id?.name && ROUTE_EXPORTS.has(d.id.name)) add(d, 'server');
      else if (d.type === 'VariableDeclaration') {
        for (const decl of d.declarations)
          if (
            decl.id?.type === 'Identifier' &&
            ROUTE_EXPORTS.has(decl.id.name) &&
            (decl.init?.type === 'ArrowFunctionExpression' || decl.init?.type === 'FunctionExpression')
          )
            add(decl.init, 'server');
      }
    },
    ExportDefaultDeclaration(p: { node: Node }) {
      const n = p.node as Extract<Node, { type: 'ExportDefaultDeclaration' }>;
      const d: any = n.declaration;
      // The default export is the client component — unless the file is a server
      // convention (pages/api, /server/, …), where it is the server handler.
      if (d?.type === 'FunctionDeclaration' || d?.type === 'ArrowFunctionExpression' || d?.type === 'FunctionExpression')
        add(d, defaultExportRuntime);
    },
  });
  return regions;
}

/** Innermost region containing `line`, else the file default. */
function runtimeAtLine(line: number, regions: Region[], fileDefault: Runtime): Runtime {
  let best: Region | undefined;
  for (const r of regions) {
    if (line < r.sl || line > r.el) continue;
    if (!best || r.el - r.sl < best.el - best.sl) best = r;
  }
  return best?.runtime ?? fileDefault;
}

/**
 * Classify each sink site's runtime (parallel to `sinkSites`) by the enclosing
 * route-export function + file convention. Best-effort: unreadable/unparseable
 * files or sinks outside any known region resolve to `unknown` (compatible with
 * any source, so nothing is dropped when we can't tell).
 */
/** Parsed region info for one file, cached across advisories within a run. */
export interface FileRegions {
  fileDefault: Runtime;
  regions: Region[];
}
export type RegionCache = Map<string, FileRegions | null>;

export async function classifySinkRuntimes(
  sinkSites: { file: string; line: number }[],
  projectPath: string,
  cache?: RegionCache,
): Promise<Runtime[]> {
  const out: Runtime[] = new Array(sinkSites.length).fill('unknown');
  const byFile = new Map<string, { idx: number; line: number }[]>();
  sinkSites.forEach((s, idx) => {
    if (!s.file || s.line < 0) return;
    const abs = fromReportPath(s.file, projectPath);
    let list = byFile.get(abs);
    if (!list) byFile.set(abs, (list = []));
    list.push({ idx, line: s.line });
  });
  /** The project's framework: read at most once per call, and only when a file is not cached. */
  let framework: Promise<WebFramework | undefined> | undefined;
  for (const [abs, items] of byFile) {
    // Run-scoped cache: the same sink file is classified once per advisory, but its
    // regions never change within a run — parse+collect once and reuse.
    let fr: FileRegions | null | undefined = cache?.get(abs);
    if (fr === undefined) {
      const code = await fs.readFile(abs, 'utf8').catch(() => null);
      if (code === null) fr = null;
      else {
        const rel = path.relative(projectPath, abs).split(path.sep).join('/');
        const fd = fileDefaultRuntime(rel, code, await (framework ??= detectWebFramework(projectPath).catch(() => undefined)));
        fr = { fileDefault: fd, regions: collectRegions(code, fd) };
      }
      cache?.set(abs, fr);
    }
    if (!fr) continue;
    for (const it of items) out[it.idx] = runtimeAtLine(it.line, fr.regions, fr.fileDefault);
  }
  return out;
}
