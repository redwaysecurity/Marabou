import { promises as fs } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { parseModule, traverse } from '../analysis/import-extract.js';
import { isLiteralModuleUrl } from '../analysis/worker-wrappers.js';
import type { FrameworkEdge, SourceSpan } from './invocations.js';
import { WEB_WORKER_INVOCATIONS } from './registry.js';

/**
 * Call edges for web workers (control flow; the data that crosses `postMessage`
 * is a taint source of its own, `worker message event`).
 *
 * A worker's code is reached by two steps no JavaScript call expresses:
 *
 *  1. START — `new Worker(new URL('./w.js', import.meta.url))` makes the browser
 *     run `w.js` from its top level. The edge goes from the function holding the
 *     construction to the worker file's module scope. The same holds for a
 *     blob-URL WRAPPER class (`new CorsWorker(new URL('./w.js', import.meta.url))`)
 *     — but only for a class the load closure accepted, i.e. one whose every use
 *     in the files it reached passes such a literal URL (`worker-wrappers.ts`).
 *     A wrapper that fails that check gets no edge: which script its blob pulls
 *     in is then unknown, and the worker file stays a root with no caller.
 *  2. MESSAGE — `self.onmessage = fn` at the top of a started script: the browser
 *     calls `fn` for each message. The edge goes from the module scope to `fn`.
 *     (`self.addEventListener('message', fn)` is a call Jelly models itself.)
 *
 * Both only ADD edges. An endpoint that does not resolve yields no edge.
 */
const START = WEB_WORKER_INVOCATIONS.find((m) => m.trigger.kind === 'worker-start')!;
const MESSAGE = WEB_WORKER_INVOCATIONS.find((m) => m.trigger.kind === 'worker-message-handler')!;
const EXTS = ['', '.js', '.mjs', '.ts', '.tsx', '.jsx', '.cjs', '.mts', '.cts'];
const WORKER_CONSTRUCTORS = new Set(['Worker', 'SharedWorker']);

export interface WorkerWrapper {
  file: string;
  name: string;
  /** importer file → the specifiers it imports the wrapper's module by. */
  importers: Record<string, string[]>;
}

function span(node: any, file: string): SourceSpan | undefined {
  const loc = node?.loc;
  if (!loc?.start || !loc?.end) return undefined;
  return { file, startLine: loc.start.line, startCol: loc.start.column + 1, endLine: loc.end.line, endCol: loc.end.column + 1 };
}

async function exists(f: string): Promise<boolean> {
  return fs.stat(f).then((s) => s.isFile(), () => false);
}

/** The file a worker URL literal names, relative to the importing file or as a package request. */
async function resolveWorkerUrl(spec: string, fromFile: string): Promise<string | undefined> {
  if (/^\.\.?\//.test(spec)) {
    const base = path.resolve(path.dirname(fromFile), spec);
    for (const e of EXTS) if (await exists(base + e)) return fs.realpath(base + e);
    return undefined;
  }
  // The URL standard reads it relative to the file; a bundler, as a module request.
  const beside = path.resolve(path.dirname(fromFile), spec);
  for (const e of EXTS) if (await exists(beside + e)) return fs.realpath(beside + e);
  try {
    return await fs.realpath(createRequire(fromFile).resolve(spec));
  } catch {
    // An `exports` map without the subpath: the file under the package directory, if it is there.
    for (let dir = path.dirname(fromFile); ; dir = path.dirname(dir)) {
      const base = path.join(dir, 'node_modules', spec);
      for (const e of EXTS) if (await exists(base + e)) return fs.realpath(base + e);
      if (dir === path.dirname(dir)) return undefined;
    }
  }
}

/** The innermost function containing `p`, or the program. */
function enclosing(p: any): any {
  for (let q = p.parentPath; q; q = q.parentPath) {
    const t = q.node?.type;
    if (t === 'FunctionDeclaration' || t === 'FunctionExpression' || t === 'ArrowFunctionExpression' || t === 'ClassMethod' || t === 'ObjectMethod' || t === 'Program')
      return q.node;
  }
  return undefined;
}

const isFn = (n: any): boolean => n?.type === 'FunctionExpression' || n?.type === 'ArrowFunctionExpression' || n?.type === 'FunctionDeclaration';

/**
 * @param files           the files handed to the call graph
 * @param startedScripts  files known to be started as scripts on their own (worker URLs, copied and served files)
 * @param wrappers        blob-URL worker wrapper classes the load closure accepted
 */
export async function scanWorkerEdges(files: string[], startedScripts: Iterable<string> = [], wrappers: WorkerWrapper[] = []): Promise<FrameworkEdge[]> {
  const edges: FrameworkEdge[] = [];
  const asts = new Map<string, any>();
  const parse = async (file: string): Promise<any> => {
    if (asts.has(file)) return asts.get(file);
    const code = await fs.readFile(file, 'utf8').catch(() => null);
    const ast = code === null || !/Worker|onmessage/.test(code) ? null : parseModule(code);
    asts.set(file, ast);
    return ast;
  };
  const inScan = new Set(files);
  const workers = new Set<string>([...startedScripts].filter((f) => inScan.has(f)));
  const starts: { caller: SourceSpan; site: SourceSpan | undefined; target: string }[] = [];

  for (const file of files) {
    const ast = await parse(file);
    if (!ast) continue;
    // Local names bound to an accepted wrapper class in this file.
    const wrapperNames = new Set<string>();
    for (const w of wrappers) {
      if (w.file === file) wrapperNames.add(w.name);
      const specs = new Set(w.importers[file] ?? []);
      if (specs.size === 0) continue;
      for (const n of ast.program?.body ?? []) {
        if (n.type !== 'ImportDeclaration' || n.importKind === 'type' || !specs.has(n.source.value)) continue;
        for (const s of n.specifiers) {
          if (s.type !== 'ImportSpecifier' || s.importKind === 'type') continue;
          const imported = s.imported.type === 'Identifier' ? s.imported.name : s.imported.value;
          if (imported === w.name) wrapperNames.add(s.local.name);
        }
      }
    }
    const pending: { node: any; fn: any; spec: string }[] = [];
    try {
      traverse(ast, {
        NewExpression(p: any) {
          const n = p.node;
          if (n.callee?.type !== 'Identifier') return;
          const direct = WORKER_CONSTRUCTORS.has(n.callee.name) && !p.scope?.hasBinding?.(n.callee.name);
          if (!direct && !wrapperNames.has(n.callee.name)) return;
          const arg = n.arguments?.[0];
          if (!isLiteralModuleUrl(arg)) return;
          pending.push({ node: n, fn: enclosing(p), spec: arg.arguments[0].value });
        },
      });
    } catch {
      continue;
    }
    for (const s of pending) {
      const target = await resolveWorkerUrl(s.spec, file);
      const caller = span(s.fn, file);
      if (!target || !caller || !inScan.has(target) || target === file) continue;
      workers.add(target);
      starts.push({ caller, site: span(s.node, file), target });
    }
  }

  for (const s of starts) {
    const ast = await parse(s.target);
    const callee = span(ast?.program, s.target) ?? { file: s.target, startLine: 1, startCol: 1, endLine: 1, endCol: 1 };
    edges.push({ caller: s.caller, callee, model: START, ...(s.site ? { site: s.site } : {}) });
  }

  for (const file of workers) {
    const ast = await parse(file);
    const program = ast?.program;
    if (!program) continue;
    const decls = new Map<string, any>();
    for (const n of program.body) {
      if (n.type === 'FunctionDeclaration' && n.id) decls.set(n.id.name, n);
      if (n.type === 'VariableDeclaration') for (const d of n.declarations) if (d.id?.type === 'Identifier' && isFn(d.init)) decls.set(d.id.name, d.init);
    }
    for (const stmt of program.body) {
      const e = stmt.type === 'ExpressionStatement' ? stmt.expression : undefined;
      if (e?.type !== 'AssignmentExpression' || e.operator !== '=') continue;
      const l = e.left;
      const onGlobal =
        (l.type === 'Identifier' && l.name === 'onmessage') ||
        (l.type === 'MemberExpression' && !l.computed && l.property?.type === 'Identifier' && l.property.name === 'onmessage' &&
          l.object?.type === 'Identifier' && ['self', 'globalThis'].includes(l.object.name));
      if (!onGlobal) continue;
      const handler = isFn(e.right) ? e.right : e.right?.type === 'Identifier' ? decls.get(e.right.name) : undefined;
      const caller = span(program, file);
      const callee = span(handler, file);
      const site = span(e, file);
      if (handler && caller && callee) edges.push({ caller, callee, model: MESSAGE, ...(site ? { site } : {}) });
    }
  }
  return edges;
}
