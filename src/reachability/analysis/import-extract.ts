import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';
import type { Node } from '@babel/types';
import { blobWorkerSites, extendsWorker, superCalls } from './worker-wrappers.js';
import { BUNDLER_RUNTIME_RE, emptyFileProbe, probeByRegex, probeVisitors, type FileProbe } from './api-usage-probe.js';

/**
 * Shared import/require extraction used by every module-graph walker
 * (`entrypoints/resolve.ts` app-source closure, `analysis/load-closure.ts`
 * package load-closure, `analysis/dynamic-requires.ts` dynamic-site
 * classification). Single source of truth so the three walkers can't drift in
 * which import forms they recognize.
 *
 * Self-contained (only depends on @babel/*) so it can be imported from BOTH
 * `entrypoints/` and `analysis/` without a cycle.
 */

// @babel/traverse's CJS default is wrapped by Node's ESM interop; unwrap it.
type TraverseFn = (ast: unknown, visitors: unknown) => void;
export const traverse = ((traverseModule as unknown as { default?: unknown }).default ??
  traverseModule) as unknown as TraverseFn;

/**
 * Parse a module, trying TypeScript first then Flow. React Native's own source is
 * Flow (`@babel/parser` can't use the `flow` and `typescript` plugins together),
 * so a single TS pass hard-fails on RN core and would unbind every RN app.
 * Returns `null` when neither dialect can parse it (caller falls back / unbinds).
 */
export function parseModule(code: string): unknown | null {
  for (const dialect of ['typescript', 'flow'] as const) {
    try {
      return parse(code, { sourceType: 'unambiguous', errorRecovery: true, plugins: ['jsx', dialect] });
    } catch {
      // try the next dialect
    }
  }
  return null;
}

/** Leftmost static string of a `+` chain, or the first quasi of a template. */
export function staticPrefix(node: Node): string | undefined {
  if (node.type === 'StringLiteral') return node.value;
  if (node.type === 'TemplateLiteral')
    return node.quasis[0]?.value.cooked ?? node.quasis[0]?.value.raw;
  if (node.type === 'BinaryExpression' && node.operator === '+' && node.left.type !== 'PrivateName')
    return staticPrefix(node.left);
  return undefined;
}

/** Rightmost static string of a `+` chain, or the last quasi of a template. */
export function staticSuffix(node: Node): string | undefined {
  if (node.type === 'StringLiteral') return node.value;
  if (node.type === 'TemplateLiteral') {
    const last = node.quasis[node.quasis.length - 1];
    return last?.value.cooked ?? last?.value.raw;
  }
  if (node.type === 'BinaryExpression' && node.operator === '+') return staticSuffix(node.right);
  return undefined;
}

/**
 * A dynamic specifier whose static prefix is relative (`./x`, `../x`) can only
 * ever resolve to a LOCAL file — never an external node_modules package.
 */
export function isRelativeDynamicSpecifier(arg: Node): boolean {
  const p = staticPrefix(arg);
  return p !== undefined && (p.startsWith('./') || p.startsWith('../'));
}

export interface ExtractedImports {
  /** Static string specifiers (literal `import`/`export from`/`require`/`import()`). */
  statics: string[];
  /** A dynamic `require(expr)`/`import(expr)` that could load an EXTERNAL package. */
  hasExternalDynamic: boolean;
  /** A dynamic `require('./'+x)` — local-only, but hides which local file loads. */
  hasLocalDynamic: boolean;
  /**
   * The pattern of each relative dynamic `require`/`import()` in the file:
   * `import(\`../locales/\${code}/app.json\`)` → `{ prefix: '../locales/', suffix: '/app.json' }`.
   * What a bundler builds its context module from (every file under the prefix
   * directory that matches), which lets the load closure walk that directory
   * instead of the whole package.
   */
  localDynamicSites?: { prefix: string; suffix: string; line?: number; col?: number }[];
  /**
   * A local dynamic load with NO readable pattern (a worker started from a
   * non-literal URL, an unparsable file): `localDynamicSites` does not describe
   * every local load of the file, so nothing may be narrowed from it.
   */
  hasOpaqueLocalDynamic?: boolean;
  /**
   * One entry per site that set `hasExternalDynamic`, saying what the request
   * looks like — what a BUNDLER would build for it:
   *  - `expr`: no literal part at all (`require(x)`, `import(u)`): no bundler
   *    includes anything for it;
   *  - `pattern`: a concatenation or template with a literal `prefix` that is not
   *    relative (`'pkg/locale/' + x`, or `''` when only a tail is literal);
   *  - `amd`: `require(['a', 'b'], cb)` with literal names (also in `statics`);
   *  - `runtime`: a request only a RUN-TIME loader can serve — an AMD
   *    `require([x], cb)` whose list is not literal, `System.import(x)`: in a
   *    browser it fetches a URL, so it reaches only files the app serves;
   *  - `unreadable`: a spread, or a form this reader does not classify.
   * Absent while `hasExternalDynamic` is set (an unparsable file) means unreadable.
   */
  externalDynamic?: { kind: 'expr' | 'pattern' | 'amd' | 'runtime' | 'unreadable'; prefix?: string; suffix?: string }[];
  /**
   * Every opaque local load of this file (`hasOpaqueLocalDynamic`) is a script a
   * browser FETCHES BY URL at run time — `new Worker(x)`, `serviceWorker.
   * register(x)`, `addModule(x)`, `importScripts(x)` with no readable local
   * target. Such a load reaches only files the app serves.
   */
  runtimeLoaderOnly?: boolean;
  /** Literal URLs with a host (`https://cdn…`, `//cdn…`) handed to a run-time loader: code from outside the lockfile. */
  externalUrls?: string[];
  /** Literal script names handed to `importScripts` / SystemJS, relative to wherever the script is served: followed when a file sits there. */
  runtimeLocal?: string[];
  /**
   * Explicit bundler contexts: `require.context('./dir', …)`,
   * `import.meta.webpackContext('./dir', …)`, `import.meta.glob('./dir/*.ts')`.
   * `dir` is the literal directory (a glob's literal head); `undefined` when the
   * argument is not a literal. `filter` is the RegExp literal a webpack context
   * selects its files with (tested against `./<path inside dir>`); a filter that
   * is not a literal is simply absent — the whole directory is then assumed.
   */
  contexts?: { dir: string | undefined; filter?: { source: string; flags: string } }[];
  /**
   * Classes of this file that start a worker from a blob built out of their own
   * constructor parameter (`worker-wrappers.ts`). Their `new Worker(blobUrl)` is
   * NOT counted in `hasLocalDynamic`: the load closure decides, once it has seen
   * every use of the class, whether the package must be walked after all.
   */
  blobWorkerWrappers?: string[];
  /** The API-usage probe's findings for this file, when a probe was requested. */
  probe?: FileProbe;
  /** Relative specifiers of worker / service-worker / worklet scripts this file starts (also in `statics`). */
  workers?: string[];
  /**
   * BARE specifiers written as a worker URL — `new URL('pkg/sub', import.meta.url)`
   * (also in `statics`). A bundler resolves such a URL as a module request when no
   * file sits at that relative path; the URL standard reads it relative to the
   * file. The load closure follows both, so the pair is carried apart.
   */
  urlPackageSpecifiers?: string[];
}

// Literal import/require specifiers — the same forms across TS/Flow/JS. Used only
// as a fallback when Babel cannot parse the file at all.
const LITERAL_IMPORT_RES = [
  /(?:import|export)\b[^;{]*?\bfrom\s*['"]([^'"]+)['"]/g, // import/export … from 'x'
  /\bimport\s*['"]([^'"]+)['"]/g, // side-effect import 'x'
  /\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)/g, // import('x')
  /\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)/g, // require('x')
];
// A require(/import( whose argument is NOT one closed string literal → a dynamic load.
// A literal HEAD is not a literal: `require('./locale/' + name)` is a computed request
// (the first-character test this replaces read it as neither static nor dynamic).
const DYNAMIC_CALL_RE = /(?:\brequire|\bimport)\s*\((?!\s*(?:'[^'\n]*'|"[^"\n]*")\s*[,)]|\s*\))/;

const WORKER_CONSTRUCTORS = new Set(['Worker', 'SharedWorker']);
/** A URL that names a host: fetched from somewhere that is not this project. */
const EXTERNAL_URL_RE = /^(?:https?:)?\/\/[^/]/i;

/** `pkg`, `pkg/sub`, `@scope/pkg/sub` — a module request, not a path, a web path or a URL with a scheme. */
const BARE_PACKAGE_SPECIFIER_RE = /^(?:@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*(?:\/[^?#]*)?$/i;

/**
 * Babel-parse a module and extract its import/require edges + dynamic-load risk.
 * Skips type-only imports (`import type`, erased at runtime) and never matches
 * inside comments/strings (unlike a raw regex scan).
 *
 * On a hard parse failure it falls back to a regex scan: import/require syntax is
 * dialect-independent, so we still capture every literal edge, and DYNAMIC_CALL_RE
 * conservatively flags any non-literal require/import as an external dynamic load.
 * Sound (only ever over-approximates the load graph), so there is no separate
 * "parse failed" state — the fallback IS the answer.
 */
export function extractImports(code: string, probeNames?: Set<string>): ExtractedImports {
  const out: ExtractedImports = { statics: [], hasExternalDynamic: false, hasLocalDynamic: false };
  const probe = probeNames ? emptyFileProbe() : undefined;
  if (probe) {
    out.probe = probe;
    probe.bundlerRuntime = BUNDLER_RUNTIME_RE.test(code);
  }
  const ast = parseModule(code);
  if (ast === null) {
    for (const re of LITERAL_IMPORT_RES) {
      re.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = re.exec(code)) !== null) out.statics.push(m[1]!);
    }
    if (DYNAMIC_CALL_RE.test(code)) out.hasExternalDynamic = true;
    // Unparsable: any worker/service-worker construction is a local load we cannot read.
    if (/\bnew\s+(?:Shared)?Worker\s*\(|serviceWorker\s*\.\s*register\s*\(|\.addModule\s*\(/.test(code)) out.hasLocalDynamic = true;
    // No AST: a relative dynamic load is seen (if at all) only as "external-capable".
    out.hasOpaqueLocalDynamic = true;
    // Unparsable text: the probe falls back to a whole-word scan (over-counts, never under-counts).
    if (probe && probeNames) probeByRegex(code, probeNames, probe);
    return out;
  }
  // The probe's visitors ride on the same traversal, so the file is parsed once.
  const extra = probe && probeNames ? probeVisitors(probeNames, probe) : {};
  const importCall = extra.CallExpression;
  const probeNew = extra.NewExpression;
  /**
   * A worker / worklet / service-worker script is CODE THE APP LOADS, by URL
   * instead of by import: `new Worker(new URL('./w.js', import.meta.url))`,
   * `navigator.serviceWorker.register('/sw.js')`, `audioWorklet.addModule(x)`.
   * A relative literal is a static load edge; anything else (an absolute web
   * path, a variable) is a load of an unknown LOCAL file, so the package is
   * walked whole. Without this the closure omitted worker files and "proved" a
   * package only they import was never loaded (corpus COV-workers, 2026-12-07:
   * six lodash advisories falsely not-reachable).
   */
  const opaqueLocal = (): void => {
    out.hasLocalDynamic = true;
    out.hasOpaqueLocalDynamic = true;
    out.runtimeLoaderOnly = true; // the only opaque local loads of a PARSED file are these
  };
  const externalUrl = (arg: any): boolean => {
    const text = arg?.type === 'StringLiteral' ? arg.value : arg?.type === 'TemplateLiteral' && arg.expressions.length === 0 ? arg.quasis[0]?.value.cooked : undefined;
    if (typeof text !== 'string' || !EXTERNAL_URL_RE.test(text)) return false;
    (out.externalUrls ??= []).push(text);
    return true;
  };
  const workerScript = (arg: any): void => {
    if (!arg) return;
    externalUrl(arg);
    if (arg.type === 'NewExpression' && arg.callee?.type === 'Identifier' && arg.callee.name === 'URL') {
      const first = arg.arguments?.[0];
      const base = arg.arguments?.[1];
      const metaUrl =
        base?.type === 'MemberExpression' && base.object?.type === 'MetaProperty' && base.property?.type === 'Identifier' && base.property.name === 'url';
      if (first?.type === 'StringLiteral' && metaUrl && /^\.\.?\//.test(first.value)) {
        out.statics.push(first.value);
        (out.workers ??= []).push(first.value);
      } else if (first?.type === 'StringLiteral' && metaUrl && BARE_PACKAGE_SPECIFIER_RE.test(first.value)) {
        // `new Worker(new URL('monaco-editor/esm/…/json.worker', import.meta.url))`:
        // a literal that names WHICH script loads, so it is a load edge, not an
        // unknown local file. Walking the whole project instead pulled every config
        // and test file — and all their tooling — into the runtime closure.
        out.statics.push(first.value);
        (out.urlPackageSpecifiers ??= []).push(first.value);
      } else opaqueLocal();
      return;
    }
    if (arg.type === 'StringLiteral' && /^\.\.?\//.test(arg.value)) {
      out.statics.push(arg.value);
      (out.workers ??= []).push(arg.value);
      return;
    }
    opaqueLocal();
  };
  /**
   * `new X(new URL('<literal>', import.meta.url))` for ANY constructor: the form a
   * bundler compiles into an emitted script, whatever wraps the worker
   * (`new CorsWorker(new URL('./x.worker', import.meta.url))`, a pool, a factory
   * class). The literal is a load edge. Unlike a real `Worker`, a non-literal
   * argument here says nothing — most constructors take no script — so it adds no
   * edge and triggers no walk.
   */
  const urlArgument = (arg: any): void => {
    if (arg?.type !== 'NewExpression' || arg.callee?.type !== 'Identifier' || arg.callee.name !== 'URL') return;
    const first = arg.arguments?.[0];
    const base = arg.arguments?.[1];
    const metaUrl =
      base?.type === 'MemberExpression' && base.object?.type === 'MetaProperty' && base.property?.type === 'Identifier' && base.property.name === 'url';
    if (first?.type !== 'StringLiteral' || !metaUrl) return;
    if (/^\.\.?\//.test(first.value)) {
      out.statics.push(first.value);
      (out.workers ??= []).push(first.value);
    } else if (BARE_PACKAGE_SPECIFIER_RE.test(first.value)) {
      out.statics.push(first.value);
      (out.urlPackageSpecifiers ??= []).push(first.value);
    }
  };
  /** One `require`/`import()` argument: a literal, a choice between requests, or a dynamic request. */
  const request = (arg: any, isRequire: boolean, depth = 0, at?: { line: number; column: number }): void => {
    while (arg?.type === 'TSAsExpression' || arg?.type === 'TSNonNullExpression' || arg?.type === 'ParenthesizedExpression') arg = arg.expression;
    if (arg?.type === 'StringLiteral') return void out.statics.push(arg.value);
    // `require(\`path\`)`: a template with nothing to interpolate is a literal.
    if (arg?.type === 'TemplateLiteral' && arg.expressions.length === 0) return void out.statics.push(arg.quasis[0]?.value.cooked ?? '');
    // `require(cond ? 'a' : 'b')`, `require(x || 'fallback')`: each branch is a request of its own.
    if (depth < 4 && arg?.type === 'ConditionalExpression') {
      request(arg.consequent, isRequire, depth + 1, at);
      request(arg.alternate, isRequire, depth + 1, at);
      return;
    }
    if (depth < 4 && arg?.type === 'LogicalExpression') {
      request(arg.left, isRequire, depth + 1, at);
      request(arg.right, isRequire, depth + 1, at);
      return;
    }
    if (isRelativeDynamicSpecifier(arg as Node)) {
      out.hasLocalDynamic = true;
      // `line`/`col`: where the `require(...)`/`import(...)` call starts (Babel coordinates) — the key the call graph's resolution map uses.
      (out.localDynamicSites ??= []).push({ prefix: staticPrefix(arg as Node) ?? '', suffix: staticSuffix(arg as Node) ?? '', ...(at ? { line: at.line, col: at.column } : {}) });
      return;
    }
    out.hasExternalDynamic = true;
    const sites = (out.externalDynamic ??= []);
    // AMD: `require(['vs/editor/editor.main'], cb)`. A bundler resolves the literal
    // names at build time; under Node's own `require` the call throws.
    if (isRequire && arg?.type === 'ArrayExpression') {
      const literal = arg.elements.every((e: any) => e?.type === 'StringLiteral');
      if (literal) for (const e of arg.elements) out.statics.push(e.value);
      // A list that is not literal is resolved by the AMD loader when it runs. A spread stays unreadable.
      const spread = arg.elements.some((e: any) => !e || e.type === 'SpreadElement');
      return void sites.push({ kind: literal ? 'amd' : spread ? 'unreadable' : 'runtime' });
    }
    const concat = arg?.type === 'TemplateLiteral' || (arg?.type === 'BinaryExpression' && arg.operator === '+');
    if (!concat) return void sites.push({ kind: 'expr' });
    const prefix = staticPrefix(arg as Node);
    const suffix = staticSuffix(arg as Node);
    // `a + b` with no literal on either end reads like `require(x)`... but a literal
    // in the middle is still a pattern; only a concatenation with no literal at all is `expr`.
    let literal = false;
    const scan = (e: any): void => {
      if (e?.type === 'StringLiteral' && e.value !== '') literal = true;
      else if (e?.type === 'TemplateLiteral') literal ||= e.quasis.some((q: any) => (q.value.cooked ?? q.value.raw) !== '');
      else if (e?.type === 'BinaryExpression' && e.operator === '+') {
        scan(e.left);
        scan(e.right);
      }
    };
    scan(arg);
    if (!literal) return void sites.push({ kind: 'expr' });
    sites.push({ kind: 'pattern', prefix: prefix ?? '', suffix: suffix ?? '' });
  };
  /** The literal head of a context directory or glob: `./locales/*.json` → `./locales/`. */
  const contextDir = (arg: any): string | undefined => {
    const one = (a: any): string | undefined => {
      const text = a?.type === 'StringLiteral' ? a.value : a?.type === 'TemplateLiteral' && a.expressions.length === 0 ? a.quasis[0]?.value.cooked : undefined;
      if (typeof text !== 'string') return undefined;
      const glob = text.search(/[*?{[!(]/);
      return glob < 0 ? text : text.slice(0, text.lastIndexOf('/', glob) + 1);
    };
    return one(arg);
  };
  const context = (args: any[]): void => {
    const first = args[0];
    const list = first?.type === 'ArrayExpression' ? first.elements : [first];
    const re = first?.type !== 'ArrayExpression' && args[2]?.type === 'RegExpLiteral' ? args[2] : undefined;
    for (const a of list)
      (out.contexts ??= []).push({ dir: contextDir(a), ...(re ? { filter: { source: re.pattern, flags: re.flags } } : {}) });
  };
  // Visited before the `new Worker(...)` inside it (the traversal is pre-order).
  const wrapperSites = new WeakSet<object>();
  const classVisitor = (extra as Record<string, unknown>).ClassDeclaration;
  // `class X extends Worker { constructor(u) { super(u) } }`: the `super` call starts a worker.
  const workerSuperCalls = new WeakSet<object>();
  const wrapperClass = (p: { node: Node }): void => {
    if (extendsWorker(p.node)) for (const s of superCalls(p.node)) workerSuperCalls.add(s);
    const sites = blobWorkerSites(p.node);
    if (!sites) return;
    for (const s of sites) wrapperSites.add(s);
    (out.blobWorkerWrappers ??= []).push((p.node as any).id.name);
  };
  traverse(ast, {
    ...extra,
    ClassDeclaration(p: { node: Node }) {
      (classVisitor as ((q: { node: Node }) => void) | undefined)?.(p);
      wrapperClass(p);
    },
    NewExpression(p: { node: Node }) {
      probeNew?.(p);
      const n = p.node as any;
      if (wrapperSites.has(n)) return; // decided by the load closure, from the wrapper's call sites
      if (n.callee?.type === 'Identifier' && WORKER_CONSTRUCTORS.has(n.callee.name)) workerScript(n.arguments?.[0]);
      else urlArgument(n.arguments?.[0]);
    },
    ImportDeclaration(p: { node: Node }) {
      const n = p.node as Extract<Node, { type: 'ImportDeclaration' }>;
      if (n.importKind === 'type' || n.importKind === 'typeof') return; // erased at runtime
      out.statics.push(n.source.value);
    },
    ExportAllDeclaration(p: { node: Node }) {
      const n = p.node as Extract<Node, { type: 'ExportAllDeclaration' }>;
      if (n.exportKind === 'type') return;
      out.statics.push(n.source.value);
    },
    ExportNamedDeclaration(p: { node: Node }) {
      const n = p.node as Extract<Node, { type: 'ExportNamedDeclaration' }>;
      if (n.exportKind === 'type') return;
      if (n.source) out.statics.push(n.source.value);
    },
    // TypeScript `import x = require('y')` loads `y` at runtime; it is neither an
    // ImportDeclaration nor a `require` CallExpression, so it needs its own case.
    TSImportEqualsDeclaration(p: { node: Node }) {
      const n = p.node as any;
      if (n.importKind === 'type') return;
      if (n.moduleReference?.type === 'TSExternalModuleReference') out.statics.push(n.moduleReference.expression.value);
    },
    CallExpression(p: { node: Node; parent?: Node }) {
      importCall?.(p);
      const n = p.node as Extract<Node, { type: 'CallExpression' }>;
      const callee = n.callee;
      if (workerSuperCalls.has(n) && !wrapperSites.has(n)) workerScript(n.arguments[0]);
      // `navigator.serviceWorker.register(url)` / `<worklet>.addModule(url)`.
      if (callee.type === 'MemberExpression' && !callee.computed && callee.property.type === 'Identifier') {
        const m = callee.property.name;
        const obj: any = callee.object;
        const onServiceWorker = obj?.type === 'MemberExpression' && obj.property?.type === 'Identifier' && obj.property.name === 'serviceWorker';
        const onWorklet = obj?.type === 'MemberExpression' && obj.property?.type === 'Identifier' && /worklet$/i.test(obj.property.name);
        if ((m === 'register' && onServiceWorker) || (m === 'addModule' && onWorklet)) workerScript(n.arguments[0]);
      }
      // `importScripts(a, b)` / `self.importScripts(a)`: a worker fetches each script by URL.
      const calleeName =
        callee.type === 'Identifier' ? callee.name : callee.type === 'MemberExpression' && !callee.computed && callee.property.type === 'Identifier' ? callee.property.name : undefined;
      if (calleeName === 'importScripts') {
        for (const a of n.arguments as any[]) {
          if (externalUrl(a)) continue;
          if (a.type === 'StringLiteral') (out.runtimeLocal ??= []).push(a.value);
          else opaqueLocal();
        }
      }
      // `System.import(x)` / `SystemJS.import(x)`: the SystemJS loader resolves the name when it runs.
      if (
        callee.type === 'MemberExpression' && !callee.computed && callee.property.type === 'Identifier' && callee.property.name === 'import' &&
        callee.object.type === 'Identifier' && (callee.object.name === 'System' || callee.object.name === 'SystemJS')
      ) {
        const a: any = n.arguments[0];
        if (a && !externalUrl(a)) {
          if (a.type === 'StringLiteral' && BARE_PACKAGE_SPECIFIER_RE.test(a.value)) out.statics.push(a.value);
          else if (a.type === 'StringLiteral') (out.runtimeLocal ??= []).push(a.value);
          else {
            out.hasExternalDynamic = true;
            (out.externalDynamic ??= []).push({ kind: 'runtime' });
          }
        }
      }
      // `require.context(dir, …)`, `import.meta.webpackContext(dir, …)`, `import.meta.glob(pattern)`.
      if (callee.type === 'MemberExpression' && !callee.computed && callee.property.type === 'Identifier') {
        const obj: any = callee.object;
        const onRequire = obj?.type === 'Identifier' && obj.name === 'require';
        const onMeta = obj?.type === 'MetaProperty';
        const m = callee.property.name;
        if ((onRequire && m === 'context') || (onMeta && (m === 'webpackContext' || m === 'glob' || m === 'globEager'))) context(n.arguments);
      }
      const isRequire = callee.type === 'Identifier' && callee.name === 'require';
      const isImport = callee.type === 'Import';
      if (!isRequire && !isImport) return;
      const arg = n.arguments[0];
      if (!arg) return;
      if (arg.type === 'SpreadElement') {
        out.hasExternalDynamic = true; // require(...args) — opaque
        (out.externalDynamic ??= []).push({ kind: 'unreadable' });
        return;
      }
      request(arg as Node, isRequire, 0, n.loc?.start);
    },
  });
  return out;
}
