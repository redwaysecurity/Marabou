import { isBuiltin } from 'node:module';
import { parseModule, traverse } from './import-extract.js';

/**
 * What the exposure detectors read from a file's AST instead of its text
 * (text-detection audit, 2026-12-15). A text match can prove a construct
 * PRESENT; it cannot prove one absent — a directive followed by a comment, an
 * alias import that carries the call, a handler written as an arrow were each
 * read as "not there", and the detector answered `not-exposed`. Every reader
 * here has three answers: found, not found in a file that was read whole, and
 * "this file does not decide it" (it does not parse, or the value comes from a
 * module this reader does not follow), which the detector reports as `unknown`.
 */
export interface ModuleImport {
  spec: string;
  line: number;
  /** Local names bound to the module (empty for a side-effect import or a re-export). */
  locals: string[];
  reexport: boolean;
}
export interface FileAst {
  parsed: boolean;
  ast: any;
  directives: { value: string; line: number }[];
  /** Runtime imports: `import`, `export … from`, `require('x')`, `import('x')`. Type-only imports are erased and not listed. */
  imports: ModuleImport[];
  /** The line of a `require(x)` / `import(x)` whose request is not a literal. */
  dynamicLoad?: number;
}

const cache = new WeakMap<object, FileAst>();
const lineOf = (n: any): number => n?.loc?.start?.line ?? 0;

function patternNames(id: any, out: string[] = []): string[] {
  if (id?.type === 'Identifier') out.push(id.name);
  else if (id?.type === 'ObjectPattern') for (const p of id.properties) patternNames(p.type === 'RestElement' ? p.argument : p.value, out);
  else if (id?.type === 'ArrayPattern') for (const e of id.elements) patternNames(e, out);
  else if (id?.type === 'AssignmentPattern') patternNames(id.left, out);
  return out;
}

export function unwrap(n: any): any {
  let x = n;
  while (x && (x.type === 'AwaitExpression' || x.type === 'ParenthesizedExpression' || x.type === 'TSAsExpression' || x.type === 'TSSatisfiesExpression' || x.type === 'TSNonNullExpression' || x.type === 'TypeCastExpression'))
    x = x.type === 'AwaitExpression' ? x.argument : x.expression;
  return x;
}

/** Parse a source file once (keyed by the file object) and index its directives and imports. */
export function astOf(file: { text: string }): FileAst {
  const hit = cache.get(file);
  if (hit) return hit;
  const out: FileAst = { parsed: false, ast: null, directives: [], imports: [] };
  cache.set(file, out);
  const ast = parseModule(file.text);
  if (ast === null) return out;
  out.parsed = true;
  out.ast = ast;
  traverse(ast, {
    DirectiveLiteral(p: any) {
      out.directives.push({ value: p.node.value, line: lineOf(p.node) });
    },
    ImportDeclaration(p: any) {
      const n = p.node;
      if (n.importKind === 'type' || n.importKind === 'typeof') return;
      const runtime = n.specifiers.filter((s: any) => s.importKind !== 'type' && s.importKind !== 'typeof');
      if (n.specifiers.length > 0 && runtime.length === 0) return;
      out.imports.push({ spec: n.source.value, line: lineOf(n), locals: runtime.map((s: any) => s.local.name), reexport: false });
    },
    ExportNamedDeclaration(p: any) {
      if (p.node.source && p.node.exportKind !== 'type') out.imports.push({ spec: p.node.source.value, line: lineOf(p.node), locals: [], reexport: true });
    },
    ExportAllDeclaration(p: any) {
      if (p.node.exportKind !== 'type') out.imports.push({ spec: p.node.source.value, line: lineOf(p.node), locals: [], reexport: true });
    },
    TSImportEqualsDeclaration(p: any) {
      const ref = p.node.moduleReference;
      if (p.node.importKind === 'type' || ref?.type !== 'TSExternalModuleReference') return;
      out.imports.push({ spec: ref.expression.value, line: lineOf(p.node), locals: [p.node.id.name], reexport: false });
    },
    CallExpression(p: any) {
      const n = p.node;
      const load = (n.callee?.type === 'Identifier' && n.callee.name === 'require') || n.callee?.type === 'Import';
      if (!load) return;
      const arg = n.arguments[0];
      const spec = arg?.type === 'StringLiteral' ? arg.value : arg?.type === 'TemplateLiteral' && arg.expressions.length === 0 ? arg.quasis[0]?.value.cooked : undefined;
      if (typeof spec !== 'string') {
        out.dynamicLoad ??= lineOf(n);
        return;
      }
      // `const x = require('y')`, `const { a } = await import('y')`, `const x = require('y').default`.
      let up = p.parentPath;
      while (up && (up.node.type === 'AwaitExpression' || up.node.type === 'MemberExpression' || up.node.type === 'ParenthesizedExpression')) up = up.parentPath;
      const locals = up?.node.type === 'VariableDeclarator' ? patternNames(up.node.id) : [];
      out.imports.push({ spec, line: lineOf(n), locals, reexport: false });
    },
  });
  return out;
}

/** Modules whose code cannot make the call a detector looks for: Next itself (read in the file), React, markers, builtins, assets. */
const INERT_MODULE_RE = /^(?:next|react|react-dom|server-only|client-only)(?:\/|$)/;
const ASSET_RE = /\.(?:css|scss|sass|less|styl|json|svg|png|jpe?g|gif|webp|avif|ico|bmp|woff2?|ttf|otf|eot|mp[34]|webm|txt)(?:\?.*)?$/i;
export const couldCarry = (spec: string): boolean => !(INERT_MODULE_RE.test(spec) || ASSET_RE.test(spec) || isBuiltin(spec));
/** A request for a file of the project (relative, or one of the usual alias prefixes), as opposed to a package. */
export const isLocalSpecifier = (spec: string): boolean => /^(?:\.{1,2}(?:\/|$)|\/|[@~#]\/|~)/.test(spec);

/** The first import of a file through which a call this reader looks for could be made elsewhere. */
export function carrier(a: FileAst, only: (spec: string) => boolean = () => true): { line: number; note: string } | undefined {
  const imp = a.imports.find((i) => couldCarry(i.spec) && only(i.spec));
  if (imp) return { line: imp.line, note: `'${imp.spec}'` };
  if (a.dynamicLoad !== undefined) return { line: a.dynamicLoad, note: 'a module loaded by a computed name' };
  return undefined;
}

const propName = (m: any): string | undefined =>
  m?.type !== 'MemberExpression' && m?.type !== 'OptionalMemberExpression' ? undefined : m.computed ? (m.property?.type === 'StringLiteral' ? m.property.value : undefined) : m.property?.name;
const isCall = (n: any): boolean => n?.type === 'CallExpression' || n?.type === 'OptionalCallExpression';

/** A redirect issued in this file: a call of `redirect` / `x.redirect` / `permanentRedirect`, or a `Location` header. */
export function redirectSite(a: FileAst): { line: number; note: string } | undefined {
  let hit: { line: number; note: string } | undefined;
  const call = (p: any): void => {
    const c = p.node.callee;
    const name = c?.type === 'Identifier' ? c.name : propName(c);
    if (name === 'redirect' || name === 'permanentRedirect') hit ??= { line: lineOf(p.node), note: 'the middleware returns a redirect' };
  };
  traverse(a.ast, {
    CallExpression: call,
    OptionalCallExpression: call,
    StringLiteral(p: any) {
      if (p.node.value.toLowerCase() === 'location') hit ??= { line: lineOf(p.node), note: 'the middleware sets a Location header' };
    },
    ObjectProperty(p: any) {
      if (!p.node.computed && p.node.key?.type === 'Identifier' && p.node.key.name.toLowerCase() === 'location') hit ??= { line: lineOf(p.node), note: 'the middleware sets a Location header' };
    },
  });
  return hit;
}

const COOKIE_READS = new Set(['get', 'getAll', 'has', 'toString', 'size']);
const COOKIE_WRITES = new Set(['set', 'delete']);

/**
 * How a file uses a cookie store (`x.cookies`, `cookies()` of next/headers):
 * `write` — `.set()` / `.delete()` on it; `escapes` — the store is bound to a
 * name, destructured or passed on, so a write through that name is not seen.
 */
export function cookieUse(a: FileAst): { write?: number; escapes?: number } {
  const out: { write?: number; escapes?: number } = {};
  const store = (p: any): void => {
    // Climb the wrappers (`(await cookies())`) to the expression the store is used in.
    let cur = p;
    while (cur.parentPath && ['AwaitExpression', 'ParenthesizedExpression', 'TSAsExpression', 'TSNonNullExpression'].includes(cur.parentPath.node.type)) cur = cur.parentPath;
    const parent = cur.parentPath?.node;
    const name = parent && (parent.type === 'MemberExpression' || parent.type === 'OptionalMemberExpression') && parent.object === cur.node ? propName(parent) : undefined;
    if (name !== undefined && COOKIE_WRITES.has(name)) out.write ??= lineOf(p.node);
    else if (name === undefined || !COOKIE_READS.has(name)) out.escapes ??= lineOf(p.node);
  };
  const member = (p: any): void => {
    if (propName(p.node) === 'cookies') store(p);
  };
  const call = (p: any): void => {
    if (p.node.callee?.type === 'Identifier' && p.node.callee.name === 'cookies') store(p);
  };
  traverse(a.ast, {
    MemberExpression: member,
    OptionalMemberExpression: member,
    CallExpression: call,
    OptionalCallExpression: call,
    ObjectPattern(p: any) {
      for (const q of p.node.properties) if (q.type === 'ObjectProperty' && !q.computed && q.key?.name === 'cookies') out.escapes ??= lineOf(q);
    },
  });
  return out;
}

/**
 * Does a route handler return a fetched response unchanged?
 *  - `exposed`: a function returns `fetch(…)` (awaited or not, through
 *    `.then/.catch/.finally`), or a variable bound to one — as a `return` or as
 *    an arrow's expression body, in either branch of a conditional;
 *  - `unknown`: what the handler returns comes from a module this reader does
 *    not follow (a re-exported handler, a handler built by an imported function,
 *    `return imported(req)`), the fetched response is handed whole to something
 *    else, or `fetch` itself is passed around.
 */
export function forwardedFetch(a: FileAst): { exposed?: number; unknown?: { line: number; note: string } } {
  const out: { exposed?: number; unknown?: { line: number; note: string } } = {};
  const unknown = (n: any, note: string): void => void (out.unknown ??= { line: lineOf(n), note });
  const importOf = new Map<string, string>();
  for (const i of a.imports) {
    if (i.reexport && couldCarry(i.spec)) out.unknown ??= { line: i.line, note: `the handler is re-exported from '${i.spec}'` };
    if (couldCarry(i.spec)) for (const l of i.locals) importOf.set(l, i.spec);
  }
  if (a.dynamicLoad !== undefined) out.unknown ??= { line: a.dynamicLoad, note: 'the file loads a module by a computed name' };
  const rootOf = (n: any): string | undefined => {
    let x = unwrap(n);
    for (;;) {
      if (isCall(x) || x?.type === 'NewExpression') x = unwrap(x.callee);
      else if (x?.type === 'MemberExpression' || x?.type === 'OptionalMemberExpression') x = unwrap(x.object);
      else break;
    }
    return x?.type === 'Identifier' ? x.name : undefined;
  };
  const isFetchResult = (n: any): boolean => {
    const x = unwrap(n);
    if (!isCall(x)) return false;
    const c = unwrap(x.callee);
    if (c?.type === 'Identifier') return c.name === 'fetch';
    const name = propName(c);
    if (name === 'fetch') return c.object?.type === 'Identifier' && ['globalThis', 'window', 'self', 'global'].includes(c.object.name);
    return (name === 'then' || name === 'catch' || name === 'finally') && isFetchResult(c.object);
  };
  const fetchVars = new Set<string>();
  const topLevel = new Map<string, any>();
  traverse(a.ast, {
    VariableDeclarator(p: any) {
      if (p.node.id?.type === 'Identifier' && isFetchResult(p.node.init)) fetchVars.add(p.node.id.name);
      if (p.parentPath?.parentPath?.node.type === 'Program' || p.parentPath?.parentPath?.node.type === 'ExportNamedDeclaration') for (const name of patternNames(p.node.id)) topLevel.set(name, p.node.init);
    },
    AssignmentExpression(p: any) {
      if (p.node.left?.type === 'Identifier' && isFetchResult(p.node.right)) fetchVars.add(p.node.left.name);
    },
  });
  /** A value that comes from a module this reader does not follow. */
  const imported = (n: any): string | undefined => {
    const r = rootOf(n);
    return r !== undefined ? importOf.get(r) : undefined;
  };
  const returned = (e: any): void => {
    const x = unwrap(e);
    if (!x) return;
    if (x.type === 'ConditionalExpression') return void (returned(x.consequent), returned(x.alternate));
    if (x.type === 'LogicalExpression') return void (returned(x.left), returned(x.right));
    if (x.type === 'SequenceExpression') return returned(x.expressions[x.expressions.length - 1]);
    if (isFetchResult(x) || (x.type === 'Identifier' && fetchVars.has(x.name))) return void (out.exposed ??= lineOf(x));
    const from = imported(x);
    if (from !== undefined) unknown(x, `a handler returns a value that comes from '${from}'`);
  };
  /** A callback handed to a method (`.map(…)`, `.then(…)`): what it returns is not the handler's response. */
  const isMethodCallback = (p: any): boolean => {
    const parent = p.parentPath?.node;
    return isCall(parent) && parent.arguments.includes(p.node) && (parent.callee?.type === 'MemberExpression' || parent.callee?.type === 'OptionalMemberExpression');
  };
  const exportedValue = (n: any, at: any): void => {
    const from = imported(n);
    if (from !== undefined) unknown(at, `the handler is built by '${from}'`);
  };
  traverse(a.ast, {
    ReturnStatement(p: any) {
      const fn = p.getFunctionParent();
      if (fn && isMethodCallback(fn)) return;
      returned(p.node.argument);
    },
    ArrowFunctionExpression(p: any) {
      if (p.node.body?.type !== 'BlockStatement' && !isMethodCallback(p)) returned(p.node.body);
    },
    ExportNamedDeclaration(p: any) {
      const d = p.node.declaration;
      if (d?.type === 'VariableDeclaration') for (const decl of d.declarations) exportedValue(decl.init, decl);
      for (const s of p.node.specifiers ?? []) {
        if (p.node.source || s.type !== 'ExportSpecifier') continue;
        const local = s.local?.name;
        if (importOf.has(local)) unknown(s, `the handler is '${local}' from '${importOf.get(local)}'`);
        else if (topLevel.has(local)) exportedValue(topLevel.get(local), s);
      }
    },
    Identifier(p: any) {
      const name = p.node.name;
      if (!p.isReferencedIdentifier() || (name !== 'fetch' && !fetchVars.has(name))) return;
      let cur = p;
      while (cur.parentPath && ['AwaitExpression', 'ParenthesizedExpression', 'TSAsExpression', 'TSNonNullExpression'].includes(cur.parentPath.node.type)) cur = cur.parentPath;
      const parent = cur.parentPath?.node;
      if (!parent) return;
      if (name === 'fetch') {
        if (!(isCall(parent) && parent.callee === cur.node)) unknown(p.node, '`fetch` is passed around as a value');
        return;
      }
      const t = parent.type;
      const readOnly =
        ((t === 'MemberExpression' || t === 'OptionalMemberExpression') && parent.object === cur.node) ||
        t === 'ReturnStatement' || t === 'ExpressionStatement' || t === 'UnaryExpression' || t === 'BinaryExpression' ||
        (t === 'ArrowFunctionExpression' && parent.body === cur.node) ||
        // A test, or a branch whose value `returned` follows when the expression is returned.
        t === 'IfStatement' || t === 'ConditionalExpression' || t === 'LogicalExpression';
      if (!readOnly) unknown(p.node, `the fetched response (${name}) is handed to other code whole`);
    },
  });
  return out;
}
