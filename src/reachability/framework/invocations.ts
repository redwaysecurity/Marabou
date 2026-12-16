/**
 * FRAMEWORK INVOCATION SCANNER — turns registry entries into concrete call edges.
 *
 * Reads the declarative models in `registry.ts` and locates, in the app's own
 * source, every place where a framework is handed a callback. Emits
 * `(callerLoc → calleeLoc)` pairs which `CallGraphModel` resolves to Jelly
 * function indices and adds to the call graph as SYNTHETIC edges.
 *
 * SCOPE — deliberately narrow, and everything it cannot prove it simply drops:
 *  - a handler must resolve to a function DEFINITION in the same file (an inline
 *    arrow/function, or a local `function h(){}` / `const h = () => {}` /
 *    `this.h = () => {}` binding referenced by name);
 *  - a root component must resolve through the file's own imports to a function
 *    in the imported module.
 * A handler that arrives from a prop, an array, or a cross-file re-export is NOT
 * guessed at. Dropping an edge is safe (the finding stays `used-in-app`, which is
 * already in the confirmed cut); inventing one is not.
 *
 * This scan is intentionally SEPARATE from `taint/sources.ts`, which does a
 * similar traversal for a different purpose (which payloads are user input) and
 * runs in the second pass, AFTER verdicts are decided. The call graph needs its
 * answers before that, and the two consume different halves of the framework
 * contract. They share the registry idea, not the code path.
 */
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { parse } from '@babel/parser';
import { logger } from '../../util/logger.js';
import { canonicalPath, canonicalPaths } from '../../util/paths.js';
import { nextRootFileKind } from '../entrypoints/next-root-files.js';
import {
  loadAliasConfig,
  resolveAlias,
  resolveBareSpecifier,
  resolveRelative,
  type AliasConfig,
} from '../entrypoints/resolve.js';
import {
  CALL_INVOCATION_METHODS,
  ENTRY_DEFAULT_EXPORT_INVOCATIONS,
  USE_SERVER_EXPORT_INVOCATIONS,
  NEXT_ROOT_FILE_EXPORT_INVOCATIONS,
  IMPORT_CALL_INVOCATIONS,
  JSX_INVOCATION_ATTRS,
  jsxModelAppliesTo,
  LOCAL_COMPONENT_PROP_INVOCATION,
  requiredPackages,
  type CallProvenance,
  type FrameworkInvocation,
} from './registry.js';

const BABEL_PLUGINS = [
  'jsx',
  'typescript',
  'classProperties',
  'classPrivateProperties',
  'classPrivateMethods',
  'decorators-legacy',
  'objectRestSpread',
  'exportDefaultFrom',
  'dynamicImport',
] as const;

/** A source span in Jelly's `line:col:line:col` convention (1-based lines). */
export interface SourceSpan {
  file: string;
  startLine: number;
  startCol: number;
  endLine: number;
  endCol: number;
}

/**
 * One framework-mediated call: the framework, invoked from `caller`, calls
 * `callee`. `caller` is the function that evaluates the construct (the component
 * rendering the JSX, or the module scope performing the registration).
 */
export interface FrameworkEdge {
  caller: SourceSpan;
  callee: SourceSpan;
  /**
   * The construct that asserts the call — the JSX attribute, the registration
   * call, the `createElement` — i.e. where a reader should look. Presentation
   * only; `caller` (the enclosing function) is what the edge is resolved by.
   */
  site?: SourceSpan;
  /** Registry entry that justified this edge (evidence + diagnostics). */
  model: FrameworkInvocation;
}

/**
 * Babel node → span in JELLY's coordinates.
 *
 * Both number lines from 1, but Babel columns are 0-based and Jelly's are
 * 1-based. Without the +1 every span misses by one column, the exact-span index
 * never hits, and containment fails too (the span starts just before the function
 * it should match) — so every edge is silently dropped and the feature appears to
 * do nothing at all.
 */
function spanOf(node: any, file: string): SourceSpan | undefined {
  const loc = node?.loc;
  if (!loc?.start || !loc?.end) return undefined;
  return {
    file,
    startLine: loc.start.line,
    startCol: loc.start.column + 1,
    endLine: loc.end.line,
    endCol: loc.end.column + 1,
  };
}

/** Is this node a function whose body we can point a call edge at? */
function isFunctionNode(node: any): boolean {
  return (
    node?.type === 'FunctionDeclaration' ||
    node?.type === 'FunctionExpression' ||
    node?.type === 'ArrowFunctionExpression' ||
    node?.type === 'ClassMethod' ||
    node?.type === 'ObjectMethod'
  );
}

/** Unwrap the wrappers a handler is commonly written behind. */
function unwrapHandler(node: any): any {
  let n = node;
  for (let i = 0; i < 4 && n; i++) {
    // `useCallback(fn, deps)` / `React.useCallback(fn, deps)` — pervasive in
    // modern React; the memoized function is what actually runs.
    if (
      n.type === 'CallExpression' &&
      (n.callee?.name === 'useCallback' || n.callee?.property?.name === 'useCallback') &&
      isFunctionNode(n.arguments?.[0])
    ) {
      n = n.arguments[0];
      continue;
    }
    if (n.type === 'TSAsExpression' || n.type === 'TSNonNullExpression') {
      n = n.expression;
      continue;
    }
    if (n.type === 'ParenthesizedExpression') {
      n = n.expression;
      continue;
    }
    break;
  }
  return n;
}

/** Per-file index of locally-defined named functions, for identifier handlers. */
interface FileIndex {
  /** `name` → function node, for `function h(){}` and `const h = () => {}`. */
  named: Map<string, any>;
  /** `name` → function node, for `this.h = () => {}` / class methods. */
  members: Map<string, any>;
  /** local import name → module specifier (for root-component resolution). */
  imports: Map<string, string>;
  /** local name → PACKAGE it was imported from (`import`/`require`, bare only). */
  fromPackage: Map<string, string>;
  /** local name → the imported function that produced it, and its package:
   *  `const store = configureStore(…)`, `const { handleSubmit } = useForm()`. */
  producedBy: Map<string, { pkg: string; producer: string }>;
  /** The module's default export, when it is (or names) a function — or, as
   *  `expr`, when it is a call (`export default memo(Card)`). */
  defaultExport: { node?: any; name?: string; expr?: any };
  /** local name → (module specifier, what was bound), by PROVENANCE:
   *  `import X from 'm'` → default, `import { a as X }` → a, and the module
   *  object (`'*'`) for `import * as X`, `require('m')` and every compiled
   *  `_interopRequire*(require('m'))`. */
  bindings: Map<string, { spec: string; imported: string }>;
  /** local name → the call it was initialised with (`const P = dynamic(…)`), or
   *  null when the name is bound more than once in the file (ambiguous). */
  callInits: Map<string, any>;
  /** CommonJS exports by name (`exports.X = e`, `exports["default"] = e`,
   *  `module.exports = e` as `default`, babel's `defineProperty` getters). */
  cjsExports: Map<string, any>;
  /** ESM `export { local as exported }` → exported → local. */
  exportAliases: Map<string, string>;
  /** ESM `export { a as b } from 'm'` → b → (m, a). */
  reexports: Map<string, { spec: string; imported: string }>;
}

/**
 * The PACKAGE a bare import specifier belongs to: `lodash/fp` → `lodash`,
 * `@reduxjs/toolkit/query` → `@reduxjs/toolkit`. A relative specifier has no
 * package and yields undefined, so local modules never confer provenance.
 */
function packageOfSpecifier(spec: string): string | undefined {
  if (!spec || spec.startsWith('.') || spec.startsWith('/')) return undefined;
  const parts = spec.split('/');
  if (spec.startsWith('@')) return parts.length >= 2 ? `${parts[0]}/${parts[1]}` : undefined;
  return parts[0];
}

/** `require('pkg')` → the specifier, else undefined. */
function requireSpecifier(node: any): string | undefined {
  if (
    node?.type === 'CallExpression' &&
    node.callee?.type === 'Identifier' &&
    node.callee.name === 'require' &&
    node.arguments?.[0]?.type === 'StringLiteral'
  ) {
    return node.arguments[0].value;
  }
  return undefined;
}

/**
 * The compiled interop wrappers a transpiler puts around `require` — babel's,
 * TypeScript's and swc's spellings. They return the module (or a namespace
 * facade of it), so provenance passes straight through them.
 */
const INTEROP_WRAPPERS = new Set([
  '_interopRequireDefault',
  '_interopRequireWildcard',
  '__importDefault',
  '__importStar',
  '_interop_require_default',
  '_interop_require_wildcard',
]);

/** `require('m')` or `_interopRequire*(require('m'))` → `'m'`, else undefined. */
function requireSpecifierOf(node: any): string | undefined {
  const direct = requireSpecifier(node);
  if (direct !== undefined) return direct;
  if (
    node?.type === 'CallExpression' &&
    node.callee?.type === 'Identifier' &&
    INTEROP_WRAPPERS.has(node.callee.name)
  ) {
    return requireSpecifier(node.arguments?.[0]);
  }
  return undefined;
}

/** Strip `(0, x)` (compiled call-without-`this`), parentheses and type casts. */
function unwrapExpr(n: any): any {
  for (let i = 0; i < 6 && n; i++) {
    if (n.type === 'SequenceExpression') {
      n = n.expressions?.[n.expressions.length - 1];
      continue;
    }
    if (
      n.type === 'ParenthesizedExpression' ||
      n.type === 'TSAsExpression' ||
      n.type === 'TSNonNullExpression' ||
      n.type === 'TypeCastExpression'
    ) {
      n = n.expression;
      continue;
    }
    break;
  }
  return n;
}

/** The property a member expression reads: `a.b` and `a["b"]` → `b`. */
function memberName(m: any): string | undefined {
  if (m?.type !== 'MemberExpression' && m?.type !== 'OptionalMemberExpression') return undefined;
  if (!m.computed && m.property?.type === 'Identifier') return m.property.name;
  if (m.computed && m.property?.type === 'StringLiteral') return m.property.value;
  return undefined;
}

/**
 * The imported symbol an expression denotes, as (module specifier, export name);
 * `'*'` is the module object itself. Resolved from the file's own bindings, so it
 * is provenance: `React.createElement`, `_react["default"].createElement` and
 * `(0, _jsxRuntime.jsx)` all come out as `react…` whatever the local names are.
 */
function importedSymbolOf(expr: any, idx: FileIndex): { spec: string; name: string } | undefined {
  const e = unwrapExpr(expr);
  if (!e) return undefined;
  if (e.type === 'Identifier') {
    const b = idx.bindings.get(e.name);
    return b ? { spec: b.spec, name: b.imported } : undefined;
  }
  const prop = memberName(e);
  if (prop === undefined) return undefined;
  const base = importedSymbolOf(e.object, idx);
  if (!base) return undefined;
  // A member of the module object is that export. A member of a DEFAULT import
  // is too: a CommonJS module's default IS its module object, which is what
  // `React.createElement` after `import React from 'react'` and the compiled
  // `_react["default"].createElement` both rely on.
  if (base.name === '*' || base.name === 'default') return { spec: base.spec, name: prop };
  return undefined;
}

/** The expression a function returns: a concise body, or its first `return`. */
function returnedExpression(f: any): any {
  if (f?.body?.type !== 'BlockStatement') return f?.body;
  const ret = (f.body.body ?? []).find((s: any) => s.type === 'ReturnStatement');
  return ret?.argument;
}

/** `exports.X` / `exports["X"]` / `module.exports.X` → X; `module.exports` → default. */
function cjsExportName(left: any): string | undefined {
  if (left?.type !== 'MemberExpression') return undefined;
  const obj = left.object;
  if (obj?.type === 'Identifier' && obj.name === 'module' && memberName(left) === 'exports') {
    return 'default';
  }
  const isExportsObject =
    (obj?.type === 'Identifier' && obj.name === 'exports') ||
    (obj?.type === 'MemberExpression' &&
      obj.object?.type === 'Identifier' &&
      obj.object.name === 'module' &&
      memberName(obj) === 'exports');
  return isExportsObject ? memberName(left) : undefined;
}


/**
 * The root identifier of a member chain: `trpc.a.b.useMutation` → `trpc`.
 * Returns undefined for anything that is not a pure identifier-rooted chain.
 */
function memberChainRoot(callee: any): string | undefined {
  let n = callee;
  let depth = 0;
  while (n?.type === 'MemberExpression' && depth++ < 12) n = n.object;
  return n?.type === 'Identifier' ? n.name : undefined;
}

/**
 * Resolve a WORKSPACE package specifier against the files already in the scan.
 *
 * A monorepo commonly defines shared setup in an internal package
 * (`import { trpc } from '@documenso/trpc/react'`), which is a BARE specifier
 * that no relative resolver can follow — yet the file itself is right there in
 * the analyzed closure. Matching the specifier's path tail against the known
 * files recovers it without a package-manager-aware module resolver.
 *
 * Deliberately conservative: it requires a UNIQUE match, so an ambiguous tail
 * resolves to nothing rather than to a guess.
 */
async function resolveWorkspaceModule(
  spec: string,
  fromFile: string,
  files: readonly string[],
): Promise<string | undefined> {
  const parts = spec.split('/');
  const tail = (spec.startsWith('@') ? parts.slice(1) : parts).join('/');
  if (!tail) return undefined;
  const EXT = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'];
  const rels = [
    ...EXT.map((e) => tail + e),
    ...EXT.map((e) => `${tail}/index${e}`),
  ];

  // 1. Already in the analyzed closure — cheapest, and requires a UNIQUE match
  //    so an ambiguous tail resolves to nothing rather than to a guess.
  const inClosure = files.filter((f) => rels.some((r) => f.endsWith(`/${r}`)));
  if (inClosure.length === 1) return inClosure[0];

  // 2. On disk, under a workspace root above this file. The closure stops at a
  //    bare specifier, so the shared package that DEFINES the client setup is
  //    typically absent from it even though it sits right there in the repo.
  let dir = path.dirname(path.resolve(fromFile));
  for (let i = 0; i < 8; i++) {
    for (const base of ['packages', 'libs', '']) {
      for (const r of rels) {
        const candidate = path.join(dir, base, r);
        try {
          await fs.access(candidate);
          return candidate;
        } catch {
          /* keep looking */
        }
      }
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return undefined;
}

/**
 * Does the receiver (or bare callee) named `name` come from where the model
 * requires? See `CallProvenance`. No name → no proof → no edge.
 */
function matchesProvenanceIn(
  from: CallProvenance,
  name: string,
  idx: FileIndex,
): boolean {
  if (from.producers && from.producers.length > 0) {
    const p = idx.producedBy.get(name);
    return (
      p !== undefined && from.packages.includes(p.pkg) && from.producers.includes(p.producer)
    );
  }
  const pkg = idx.fromPackage.get(name);
  return pkg !== undefined && from.packages.includes(pkg);
}

async function matchesProvenance(
  from: CallProvenance | undefined,
  name: string | undefined,
  idx: FileIndex,
  file: string,
  allFiles: readonly string[] = [],
): Promise<boolean> {
  if (!from) return true;
  if (!name) return false;
  if (matchesProvenanceIn(from, name, idx)) return true;

  // ONE hop through a relative import. The dominant Redux idiom builds the
  // store in its own module and imports it everywhere else:
  //   store.ts:  export const store = configureStore(…)
  //   Screen.tsx: import { store } from './store'; store.subscribe(cb)
  // Same-file provenance alone would see nothing there and drop every real
  // subscriber. Depth is capped at one hop deliberately — it covers the
  // convention without turning the scan into a module-graph walk, and a deeper
  // chain simply yields no edge rather than a guess.
  const spec = idx.imports.get(name);
  if (!spec) return false;
  // A relative import, or an internal WORKSPACE package whose file is already in
  // the closure — the latter is how a monorepo shares its client setup.
  const target = spec.startsWith('.')
    ? await resolveRelative(file, spec)
    : await resolveWorkspaceModule(spec, file, allFiles);
  if (!target) return false;
  const targetAst = await parseFile(target);
  if (!targetAst) return false;
  const targetIdx = indexFile(targetAst);
  // The local name usually IS the exported name; also accept a module whose
  // default export names that binding.
  if (matchesProvenanceIn(from, name, targetIdx)) return true;
  const def = targetIdx.defaultExport.name;
  return def !== undefined && matchesProvenanceIn(from, def, targetIdx);
}

function indexFile(ast: any): FileIndex {
  const named = new Map<string, any>();
  const members = new Map<string, any>();
  const imports = new Map<string, string>();
  const fromPackage = new Map<string, string>();
  const producedBy = new Map<string, { pkg: string; producer: string }>();
  const defaultExport: { node?: any; name?: string; expr?: any } = {};
  const bindings = new Map<string, { spec: string; imported: string }>();
  const callInits = new Map<string, any>();
  const cjsExports = new Map<string, any>();
  const exportAliases = new Map<string, string>();
  const reexports = new Map<string, { spec: string; imported: string }>();

  const visit = (node: any): void => {
    if (!node || typeof node !== 'object') return;
    if (node.type === 'FunctionDeclaration' && node.id?.type === 'Identifier') {
      named.set(node.id.name, node);
    }
    if (node.type === 'VariableDeclarator' && node.id?.type === 'Identifier') {
      const init = unwrapHandler(node.init);
      if (isFunctionNode(init)) named.set(node.id.name, init);
    }
    if (
      node.type === 'AssignmentExpression' &&
      node.left?.type === 'MemberExpression' &&
      node.left.object?.type === 'ThisExpression' &&
      node.left.property?.type === 'Identifier'
    ) {
      const rhs = unwrapHandler(node.right);
      if (isFunctionNode(rhs)) members.set(node.left.property.name, rhs);
    }
    if (node.type === 'ClassMethod' && node.key?.type === 'Identifier') {
      members.set(node.key.name, node);
    }
    if (node.type === 'ClassProperty' && node.key?.type === 'Identifier') {
      const v = unwrapHandler(node.value);
      if (isFunctionNode(v)) members.set(node.key.name, v);
    }
    if (node.type === 'ImportDeclaration' && typeof node.source?.value === 'string') {
      const pkg = packageOfSpecifier(node.source.value);
      for (const s of node.specifiers ?? []) {
        if (s.local?.type !== 'Identifier') continue;
        imports.set(s.local.name, node.source.value);
        if (pkg) fromPackage.set(s.local.name, pkg);
        const imported =
          s.type === 'ImportDefaultSpecifier'
            ? 'default'
            : s.type === 'ImportNamespaceSpecifier'
              ? '*'
              : s.imported?.type === 'Identifier'
                ? s.imported.name
                : s.imported?.value;
        if (typeof imported === 'string') {
          bindings.set(s.local.name, { spec: node.source.value, imported });
        }
      }
    }
    // --- provenance: where a receiver came from --------------------------
    if (node.type === 'VariableDeclarator' && node.init) {
      // `const X = require('pkg')` / `const { A, B } = require('pkg')`
      const reqPkg = packageOfSpecifier(requireSpecifier(node.init) ?? '');
      if (reqPkg) {
        if (node.id?.type === 'Identifier') fromPackage.set(node.id.name, reqPkg);
        else if (node.id?.type === 'ObjectPattern') {
          for (const p of node.id.properties ?? []) {
            if (p?.type === 'ObjectProperty' && p.value?.type === 'Identifier') {
              fromPackage.set(p.value.name, reqPkg);
            }
          }
        }
      }
      // `const store = configureStore(…)` / `const { handleSubmit } = useForm()`
      // — the RESULT of calling an imported function carries that package.
      const init = node.init;
      const producer =
        init.type === 'CallExpression' && init.callee?.type === 'Identifier'
          ? init.callee.name
          : undefined;
      const producerPkg = producer ? fromPackage.get(producer) : undefined;
      if (producer && producerPkg) {
        const mark = (n: string) => producedBy.set(n, { pkg: producerPkg, producer });
        if (node.id?.type === 'Identifier') mark(node.id.name);
        else if (node.id?.type === 'ObjectPattern') {
          for (const p of node.id.properties ?? []) {
            if (p?.type === 'ObjectProperty' && p.value?.type === 'Identifier') mark(p.value.name);
          }
        }
      }
    }
    // --- bindings by provenance, for `import-call` and component resolution ---
    // Kept apart from `imports`/`fromPackage` on purpose: those feed the
    // existing models, and widening them to CommonJS would change what those
    // models match without that change having been measured.
    if (node.type === 'VariableDeclarator' && node.id?.type === 'Identifier' && node.init) {
      const init = unwrapExpr(node.init);
      const reqSpec = requireSpecifierOf(init);
      if (reqSpec) bindings.set(node.id.name, { spec: reqSpec, imported: '*' });
      else if (init?.type === 'CallExpression') {
        // Bound twice in one file → ambiguous → resolves to nothing.
        callInits.set(node.id.name, callInits.has(node.id.name) ? null : init);
      }
    }
    if (node.type === 'VariableDeclarator' && node.id?.type === 'ObjectPattern' && node.init) {
      const reqSpec = requireSpecifierOf(unwrapExpr(node.init));
      if (reqSpec) {
        for (const p of node.id.properties ?? []) {
          if (p?.type !== 'ObjectProperty' || p.value?.type !== 'Identifier') continue;
          const imported =
            p.key?.type === 'Identifier' ? p.key.name : p.key?.type === 'StringLiteral' ? p.key.value : undefined;
          if (imported) bindings.set(p.value.name, { spec: reqSpec, imported });
        }
      }
    }
    if (node.type === 'AssignmentExpression' && node.operator === '=') {
      const name = cjsExportName(node.left);
      if (name !== undefined) {
        let rhs = node.right;
        while (rhs?.type === 'AssignmentExpression') rhs = rhs.right; // `exports.a = exports.b = X`
        // Babel hoists `exports["default"] = void 0;` above the real assignment.
        if (rhs && !(rhs.type === 'UnaryExpression' && rhs.operator === 'void')) {
          cjsExports.set(name, rhs);
        }
      }
    }
    // Babel's re-export barrels: `Object.defineProperty(exports, "Box", { get() { return _Box.default } })`.
    if (
      node.type === 'CallExpression' &&
      memberName(node.callee) === 'defineProperty' &&
      node.callee.object?.type === 'Identifier' &&
      node.callee.object.name === 'Object' &&
      node.arguments?.[0]?.type === 'Identifier' &&
      node.arguments[0].name === 'exports' &&
      node.arguments?.[1]?.type === 'StringLiteral' &&
      node.arguments[1].value !== '__esModule' &&
      node.arguments?.[2]?.type === 'ObjectExpression'
    ) {
      const exported = node.arguments[1].value as string;
      for (const p of node.arguments[2].properties ?? []) {
        const key = p?.key?.type === 'Identifier' ? p.key.name : undefined;
        if (key === 'get') {
          const getter = p.type === 'ObjectMethod' ? p : unwrapHandler(p.value);
          const ret = isFunctionNode(getter) ? returnedExpression(getter) : undefined;
          if (ret) cjsExports.set(exported, ret);
        } else if (key === 'value' && p.type === 'ObjectProperty') {
          cjsExports.set(exported, p.value);
        }
      }
    }
    if (node.type === 'ExportNamedDeclaration') {
      for (const s of node.specifiers ?? []) {
        const exported = s.exported?.type === 'Identifier' ? s.exported.name : s.exported?.value;
        if (typeof exported !== 'string') continue;
        if (typeof node.source?.value === 'string') {
          const imported =
            s.type === 'ExportNamespaceSpecifier'
              ? '*'
              : s.local?.type === 'Identifier'
                ? s.local.name
                : s.local?.value;
          if (typeof imported === 'string') reexports.set(exported, { spec: node.source.value, imported });
        } else if (s.local?.type === 'Identifier') {
          exportAliases.set(exported, s.local.name);
        }
      }
    }
    if (node.type === 'ExportDefaultDeclaration') {
      const d = unwrapHandler(node.declaration);
      if (isFunctionNode(d)) defaultExport.node = d;
      else if (node.declaration?.type === 'Identifier') defaultExport.name = node.declaration.name;
      else if (node.declaration?.type === 'CallExpression') defaultExport.expr = node.declaration;
    }
    for (const key of Object.keys(node)) {
      const child = (node as any)[key];
      if (Array.isArray(child)) child.forEach(visit);
      else if (child && typeof child === 'object' && child.type) visit(child);
    }
  };
  visit(ast);
  return {
    named,
    members,
    imports,
    fromPackage,
    producedBy,
    defaultExport,
    bindings,
    callInits,
    cjsExports,
    exportAliases,
    reexports,
  };
}

/**
 * Resolve a handler expression to a function DEFINITION node.
 * Inline function → itself. `Identifier` / `this.method` → the local binding.
 * Anything else (a prop, a call result, an imported symbol) → undefined: not
 * provable here, so no edge.
 */
function resolveHandlerNode(expr: any, idx: FileIndex): any {
  const e = unwrapHandler(expr);
  if (!e) return undefined;
  if (isFunctionNode(e)) return e;
  if (e.type === 'Identifier') return idx.named.get(e.name);
  if (e.type === 'MemberExpression' && e.object?.type === 'ThisExpression' && e.property?.type === 'Identifier') {
    return idx.members.get(e.property.name);
  }
  return undefined;
}

/**
 * The name of a JSX element as written: `div`, `Formik`, `Foo.Bar`, `svg:circle`.
 * Member and namespaced forms are joined rather than dropped so they can never
 * pass the lowercase (built-in element) test by accident.
 */
function jsxElementName(name: any): string {
  if (!name) return '';
  if (name.type === 'JSXIdentifier') return name.name;
  if (name.type === 'JSXMemberExpression') {
    return `${jsxElementName(name.object)}.${jsxElementName(name.property)}`;
  }
  if (name.type === 'JSXNamespacedName') {
    return `${jsxElementName(name.namespace)}:${jsxElementName(name.name)}`;
  }
  return '';
}

/**
 * Resolve a plain CALLBACK argument (`store.subscribe(cb)`) to its definition.
 *
 * The counterpart of `resolveRootComponent`: here the argument IS the function,
 * so this is `resolveHandlerNode` — inline arrow/function, a named local
 * binding, or `this.method` — wrapped to the shape the call-arg branch expects.
 * Anything it cannot pin down (a prop, a call result, an imported symbol) yields
 * no edge, exactly as for JSX handlers.
 */
function resolveCallbackTarget(
  arg: any,
  idx: FileIndex,
  file: string,
): { file: string; node: any } | undefined {
  const node = resolveHandlerNode(arg, idx);
  return node ? { file, node } : undefined;
}

/** The nearest enclosing function node of `target`, or the Program (module scope). */
function enclosingFunctionNode(ast: any, target: any): any {
  let best: any;
  const visit = (node: any, fnStack: any[]): void => {
    if (!node || typeof node !== 'object') return;
    if (node === target) {
      best = fnStack[fnStack.length - 1] ?? ast.program ?? ast;
      return;
    }
    const nextStack = isFunctionNode(node) ? [...fnStack, node] : fnStack;
    for (const key of Object.keys(node)) {
      if (best) return;
      const child = (node as any)[key];
      if (Array.isArray(child)) {
        for (const c of child) {
          if (best) return;
          visit(c, nextStack);
        }
      } else if (child && typeof child === 'object' && child.type) visit(child, nextStack);
    }
  };
  visit(ast.program ?? ast, []);
  return best;
}

/**
 * Resolve the root component handed to `registerComponent(name, () => App)`.
 * The provider's returned identifier is followed through the file's imports into
 * the imported module's default export. Returns that module's file + node.
 */
async function resolveRootComponent(
  providerExpr: any,
  idx: FileIndex,
  file: string,
): Promise<{ file: string; node: any } | undefined> {
  const provider = unwrapHandler(providerExpr);
  if (!provider) return undefined;

  // `registerRootComponent(App)` — the component passed directly.
  // `() => App` / `function () { return App }` — the provider form.
  let ref: any = provider;
  if (isFunctionNode(provider)) {
    if (provider.body?.type === 'Identifier') ref = provider.body;
    else if (provider.body?.type === 'BlockStatement') {
      const ret = (provider.body.body ?? []).find((s: any) => s.type === 'ReturnStatement');
      ref = ret?.argument;
    } else ref = provider.body;
  }
  if (ref && isFunctionNode(ref)) return { file, node: ref }; // inline component
  if (ref?.type !== 'Identifier') return undefined;

  // Defined in this file?
  const local = idx.named.get(ref.name);
  if (local) return { file, node: local };

  // Imported — follow the specifier and take the imported module's default export.
  const spec = idx.imports.get(ref.name);
  if (!spec) return undefined;
  const target = await resolveRelative(file, spec);
  if (!target) return undefined;
  const targetAst = await parseFile(target);
  if (!targetAst) return undefined;
  const targetIdx = indexFile(targetAst);
  if (targetIdx.defaultExport.node) return { file: target, node: targetIdx.defaultExport.node };
  if (targetIdx.defaultExport.name) {
    const named = targetIdx.named.get(targetIdx.defaultExport.name);
    if (named) return { file: target, node: named };
  }
  return undefined;
}

// --- lazy loading and compiled rendering (the `import-call` models) ----------

/**
 * Where a component may be resolved TO: the analysed closure.
 *
 * A framework edge whose endpoint Jelly never analysed is dropped by the call
 * graph anyway, so following an import out of the closure buys nothing — and
 * `React.Fragment`, a design system's `Box` and friends would otherwise send the
 * resolver parsing half of node_modules to find that out.
 */
let scanFileSet: ReadonlySet<string> = new Set();

/** `dir\0spec` → resolved file inside the closure, or null. */
const moduleFileCache = new Map<string, string | null>();

/** Per-scan `indexFile` memo — resolution revisits the same modules constantly. */
const indexCache = new Map<string, FileIndex>();

function indexOf(file: string, ast: any): FileIndex {
  let idx = indexCache.get(file);
  if (!idx) indexCache.set(file, (idx = indexFile(ast)));
  return idx;
}

/** React's createElement contract: what rendering a `memo`/`forwardRef` binding rests on. */
const REACT_RENDER_MODEL = IMPORT_CALL_INVOCATIONS.find(
  (m) => m.trigger.kind === 'import-call' && m.trigger.exports.includes('createElement'),
);

/** Resolve `spec` as imported from `fromFile` — but only to a file in the closure. */
async function resolveModuleFile(fromFile: string, spec: string): Promise<string | undefined> {
  const key = `${path.dirname(fromFile)}\0${spec}`;
  const hit = moduleFileCache.get(key);
  if (hit !== undefined) return hit ?? undefined;
  let target: string | undefined;
  if (spec.startsWith('.') || spec.startsWith('/')) target = await resolveRelative(fromFile, spec);
  else {
    target = aliasConfig ? await resolveAlias(spec, aliasConfig) : undefined;
    target ??= await resolveBareSpecifier(fromFile, spec).catch(() => undefined);
  }
  const abs = target ? await canonicalPath(target) : undefined;
  const inClosure = abs !== undefined && scanFileSet.has(abs) ? abs : undefined;
  moduleFileCache.set(key, inClosure ?? null);
  return inClosure;
}

/** A component the scan resolved, and the lazy model it was loaded through, if any. */
interface ResolvedComponent {
  file: string;
  node: any;
  /** Set when the component was reached through a lazy binding (`dynamic`,
   *  `lazy`): that model's guarantee is what the edge rests on. */
  via?: FrameworkInvocation;
}

/** How many hops (import, re-export, wrapper) a component may be followed through. */
const MAX_COMPONENT_HOPS = 6;

/** `import('m')` (either Babel shape), or a compiled `require`, → `'m'`. */
function loadSpecifierOf(n: any): string | undefined {
  if (n?.type === 'CallExpression' && n.callee?.type === 'Import') {
    return n.arguments?.[0]?.type === 'StringLiteral' ? n.arguments[0].value : undefined;
  }
  if (n?.type === 'ImportExpression') {
    return n.source?.type === 'StringLiteral' ? n.source.value : undefined;
  }
  return requireSpecifierOf(n);
}

/**
 * What a lazy loader LOADS, as (module specifier, export picked):
 *   `() => import('m')`                       → (m, default)
 *   `() => import('m').then((x) => x.Chart)`  → (m, Chart)
 *   `async () => (await import('m')).Chart`   → (m, Chart)
 *   `function () { return Promise.resolve().then(function () {
 *      return _interopRequireWildcard(require('m')); }); }`  → (m, default)
 * — the last is the compiled CommonJS spelling a published package ships.
 * A computed specifier or an opaque transform yields undefined: no guess.
 */
function loaderTarget(loader: any): { spec: string; name: string } | undefined {
  const f = unwrapHandler(loader);
  return isFunctionNode(f) ? loadedModuleOf(returnedExpression(f), 0) : undefined;
}

function loadedModuleOf(expr: any, depth: number): { spec: string; name: string } | undefined {
  const e = unwrapExpr(expr);
  if (!e || depth > 4) return undefined;
  const direct = loadSpecifierOf(e);
  if (direct) return { spec: direct, name: 'default' };
  if (e.type === 'AwaitExpression') return loadedModuleOf(e.argument, depth + 1);
  // `(await import('m')).Chart`
  const prop = memberName(e);
  if (prop !== undefined) {
    const obj = unwrapExpr(e.object);
    const inner = obj?.type === 'AwaitExpression' ? loadedModuleOf(obj.argument, depth + 1) : undefined;
    return inner && inner.name === 'default' ? { spec: inner.spec, name: prop } : undefined;
  }
  // `P.then(cb)`
  if (e.type === 'CallExpression' && memberName(e.callee) === 'then') {
    const cb = unwrapHandler(e.arguments?.[0]);
    const ret = isFunctionNode(cb) ? unwrapExpr(returnedExpression(cb)) : undefined;
    const upstream = loadedModuleOf(e.callee.object, depth + 1);
    if (upstream) {
      // The callback picks what the promise resolves to: `(x) => x.Chart`, or `(x) => x`.
      const param = cb?.params?.[0]?.type === 'Identifier' ? cb.params[0].name : undefined;
      if (!param || !ret) return undefined;
      if (ret.type === 'Identifier' && ret.name === param) return upstream;
      const pick = memberName(ret);
      const pickedFrom = unwrapExpr(ret.object);
      if (pick !== undefined && pickedFrom?.type === 'Identifier' && pickedFrom.name === param) {
        return upstream.name === 'default' ? { spec: upstream.spec, name: pick } : undefined;
      }
      return undefined; // an opaque transform — do not guess what it returns
    }
    // `Promise.resolve().then(() => require('m'))` — the module comes from the callback.
    return ret ? loadedModuleOf(ret, depth + 1) : undefined;
  }
  return undefined;
}

/**
 * Resolve an expression used as a component — the `type` React will call — to
 * the function definition. Accepts a local function, an import (ESM or any
 * compiled `require` shape), `module.X` / `module["default"]`, and a binding
 * that holds a lazy or wrapped component. Anything else resolves to nothing.
 */
async function resolveComponent(
  expr: any,
  idx: FileIndex,
  file: string,
  depth: number,
): Promise<ResolvedComponent | undefined> {
  if (depth > MAX_COMPONENT_HOPS) return undefined;
  const e = unwrapExpr(unwrapHandler(expr));
  if (!e) return undefined;
  if (isFunctionNode(e)) return { file, node: e };
  if (e.type === 'CallExpression') return resolveWrappedComponent(e, idx, file, depth + 1);
  if (e.type === 'Identifier') {
    const local = idx.named.get(e.name);
    if (local) return { file, node: local };
    const init = idx.callInits.get(e.name);
    if (init) return resolveWrappedComponent(init, idx, file, depth + 1);
  }
  const sym = importedSymbolOf(e, idx);
  return sym && sym.name !== '*' ? resolveExport(sym.spec, sym.name, file, depth + 1) : undefined;
}

/**
 * A component that is the RESULT of a call: `dynamic(loader)` / `lazy(loader)`
 * (the loaded module's export, attributed to that model) or React's
 * `memo(C)` / `forwardRef(fn)` (the wrapped component).
 */
async function resolveWrappedComponent(
  call: any,
  idx: FileIndex,
  file: string,
  depth: number,
): Promise<ResolvedComponent | undefined> {
  if (depth > MAX_COMPONENT_HOPS) return undefined;
  const sym = importedSymbolOf(call?.callee, idx);
  if (!sym) return undefined;
  if (sym.spec === 'react' && (sym.name === 'memo' || sym.name === 'forwardRef')) {
    return resolveComponent(call.arguments?.[0], idx, file, depth + 1);
  }
  const lazyModel = IMPORT_CALL_INVOCATIONS.find(
    (m) =>
      m.trigger.kind === 'import-call' &&
      m.trigger.lazy === true &&
      m.trigger.specifiers.includes(sym.spec) &&
      m.trigger.exports.includes(sym.name) &&
      gatedModel(m),
  );
  if (!lazyModel || lazyModel.trigger.kind !== 'import-call') return undefined;
  const loaded = loaderTarget(call.arguments?.[lazyModel.trigger.argIndex]);
  if (!loaded) return undefined;
  const target = await resolveExport(loaded.spec, loaded.name, file, depth + 1);
  return target ? { ...target, via: lazyModel } : undefined;
}

/** Resolve export `name` of module `spec` (imported from `fromFile`) to a component. */
async function resolveExport(
  spec: string,
  name: string,
  fromFile: string,
  depth: number,
): Promise<ResolvedComponent | undefined> {
  if (depth > MAX_COMPONENT_HOPS) return undefined;
  const target = await resolveModuleFile(fromFile, spec);
  if (!target) return undefined;
  const ast = await parseFile(target);
  if (!ast) return undefined;
  const t = indexOf(target, ast);
  const byName = (local: string) =>
    resolveComponent({ type: 'Identifier', name: local }, t, target, depth + 1);

  if (name === 'default') {
    if (t.defaultExport.node) return { file: target, node: t.defaultExport.node };
    if (t.defaultExport.name) return byName(t.defaultExport.name);
    if (t.defaultExport.expr) return resolveComponent(t.defaultExport.expr, t, target, depth + 1);
    const alias = t.exportAliases.get('default');
    if (alias) return byName(alias);
    const re = t.reexports.get('default');
    if (re) return resolveExport(re.spec, re.imported, target, depth + 1);
    const cjs = t.cjsExports.get('default');
    return cjs ? resolveComponent(cjs, t, target, depth + 1) : undefined;
  }
  const alias = t.exportAliases.get(name);
  if (alias) return byName(alias);
  const re = t.reexports.get(name);
  if (re) return resolveExport(re.spec, re.imported, target, depth + 1);
  const cjs = t.cjsExports.get(name);
  if (cjs) return resolveComponent(cjs, t, target, depth + 1);
  // ESM `export function Name` / `export const Name = memo(…)`.
  return t.named.has(name) || t.callInits.get(name) ? byName(name) : undefined;
}

/**
 * The component resolution above, for a caller OUTSIDE the scan: the taint pass
 * needs the same answer — which function does this render call render? — to
 * carry props across React, which it does not analyse.
 */
export interface ComponentResolver {
  /** `createElement(C, props)` / `jsx(C, props)` from React (by provenance) → C's definition. */
  renderCall(file: string, call: any): Promise<{ file: string; node: any } | undefined>;
  /** `<C/>` where `C` is bound to a call (`dynamic`/`lazy`/`memo`/`forwardRef`) → what it renders. */
  callResultElement(file: string, name: string): Promise<{ file: string; node: any } | undefined>;
  /** `<C p={x}/>` where `C` is a PLAIN component declared locally or imported relatively
   *  → C's definition. React invokes C at render (Jelly does not model that call), so the
   *  prop→param flow needs the react-prop bridge just like a call-bound component. */
  localElement(file: string, name: string): Promise<{ file: string; node: any } | undefined>;
}

/**
 * Run `fn` with a {@link ComponentResolver} over `files` (the analysed closure).
 * Sets the per-scan state for the duration and clears it after. NOT reentrant
 * with a concurrent scan in the same process — the pipeline runs the framework
 * scan and the taint pass one after the other. Ungated: this answers a data-flow
 * question (where do props go), not an attribution one.
 */
export async function withComponentResolver<T>(
  files: readonly string[],
  projectPath: string | undefined,
  fn: (resolver: ComponentResolver) => Promise<T>,
): Promise<T> {
  const reset = (): void => {
    parseCache.clear();
    indexCache.clear();
    moduleFileCache.clear();
  };
  reset();
  scanFileSet = new Set(await canonicalPaths(files));
  aliasConfig = projectPath ? await loadAliasConfig(projectPath).catch(() => undefined) : undefined;
  gatedModel = () => true;
  const fileIndex = async (file: string): Promise<FileIndex | undefined> => {
    const ast = await parseFile(file);
    return ast ? indexOf(file, ast) : undefined;
  };
  const strip = (r: ResolvedComponent | undefined) => (r ? { file: r.file, node: r.node } : undefined);
  const resolver: ComponentResolver = {
    async renderCall(file, call) {
      const idx = await fileIndex(file);
      const sym = idx ? importedSymbolOf(call?.callee, idx) : undefined;
      if (!idx || !sym) return undefined;
      const renders = IMPORT_CALL_INVOCATIONS.some(
        (m) =>
          m.trigger.kind === 'import-call' &&
          m.trigger.resolve === 'component' &&
          m.trigger.specifiers.includes(sym.spec) &&
          m.trigger.exports.includes(sym.name),
      );
      return renders ? strip(await resolveComponent(call.arguments?.[0], idx, file, 0)) : undefined;
    },
    async callResultElement(file, name) {
      const idx = await fileIndex(file);
      const init = idx?.callInits.get(name);
      return idx && init ? strip(await resolveWrappedComponent(init, idx, file, 0)) : undefined;
    },
    async localElement(file, name) {
      const idx = await fileIndex(file);
      if (!idx) return undefined;
      const r = await resolveLocalComponent(name, idx, file);
      return r ? { file: r.file, node: r.node } : undefined;
    },
  };
  try {
    return await fn(resolver);
  } finally {
    reset();
    scanFileSet = new Set();
  }
}

/**
 * How far the prop-invocation proof follows a chain of local wrappers
 * (`<Page onSave>` → `<Card onSave>` → `<Pressable onPress>`). Bounded because
 * the search is a graph walk over app components and a cycle would not
 * terminate; beyond the bound the answer is "not proved", never "assume yes".
 */
const MAX_PROP_FORWARD_DEPTH = 3;

/** The props a component provably invokes, keyed by `file\0componentStart`. */
const invokedPropsCache = new Map<string, Set<string>>();

/**
 * Locate the DEFINITION of a JSX element that lives in the analyzed source:
 * declared in this file, or imported from a relative module (its default or
 * same-named export). A component from `node_modules`, or one this scan cannot
 * resolve, yields undefined — and therefore no edge.
 */
/**
 * Path aliases for the project under scan, loaded once per `scanFrameworkInvocations`.
 *
 * Real apps almost never import their own design system relatively: the shape is
 * `@/modules/ui/components/tabs`, not `../../../ui/tabs`. Without alias
 * resolution the component-prop proof stops at the first wrapper it meets and
 * every design-system component is unprovable — which is exactly what happened
 * on formbricks, where the whole `@/modules/ui/*` layer was invisible to it.
 */
let aliasConfig: AliasConfig | undefined;

/**
 * The dependency gate, for the proofs that run OUTSIDE the main scan loop.
 *
 * `propIsInvoked` terminates by asking whether any registry model applies to the
 * element a prop was handed to — and it asked WITHOUT the gate, so a project
 * with no React Native could have a prop "proven invoked" because RN's
 * unconstrained `onValueChange` matches a plain `<div>`. That is the same
 * mis-attribution `requires` exists to prevent, reached through a side door.
 * Default-open, so a caller that supplies no dependency list is unaffected.
 */
let gatedModel: (m: FrameworkInvocation) => boolean = () => true;

async function resolveLocalComponent(
  elementName: string,
  idx: FileIndex,
  file: string,
): Promise<{ file: string; node: any; ast: any; idx: FileIndex } | undefined> {
  if (!/^[A-Z]/.test(elementName)) return undefined; // lowercase = built-in element
  const local = idx.named.get(elementName);
  if (local) {
    const ast = await parseFile(file);
    return ast ? { file, node: local, ast, idx } : undefined;
  }
  const spec = idx.imports.get(elementName);
  if (!spec) return undefined;
  // A relative import, else a project ALIAS (`@/modules/ui/...`). A specifier
  // that resolves to neither is a real package, and a package's internals are
  // not the app's source to reason about.
  const target = spec.startsWith('.')
    ? await resolveRelative(file, spec)
    : aliasConfig
      ? await resolveAlias(spec, aliasConfig)
      : undefined;
  if (!target) return undefined;
  const ast = await parseFile(target);
  if (!ast) return undefined;
  const tIdx = indexFile(ast);
  const node =
    tIdx.named.get(elementName) ??
    tIdx.defaultExport.node ??
    (tIdx.defaultExport.name ? tIdx.named.get(tIdx.defaultExport.name) : undefined);
  return node ? { file: target, node, ast, idx: tIdx } : undefined;
}

/**
 * The local binding(s) through which a component reads `propName` from its
 * props: the destructured name (honouring aliases and defaults), and/or the
 * props object itself when the parameter is a plain identifier or a rest
 * element (`({ ...rest })` → `rest.onTap`).
 */
function propBindings(componentNode: any, propName: string): { direct?: string; via?: string } {
  const param = componentNode?.params?.[0];
  if (!param) return {};
  if (param.type === 'Identifier') return { via: param.name };
  if (param.type !== 'ObjectPattern') return {};
  const out: { direct?: string; via?: string } = {};
  for (const p of param.properties ?? []) {
    if (p?.type === 'RestElement' && p.argument?.type === 'Identifier') out.via = p.argument.name;
    if (p?.type !== 'ObjectProperty' || p.key?.type !== 'Identifier' || p.key.name !== propName) {
      continue;
    }
    // `{ onTap }`, `{ onTap: handler }`, `{ onTap = noop }`
    const v = p.value;
    if (v?.type === 'Identifier') out.direct = v.name;
    else if (v?.type === 'AssignmentPattern' && v.left?.type === 'Identifier') out.direct = v.left.name;
  }
  return out;
}

/**
 * Does `componentNode` provably invoke `propName`?
 *
 * Proof accepted in exactly two forms, plus one bounded chaining rule:
 *  1. a CALL of the prop — `onTap()`, `props.onTap()`, `onTap?.()`;
 *  2. the prop handed to a JSX attribute whose own model applies to that element
 *     — `<Pressable onPress={onTap}>`, where React Native's documented guarantee
 *     takes over;
 *  3. the prop handed to another LOCAL component's prop that is itself proved
 *     invoked, up to MAX_PROP_FORWARD_DEPTH.
 *
 * Everything else — stored in an object, pushed to an array, passed to an
 * unmodelled library call — is NOT proof and yields false.
 */
async function propIsInvoked(
  comp: { file: string; node: any; ast: any; idx: FileIndex },
  propName: string,
  depth: number,
  visited: Set<string>,
): Promise<boolean> {
  const key = `${comp.file}\0${comp.node?.start ?? '?'}\0${propName}`;
  if (visited.has(key)) return false; // cycle: unproven, not "assume yes"
  visited.add(key);

  const { direct, via } = propBindings(comp.node, propName);
  if (!direct && !via) return false;

  const isPropRef = (n: any): boolean => {
    if (!n) return false;
    if (direct && n.type === 'Identifier' && n.name === direct) return true;
    return (
      via !== undefined &&
      n.type === 'MemberExpression' &&
      n.object?.type === 'Identifier' &&
      n.object.name === via &&
      n.property?.type === 'Identifier' &&
      n.property.name === propName
    );
  };

  let proved = false;
  const pending: (() => Promise<void>)[] = [];

  /**
   * The package a JSX element's identifier came from.
   *
   * `<Select.Root>` after a namespace import carries its provenance on the ROOT
   * of the dotted name — the segment after the dot is the primitive's own part.
   * The main scan has always done this; this proof did not, so a wrapper
   * forwarding to any `<Namespace.Primitive>` failed to resolve even when the
   * import was right there.
   */
  const elementPackage = (n: string): string | undefined =>
    comp.idx.fromPackage.get(n) ?? comp.idx.fromPackage.get(n.split('.')[0]!);

  /**
   * Does `{...rest}` on this element carry `propName` through?
   *
   * True when the component collects a REST element (`{ className, ...props }`),
   * the prop was not destructured out by name (so it is definitionally inside
   * that rest), and the element spreads it. JSX spread passes every own
   * enumerable key, so the prop lands on the inner element as a prop.
   *
   * ORDER MATTERS: a later explicit attribute of the same name overrides the
   * spread (`<Root {...props} onValueChange={mine} />` drops the caller's
   * handler), so a spread only forwards when nothing after it takes the name.
   */
  const spreadForwards = (attrs: any[]): boolean => {
    if (!via || direct) return false; // no rest element, or pulled out by name
    let forwarded = false;
    for (const a of attrs ?? []) {
      if (a?.type === 'JSXSpreadAttribute') {
        if (a.argument?.type === 'Identifier' && a.argument.name === via) forwarded = true;
      } else if (
        a?.type === 'JSXAttribute' &&
        a.name?.type === 'JSXIdentifier' &&
        a.name.name === propName
      ) {
        forwarded = false; // an explicit value after the spread wins
      }
    }
    return forwarded;
  };

  const walk = (n: any): void => {
    if (!n || typeof n !== 'object' || proved) return;
    // (1) the prop is CALLED
    if (n.type === 'CallExpression' && isPropRef(n.callee)) {
      proved = true;
      return;
    }
    // (2)/(3) the prop is handed to another element's attribute
    if (n.type === 'JSXOpeningElement') {
      const el = jsxElementName(n.name);

      // (2b) the prop is forwarded by a REST SPREAD — the shadcn/ui shape:
      //   function Tabs({ className, ...props }) {
      //     return <TabsPrimitive.Root {...props} />;
      //   }
      // The prop never appears by name, so the attribute walk below never sees
      // it, and the whole class of design-system wrappers went unproven.
      if (spreadForwards(n.attributes ?? [])) {
        const modelled = (JSX_INVOCATION_ATTRS.get(propName) ?? []).some(
          (m) => gatedModel(m) && jsxModelAppliesTo(m, el, elementPackage),
        );
        if (modelled) {
          proved = true;
          return;
        }
        if (depth > 0) {
          pending.push(async () => {
            if (proved) return;
            const next = await resolveLocalComponent(el, comp.idx, comp.file);
            // The same prop NAME travels through a spread, unlike the explicit
            // case where the receiving attribute may be named differently.
            if (next && (await propIsInvoked(next, propName, depth - 1, visited))) proved = true;
          });
        }
      }

      for (const a of n.attributes ?? []) {
        if (a?.type !== 'JSXAttribute' || a.name?.type !== 'JSXIdentifier') continue;
        const v = a.value?.type === 'JSXExpressionContainer' ? a.value.expression : undefined;
        if (!isPropRef(v)) continue;
        const modelled = (JSX_INVOCATION_ATTRS.get(a.name.name) ?? []).some(
          (m) => gatedModel(m) && jsxModelAppliesTo(m, el, elementPackage),
        );
        if (modelled) {
          proved = true;
          return;
        }
        if (depth > 0) {
          const attrName = a.name.name;
          pending.push(async () => {
            if (proved) return;
            const next = await resolveLocalComponent(el, comp.idx, comp.file);
            if (next && (await propIsInvoked(next, attrName, depth - 1, visited))) proved = true;
          });
        }
      }
    }
    for (const k of Object.keys(n)) {
      if (proved) return;
      const ch = (n as any)[k];
      if (Array.isArray(ch)) ch.forEach(walk);
      else if (ch && typeof ch === 'object' && ch.type) walk(ch);
    }
  };
  walk(comp.node.body ?? comp.node);

  for (const p of pending) {
    if (proved) break;
    await p();
  }
  return proved;
}

/** Memoized `propIsInvoked` for one component (props are asked repeatedly). */
async function componentInvokesProp(
  comp: { file: string; node: any; ast: any; idx: FileIndex },
  propName: string,
): Promise<boolean> {
  const ck = `${comp.file}\0${comp.node?.start ?? '?'}`;
  let set = invokedPropsCache.get(ck);
  if (!set) invokedPropsCache.set(ck, (set = new Set()));
  if (set.has(propName)) return true;
  const ok = await propIsInvoked(comp, propName, MAX_PROP_FORWARD_DEPTH, new Set());
  if (ok) set.add(propName);
  return ok;
}

const parseCache = new Map<string, any>();

async function parseFile(file: string): Promise<any> {
  if (parseCache.has(file)) return parseCache.get(file);
  let ast: any;
  try {
    const code = await fs.readFile(file, 'utf8');
    ast = parse(code, { sourceType: 'module', errorRecovery: true, plugins: [...BABEL_PLUGINS] });
  } catch {
    ast = undefined; // unparseable file → contributes no edges, never an error
  }
  parseCache.set(file, ast);
  return ast;
}

/**
 * Scan the app's source files and produce every framework-mediated call edge the
 * registry justifies.
 *
 * Best-effort by contract: a file that fails to parse, a handler that cannot be
 * resolved, or a model that matches nothing simply yields no edge. The caller
 * proceeds with whatever was found — the analysis degrades to today's behaviour
 * rather than failing.
 */
export async function scanFrameworkInvocations(
  files: string[],
  /**
   * The detected entry points. Used ONLY by the `entry-default-export` model —
   * the Expo managed-workflow case, where the app registers nothing itself and
   * entry detection lands on the component file, leaving the root component with
   * no caller. Omit (or pass none) and that model simply never fires.
   */
  entryFiles: string[] = [],
  /**
   * The project's DECLARED dependencies. When given, a model whose stated
   * guarantee names packages absent from this set is skipped — see `requires`.
   * Omitted → no gating (every model applies), which keeps library callers and
   * the unit tests on the previous behaviour.
   */
  installedPackages?: ReadonlySet<string>,
  /**
   * Project root, used to load the path ALIASES the app imports its own modules
   * through (`@/modules/ui/...`). Omit and the component-prop proof simply stops
   * at an aliased wrapper, exactly as it did before — a missed edge, never a
   * wrong one.
   */
  projectPath?: string,
): Promise<FrameworkEdge[]> {
  parseCache.clear();
  invokedPropsCache.clear();
  indexCache.clear();
  moduleFileCache.clear();
  // Canonical paths throughout (`util/paths.ts`): the resolver answers in real
  // paths and the closure membership test below is a set lookup.
  const scanFiles = await canonicalPaths(files);
  scanFileSet = new Set(scanFiles);
  // Best-effort: without aliases the proof simply stops at aliased wrappers, as
  // it always did — a missed edge, never a wrong one.
  aliasConfig = projectPath ? await loadAliasConfig(projectPath).catch(() => undefined) : undefined;
  const gated = (m: FrameworkInvocation): boolean => {
    if (!installedPackages) return true;
    const need = requiredPackages(m);
    return need === undefined || need.some((pkg) => installedPackages.has(pkg));
  };
  // Share it with the proofs that run outside this loop (see `gatedModel`).
  gatedModel = gated;
  const edges: FrameworkEdge[] = [];
  const entrySet = new Set(await canonicalPaths(entryFiles));

  // The render models fire once per `createElement` call, and a compiled
  // component renders the same child many times — dedupe what they emit.
  const seenRenderEdges = new Set<string>();
  const pushRenderEdge = (
    callerNode: any,
    callerFile: string,
    target: { file: string; node: any },
    model: FrameworkInvocation,
    siteNode?: any,
  ): void => {
    const caller = spanOf(callerNode, callerFile);
    const callee = spanOf(target.node, target.file);
    if (!caller || !callee) return;
    const key =
      `${caller.file}:${caller.startLine}:${caller.startCol}>` +
      `${callee.file}:${callee.startLine}:${callee.startCol}>${model.label}`;
    if (seenRenderEdges.has(key)) return;
    seenRenderEdges.add(key);
    const site = spanOf(siteNode, callerFile);
    edges.push({ caller, callee, model, ...(site ? { site } : {}) });
  };

  for (const file of scanFiles) {
    const ast = await parseFile(file);
    if (!ast) continue;
    const idx = indexFile(ast);

    // --- the entry file's default export IS the root component ---------------
    if (entrySet.has(path.resolve(file))) {
      const rootFn =
        idx.defaultExport.node ??
        (idx.defaultExport.name ? idx.named.get(idx.defaultExport.name) : undefined);
      const moduleScope = ast.program ?? ast;
      for (const model of ENTRY_DEFAULT_EXPORT_INVOCATIONS.filter(gated)) {
        const caller = spanOf(moduleScope, file);
        const callee = spanOf(rootFn, file);
        // Only when the default export really is a function — a default-exported
        // config object is not a component and gets no edge.
        const decl = (ast.program?.body ?? []).find((n: any) => n?.type === 'ExportDefaultDeclaration');
        const site = spanOf(decl, file);
        if (rootFn && caller && callee) edges.push({ caller, callee, model, ...(site ? { site } : {}) });
      }
    }

    // The module's exported FUNCTIONS, by exported name (`default` for the default export).
    const exportedFunctions = (): { name: string; fn: any; st: any }[] => {
      const out: { name: string; fn: any; st: any }[] = [];
      for (const st of ast.program?.body ?? []) {
        if (st?.type === 'ExportNamedDeclaration' && st.declaration) {
          if (isFunctionNode(st.declaration)) out.push({ name: st.declaration.id?.name ?? '', fn: st.declaration, st });
          else if (st.declaration.type === 'VariableDeclaration')
            for (const d of st.declaration.declarations)
              if (isFunctionNode(unwrapHandler(d.init))) out.push({ name: d.id?.type === 'Identifier' ? d.id.name : '', fn: unwrapHandler(d.init), st });
        } else if (st?.type === 'ExportNamedDeclaration' && !st.source) {
          for (const sp of st.specifiers ?? []) {
            const local = sp.local?.type === 'Identifier' ? idx.named.get(sp.local.name) : undefined;
            const exported = sp.exported?.type === 'Identifier' ? sp.exported.name : sp.exported?.value;
            if (local) out.push({ name: typeof exported === 'string' ? exported : '', fn: local, st });
          }
        } else if (st?.type === 'ExportDefaultDeclaration') {
          const d = unwrapHandler(st.declaration);
          const fn = isFunctionNode(d) ? d : st.declaration?.type === 'Identifier' ? idx.named.get(st.declaration.name) : undefined;
          if (fn) out.push({ name: 'default', fn, st });
        }
      }
      return out;
    };

    // --- a 'use server' module: every exported function is a Server Function ---
    // The directive must be the module's own (a Program directive), and only
    // function exports get an edge — an exported constant is not callable.
    if ((ast.program?.directives ?? []).some((d: any) => d?.value?.value === 'use server')) {
      const caller = spanOf(ast.program ?? ast, file);
      for (const model of USE_SERVER_EXPORT_INVOCATIONS.filter(gated)) {
        for (const { fn, st } of exportedFunctions()) {
          const callee = spanOf(fn, file);
          const site = spanOf(st, file);
          if (caller && callee) edges.push({ caller, callee, model, ...(site ? { site } : {}) });
        }
      }
    }

    // --- a file Next.js runs by NAME: the function it exports is called by the server ---
    // `middleware.*` / `proxy.*` export the request interceptor (named, or the default
    // export); `instrumentation.*` exports the startup hooks. Only an ENTRY file counts:
    // entry enumeration found it at the project root or in src/ through the shared matcher
    // (`entrypoints/next-root-files.ts`), so a `lib/middleware.ts` helper gets no edge.
    const rootKind = entrySet.has(path.resolve(file)) ? nextRootFileKind(path.basename(file)) : undefined;
    if (rootKind) {
      const caller = spanOf(ast.program ?? ast, file);
      for (const model of NEXT_ROOT_FILE_EXPORT_INVOCATIONS.filter(gated)) {
        const names = model.trigger.kind === 'next-root-file-export' && model.trigger.file === rootKind ? model.trigger.exports : [];
        for (const { name, fn, st } of exportedFunctions()) {
          if (!names.includes(name)) continue;
          const callee = spanOf(fn, file);
          const site = spanOf(st, file);
          if (caller && callee) edges.push({ caller, callee, model, ...(site ? { site } : {}) });
        }
      }
    }

    // `fn` is the nearest enclosing function (or the Program) — tracked on the
    // way down, because the render models fire per call and re-deriving it from
    // the root each time (`enclosingFunctionNode`) is quadratic in file size.
    const walk = async (node: any, fn: any): Promise<void> => {
      if (!node || typeof node !== 'object') return;

      // --- JSX attribute holding a callback ---------------------------------
      // Driven from the OPENING ELEMENT, not the attribute, because the element's
      // name is half the soundness test: `onClick` on `<button>` is React DOM's
      // documented guarantee, the same attribute on `<MyComponent>` is just a prop.
      if (node.type === 'JSXOpeningElement') {
        const elementName = jsxElementName(node.name);
        // --- rendering a component that is a CALL RESULT -------------------
        // `const Page = dynamic(() => import('@acme/page')); <Page/>`. Jelly
        // models `<Page/>` as a call to whatever `Page` holds, but `Page` came
        // out of `next` (or React's `lazy`/`memo`), which it does not analyse,
        // so the render resolves to nothing. Only call-initialised bindings are
        // handled here; an ordinary component is Jelly's own JSX edge.
        if (/^[A-Z][A-Za-z0-9_$]*$/.test(elementName)) {
          const init = idx.callInits.get(elementName);
          const target = init ? await resolveWrappedComponent(init, idx, file, 0) : undefined;
          const model =
            target?.via ?? (REACT_RENDER_MODEL && gated(REACT_RENDER_MODEL) ? REACT_RENDER_MODEL : undefined);
          if (target && model) pushRenderEdge(fn, file, target, model, node);
        }
        for (const attr of node.attributes ?? []) {
          if (attr?.type !== 'JSXAttribute' || attr.name?.type !== 'JSXIdentifier') continue;
          const value =
            attr.value?.type === 'JSXExpressionContainer' ? attr.value.expression : undefined;
          if (!value) continue;
          let model = (JSX_INVOCATION_ATTRS.get(attr.name.name) ?? []).find(
            (m) => gated(m) && jsxModelAppliesTo(m, elementName, (n) =>
                // `<Select.Root>` after a namespace import: the ROOT carries the
                // provenance, the segment after the dot is the primitive's part.
                idx.fromPackage.get(n) ?? idx.fromPackage.get(n.split('.')[0]!),
              ),
          );
          // No framework guarantee covers this prop. It may still be provable:
          // if the element is a component in the ANALYZED SOURCE and that
          // component invokes the prop, the edge rests on having READ it rather
          // than on the prop's name. Only consulted when the handler itself
          // resolves, so an unprovable handler costs no component lookup.
          if (!model && resolveHandlerNode(value, idx)) {
            const comp = await resolveLocalComponent(elementName, idx, file);
            if (comp && (await componentInvokesProp(comp, attr.name.name))) {
              model = LOCAL_COMPONENT_PROP_INVOCATION;
            }
          }
          if (!model) continue;
          const handler = resolveHandlerNode(value, idx);
          if (!handler) continue;
          const callerNode = enclosingFunctionNode(ast, attr);
          const caller = spanOf(callerNode, file);
          const callee = spanOf(handler, file);
          const site = spanOf(attr, file);
          if (caller && callee) edges.push({ caller, callee, model, ...(site ? { site } : {}) });
        }
      }

      // --- callback passed to a framework registration call ------------------
      if (node.type === 'CallExpression') {
        // --- a call to one specific IMPORTED function (`import-call`) -------
        // Identified by provenance — `dynamic`, `React.createElement` and every
        // compiled spelling of them — never by the name it happens to carry.
        const sym = importedSymbolOf(node.callee, idx);
        if (sym) {
          for (const model of IMPORT_CALL_INVOCATIONS) {
            const t = model.trigger;
            if (t.kind !== 'import-call' || !gated(model)) continue;
            if (!t.specifiers.includes(sym.spec) || !t.exports.includes(sym.name)) continue;
            const arg = node.arguments?.[t.argIndex];
            if (!arg) continue;
            const target: ResolvedComponent | undefined =
              t.resolve === 'component'
                ? await resolveComponent(arg, idx, file, 0)
                : resolveCallbackTarget(arg, idx, file);
            if (target) pushRenderEdge(fn, file, target, target.via ?? model, node);
          }
        }

        const callee = node.callee;
        const method =
          callee?.type === 'MemberExpression' && callee.property?.type === 'Identifier'
            ? callee.property.name
            : callee?.type === 'Identifier'
              ? callee.name
              : undefined;
        const receiver =
          callee?.type === 'MemberExpression' && callee.object?.type === 'Identifier'
            ? callee.object.name
            : undefined;
        // `messaging().onMessage(cb)` — the receiver is the RESULT of a call, not
        // a binding, so there is no identifier to trace. The factory's own name is
        // what carries the provenance, and it is the dominant shape for the
        // Firebase modular API.
        const receiverFactory =
          callee?.type === 'MemberExpression' &&
          callee.object?.type === 'CallExpression' &&
          callee.object.callee?.type === 'Identifier'
            ? callee.object.callee.name
            : undefined;
        for (const model of (method && CALL_INVOCATION_METHODS.get(method)) ?? []) {
          const t = model.trigger;
          if (!gated(model)) continue;
          // --- callback carried by an OPTIONS-OBJECT property ---------------
          // `useQuery({ queryFn })` / `useMutation({ mutationFn, onSuccess })`.
          if (t.kind === 'call-arg-prop') {
            const propName =
              t.from?.chainRoot === true
                ? memberChainRoot(callee)
                : (receiver ?? (callee?.type === 'Identifier' ? callee.name : undefined));
            if (t.from && !(await matchesProvenance(t.from, propName, idx, file, files))) continue;
            const opts = node.arguments?.[t.argIndex];
            if (opts?.type !== 'ObjectExpression') continue;
            for (const prop of opts.properties ?? []) {
              if (prop?.key?.type !== 'Identifier' || prop.key.name !== t.prop) continue;
              // `{ queryFn }` / `{ queryFn: fn }` / `{ queryFn() {…} }`
              const handlerNode =
                prop.type === 'ObjectMethod' ? prop : resolveHandlerNode(prop.value, idx);
              if (!handlerNode) continue;
              const callerNode = enclosingFunctionNode(ast, node);
              const callerSpan = spanOf(callerNode, file);
              const calleeSpan = spanOf(handlerNode, file);
              const site = spanOf(prop, file);
              if (callerSpan && calleeSpan) {
                edges.push({ caller: callerSpan, callee: calleeSpan, model, ...(site ? { site } : {}) });
              }
            }
            continue;
          }
          if (t.kind !== 'call-arg') continue;
          // `obj` pins the receiver when the API is only meaningful on it.
          if (t.obj && receiver !== t.obj) continue;
          // `from` pins it by ORIGIN instead of by name — the receiver of a
          // member call (`store.subscribe`), or the callee itself for a bare
          // one (`handleSubmit(…)`, destructured out of `useForm()`). An origin
          // this file cannot establish (typically a prop) means no edge.
          if (t.from) {
            const byFactory =
              receiverFactory !== undefined &&
              (t.from.producers?.includes(receiverFactory) ?? false) &&
              t.from.packages.includes(idx.fromPackage.get(receiverFactory) ?? '\0');
            const byBinding =
              byFactory ||
              (await matchesProvenance(
                t.from,
                t.from.chainRoot === true
                  ? memberChainRoot(callee)
                  : (receiver ?? (callee?.type === 'Identifier' ? callee.name : undefined)),
                idx,
                file,
                files,
              ));
            if (!byBinding) continue;
          }
          const arg = node.arguments?.[t.argIndex];
          if (!arg) continue;
          // A plain callback and a component provider are resolved differently.
          // The provider resolver looks for a component BEHIND the argument
          // (`() => App`, an imported default export); pointing it at an ordinary
          // callback silently drops every inline arrow, because it searches the
          // arrow's body for a returned identifier and finds a statement instead.
          const target =
            t.resolve === 'component-provider'
              ? await resolveRootComponent(arg, idx, file)
              : resolveCallbackTarget(arg, idx, file);
          if (!target) continue;
          const callerNode = enclosingFunctionNode(ast, node);
          const callerSpan = spanOf(callerNode, file);
          const calleeSpan = spanOf(target.node, target.file);
          const site = spanOf(node, file);
          if (callerSpan && calleeSpan) {
            edges.push({ caller: callerSpan, callee: calleeSpan, model, ...(site ? { site } : {}) });
          }
        }
      }

      const inner = isFunctionNode(node) ? node : fn;
      for (const key of Object.keys(node)) {
        const child = (node as any)[key];
        if (Array.isArray(child)) {
          for (const c of child) await walk(c, inner);
        } else if (child && typeof child === 'object' && child.type) await walk(child, inner);
      }
    };

    await walk(ast.program ?? ast, ast.program ?? ast);
  }

  if (edges.length > 0) {
    const byFramework = new Map<string, number>();
    for (const e of edges) byFramework.set(e.model.framework, (byFramework.get(e.model.framework) ?? 0) + 1);
    logger.debug(
      `Framework models: ${edges.length} synthetic call edge(s) — ` +
        [...byFramework].map(([f, n]) => `${f}: ${n}`).join(', '),
    );
  }
  parseCache.clear();
  return edges;
}

/**
 * The project's declared dependencies, for the model gate above.
 *
 * Reads `dependencies` + `devDependencies` + `peerDependencies` from the
 * project's own `package.json` and, for a monorepo sub-app, from the nearest
 * ancestor manifests too — a workspace commonly hoists `react-native` or
 * `react-dom` to the root while the app itself lists only its own packages.
 *
 * Best-effort by contract: an unreadable or absent manifest returns undefined,
 * which DISABLES gating rather than gating everything away. Failing open is the
 * right direction here — the gate exists to correct attribution, and losing it
 * costs precision, whereas failing closed would silently drop every edge.
 */
export async function readDeclaredDependencies(
  projectPath: string,
): Promise<Set<string> | undefined> {
  const found = new Set<string>();
  let dir = path.resolve(projectPath);
  let sawManifest = false;
  for (let i = 0; i < 5; i++) {
    try {
      const raw = await fs.readFile(path.join(dir, 'package.json'), 'utf8');
      const pkg = JSON.parse(raw) as Record<string, Record<string, string> | undefined>;
      sawManifest = true;
      for (const field of ['dependencies', 'devDependencies', 'peerDependencies'] as const) {
        for (const name of Object.keys(pkg[field] ?? {})) found.add(name);
      }
    } catch {
      /* no manifest at this level — keep walking up */
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return sawManifest ? found : undefined;
}
