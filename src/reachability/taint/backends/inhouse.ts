/**
 * In-house lightweight data-flow backend for the taint pass — an alternative to
 * Jelly's second in-process Andersen fixpoint (the ~93% bottleneck; ~135x slower
 * than this def-use build in the spike). Selected by `MARABOU_TAINT_BACKEND=inhouse`.
 *
 * It builds a FLOW-INSENSITIVE value-flow graph directly from the app's Babel ASTs:
 *  - intra-function def-use (assignments, var decls, returns, param binding);
 *  - interprocedural edges via LOCAL callee resolution (same-file bindings) AND
 *    relative/alias-free IMPORT resolution (arg→param, return→call-result);
 *  - library / unresolved calls are TRANSPARENT (arg→call-result) — an
 *    over-approximation, exactly like the Jelly path's builtin bridges.
 *
 * Output is a `FlowGraph` (via the shared `finalizeFlowGraph`), so EVERYTHING
 * downstream — `sources.ts`, the source→sink BFS, the bridges, runtime-scoping,
 * the confirmed cut — runs unchanged. A "var" is `{ index, node }`; the
 * representative is identity (variables are unified at construction via scope
 * binding, so all reads of `x` share one node → one var).
 *
 * Over-approximation contract: every edge only ADDS flow (never hides a path), so
 * the graph can at worst over-report reachability, never emit a false not-reached.
 */
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';
import type { Node } from '@babel/types';
import { finalizeFlowGraph, type FlowGraph } from '../engine.js';
import { logger } from '../../../util/logger.js';

// @babel/traverse's CJS default is wrapped by Node's ESM interop; unwrap it and
// pin a callable type (same style as sources.ts). Visitor paths are `any` — we
// runtime-check `node.type`.
type TraverseFn = (node: Node, opts: Record<string, (p: any) => void>) => void;
const traverse = ((traverseModule as unknown as { default?: unknown }).default ??
  traverseModule) as unknown as TraverseFn;

const BABEL_PLUGINS = [
  'jsx', 'typescript', 'classProperties', 'classPrivateProperties',
  'classPrivateMethods', 'decorators-legacy', 'objectRestSpread',
  'exportDefaultFrom', 'dynamicImport',
] as const;

/** A value-flow node: an AST node with a stable index. Its representative is itself. */
interface Var {
  index: number;
  node: any;
}

const FN_TYPES = new Set(['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression', 'ObjectMethod', 'ClassMethod']);
const RESOLVE_EXTS = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.native.ts', '.native.tsx'];

/** Stamp `loc.filename` on every node so the shared `varLoc` can locate it. */
function stampFile(node: any, file: string): void {
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node)) {
    for (const c of node) stampFile(c, file);
    return;
  }
  if (typeof node.type === 'string' && node.loc && !node.loc.filename) node.loc.filename = file;
  for (const k in node) {
    if (k === 'loc' || k === 'start' || k === 'end' || k === 'range' || k === 'leadingComments' || k === 'trailingComments') continue;
    const v = node[k];
    if (v && typeof v === 'object') stampFile(v, file);
  }
}

/** Build the in-house FlowGraph over the app closure. */
export async function buildInhouseFlowGraph(appFiles: string[], _projectPath: string): Promise<FlowGraph> {
  const fileSet = new Set(appFiles.map((f) => path.resolve(f)));

  // --- var store (node → Var, identity representative) ---------------------
  const nodeToVar = new Map<any, Var>();
  const allVars: Var[] = [];
  const varOf = (node: any): Var => {
    let v = nodeToVar.get(node);
    if (!v) {
      v = { index: allVars.length, node };
      nodeToVar.set(node, v);
      allVars.push(v);
    }
    return v;
  };
  const rep = (v: any) => v; // identity — unification is done via scope bindings

  const fwd = new Map<number, Set<Var>>();
  const edge = (from: Var | undefined, to: Var | undefined): void => {
    if (!from || !to || from === to) return;
    let s = fwd.get(from.index);
    if (!s) fwd.set(from.index, (s = new Set()));
    s.add(to);
  };

  // --- pass 1: parse every file, collect exports + imports -----------------
  interface FileInfo {
    ast: any;
    /** exported name → function node (for interprocedural linking). */
    exports: Map<string, any>;
    /** local imported name → { file (resolved abs), imported name }. */
    imports: Map<string, { file: string; name: string }>;
  }
  const parsed = new Map<string, FileInfo>();

  const resolveSpecifier = (fromFile: string, spec: string): string | undefined => {
    if (!spec.startsWith('.')) return undefined; // bare import → not in app closure
    const baseAbs = path.resolve(path.dirname(fromFile), spec);
    const candidates = [
      baseAbs,
      ...RESOLVE_EXTS.map((e) => baseAbs + e),
      ...RESOLVE_EXTS.map((e) => path.join(baseAbs, 'index' + e)),
    ];
    for (const c of candidates) if (fileSet.has(path.resolve(c))) return path.resolve(c);
    return undefined;
  };

  for (const file of appFiles) {
    const abs = path.resolve(file);
    let code: string;
    try {
      code = await fs.readFile(abs, 'utf8');
    } catch {
      continue;
    }
    let ast: any;
    try {
      ast = parse(code, { sourceType: 'module', errorRecovery: true, plugins: [...BABEL_PLUGINS] });
    } catch {
      continue; // unparseable even with recovery — a surfaced gap on the Jelly path too
    }
    stampFile(ast.program, abs);
    parsed.set(abs, { ast, exports: new Map(), imports: new Map() });
  }

  // Collect exports/imports now that every file is parsed (resolution needs the set).
  for (const [abs, info] of parsed) {
    for (const stmt of info.ast.program.body) {
      if (stmt.type === 'ImportDeclaration' && typeof stmt.source?.value === 'string') {
        const target = resolveSpecifier(abs, stmt.source.value);
        if (!target) continue;
        for (const s of stmt.specifiers) {
          if (s.type === 'ImportSpecifier') {
            info.imports.set(s.local.name, { file: target, name: s.imported?.name ?? s.local.name });
          } else if (s.type === 'ImportDefaultSpecifier') {
            info.imports.set(s.local.name, { file: target, name: 'default' });
          }
        }
      } else if (stmt.type === 'ExportNamedDeclaration' && stmt.declaration) {
        const d = stmt.declaration;
        if (d.type === 'FunctionDeclaration' && d.id) info.exports.set(d.id.name, d);
        else if (d.type === 'VariableDeclaration') {
          for (const decl of d.declarations) {
            if (decl.id.type === 'Identifier' && decl.init && FN_TYPES.has(decl.init.type)) {
              info.exports.set(decl.id.name, decl.init);
            }
          }
        }
      } else if (stmt.type === 'ExportDefaultDeclaration') {
        const d = stmt.declaration;
        if (FN_TYPES.has(d.type)) info.exports.set('default', d);
      } else if (stmt.type === 'FunctionDeclaration' && stmt.id) {
        // a plain top-level function may still be default-exported elsewhere; index by name
        info.exports.set(stmt.id.name, stmt);
      }
    }
  }

  // --- pass 2: build value-flow edges per file -----------------------------
  // The value node(s) an expression's value comes from (over-approx, transparent).
  const operandVars = (node: any, scope: any): Var[] => {
    if (!node) return [];
    switch (node.type) {
      case 'Identifier': {
        const b = scope.getBinding(node.name);
        return [varOf(b ? b.identifier : node)];
      }
      case 'BinaryExpression':
        return node.operator === '+'
          ? [...operandVars(node.left, scope), ...operandVars(node.right, scope)]
          : [varOf(node)];
      case 'TemplateLiteral':
        return node.expressions.flatMap((e: any) => operandVars(e, scope));
      case 'ParenthesizedExpression':
        return operandVars(node.expression, scope);
      case 'AwaitExpression':
      case 'TSNonNullExpression':
      case 'TSAsExpression':
        return operandVars(node.expression ?? node.argument, scope);
      case 'ConditionalExpression':
        return [...operandVars(node.consequent, scope), ...operandVars(node.alternate, scope)];
      case 'LogicalExpression':
        return [...operandVars(node.left, scope), ...operandVars(node.right, scope)];
      case 'MemberExpression':
      case 'OptionalMemberExpression':
        return operandVars(node.object, scope); // property read is transparent
      case 'CallExpression':
      case 'OptionalCallExpression':
      case 'NewExpression':
        return [varOf(node)]; // the call-result node
      case 'ObjectExpression':
        return node.properties.flatMap((p: any) =>
          p.type === 'ObjectProperty' ? operandVars(p.value, scope) : p.type === 'SpreadElement' ? operandVars(p.argument, scope) : [],
        );
      case 'ArrayExpression':
        return node.elements.flatMap((e: any) => (e ? operandVars(e.type === 'SpreadElement' ? e.argument : e, scope) : []));
      default:
        return [varOf(node)];
    }
  };

  // Element-iterating array methods: the callback's Nth param IS an element of the
  // receiver array, so the receiver's taint flows into it. `reduce`/`reduceRight`
  // pass the element as the 2nd param (1st is the accumulator); the rest as the 1st.
  // Taint-transparent accessor methods NOT covered by the shared string/array
  // pass-through (finalizeFlowGraph): the receiver's taint flows to the result.
  // URL/URLSearchParams/cookies `.get`/`.getAll` — the server-request idiom.
  const RECV_TRANSPARENT_METHODS = new Set(['get', 'getAll']);

  const ARRAY_ELEM_METHODS = new Map<string, number>([
    ['map', 0], ['forEach', 0], ['filter', 0], ['find', 0], ['findLast', 0],
    ['findIndex', 0], ['some', 0], ['every', 0], ['flatMap', 0], ['sort', 0],
    ['reduce', 1], ['reduceRight', 1],
  ]);

  /** Bind a (possibly destructuring) target pattern: each leaf identifier receives
   *  the incoming source vars' taint (arrays/objects are transparent — over-approx). */
  const bindPattern = (pat: any, srcs: Var[]): void => {
    if (!pat || srcs.length === 0) return;
    if (pat.type === 'Identifier') {
      const t = varOf(pat);
      for (const s of srcs) edge(s, t);
    } else if (pat.type === 'ArrayPattern') {
      for (const el of pat.elements) if (el) bindPattern(el.type === 'RestElement' ? el.argument : el, srcs);
    } else if (pat.type === 'ObjectPattern') {
      for (const prop of pat.properties) {
        if (prop.type === 'ObjectProperty') bindPattern(prop.value, srcs);
        else if (prop.type === 'RestElement') bindPattern(prop.argument, srcs);
      }
    } else if (pat.type === 'AssignmentPattern') {
      bindPattern(pat.left, srcs);
    }
  };

  /** Resolve a call's callee to a local/imported function node, if any. */
  const resolveCallee = (callee: any, scope: any, info: FileInfo): any => {
    if (callee?.type !== 'Identifier') return undefined;
    const b = scope.getBinding(callee.name);
    if (b) {
      const d = b.path?.node;
      if (d && FN_TYPES.has(d.type)) return d;
      if (d?.type === 'VariableDeclarator' && d.init && FN_TYPES.has(d.init.type)) return d.init;
    }
    const imp = info.imports.get(callee.name);
    if (imp) return parsed.get(imp.file)?.exports.get(imp.name);
    return undefined;
  };

  for (const [, info] of parsed) {
    traverse(info.ast, {
      VariableDeclarator(p: any) {
        if (!p.node.init) return;
        if (p.node.id.type === 'Identifier') {
          const b = p.scope.getBinding(p.node.id.name);
          const target = varOf(b ? b.identifier : p.node.id);
          for (const s of operandVars(p.node.init, p.scope)) edge(s, target);
        } else {
          // `const [a, b] = tuple` / `const { x } = obj` — destructure (transparent).
          bindPattern(p.node.id, operandVars(p.node.init, p.scope));
        }
      },
      AssignmentExpression(p: any) {
        if (p.node.left.type !== 'Identifier') return;
        const b = p.scope.getBinding(p.node.left.name);
        const target = varOf(b ? b.identifier : p.node.left);
        for (const s of operandVars(p.node.right, p.scope)) edge(s, target);
      },
      ReturnStatement(p: any) {
        const fn = p.getFunctionParent();
        if (!fn || !p.node.argument) return;
        for (const s of operandVars(p.node.argument, p.scope)) edge(s, varOf(fn.node));
      },
      ArrowFunctionExpression(p: any) {
        // expression-bodied arrow: `x => expr` — expr flows to the fn's return value
        if (p.node.body && p.node.body.type !== 'BlockStatement') {
          for (const s of operandVars(p.node.body, p.scope)) edge(s, varOf(p.node));
        }
      },
      CallExpression(p: any) {
        // Element-iterating array method: `arr.map/filter/reduce((…, el) => …)` — the
        // receiver array's taint flows into the callback's element param (possibly
        // destructured). This is how `fields.reduce((f,[name,value]) => f.append(name,value))`
        // carries user input to the sink.
        const callee = p.node.callee;
        if (
          (callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression') &&
          callee.property?.type === 'Identifier' &&
          ARRAY_ELEM_METHODS.has(callee.property.name)
        ) {
          const cb = p.node.arguments[0];
          if (cb && FN_TYPES.has(cb.type)) {
            const idx = ARRAY_ELEM_METHODS.get(callee.property.name)!;
            const elemParam = cb.params?.[idx];
            if (elemParam) bindPattern(elemParam, operandVars(callee.object, p.scope));
          }
        }
        const fnNode = resolveCallee(p.node.callee, p.scope, info);
        p.node.arguments.forEach((arg: any, i: number) => {
          const srcs = operandVars(arg.type === 'SpreadElement' ? arg.argument : arg, p.scope);
          const param = fnNode?.params?.[i];
          if (param?.type === 'Identifier') {
            const t = varOf(param);
            for (const s of srcs) edge(s, t);
          } else {
            const t = varOf(p.node); // transparent: arg → call result
            for (const s of srcs) edge(s, t);
          }
        });
        if (fnNode) {
          edge(varOf(fnNode), varOf(p.node)); // return value → call result
        } else if (
          (callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression') &&
          callee.property?.type === 'Identifier' &&
          RECV_TRANSPARENT_METHODS.has(callee.property.name)
        ) {
          // Receiver → result for the taint-transparent ACCESSORS the shared
          // string/array pass-through (finalizeFlowGraph) does NOT cover: URL /
          // URLSearchParams / cookies `.get`/`.getAll`. `const q =
          // url.searchParams.get('q')` must carry `url`'s taint to `q`. Curated (NOT
          // every method) so unrelated calls (`arr.indexOf`, `.push`) don't over-taint.
          for (const s of operandVars(callee.object, p.scope)) edge(s, varOf(p.node));
        }
      },
    });
  }

  logger.debug(`in-house taint graph: ${parsed.size} files, ${allVars.length} vars, ${[...fwd.values()].reduce((n, s) => n + s.size, 0)} edges`);
  return finalizeFlowGraph(rep, allVars, fwd, undefined);
}
