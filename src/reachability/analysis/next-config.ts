import { promises as fs } from 'node:fs';
import path from 'node:path';
import { parseModule } from './import-extract.js';

/**
 * A STATIC reader of `next.config.{js,mjs,cjs,ts,mts}`: the file is parsed,
 * never executed. It answers "what literal value does key X have?" and says so
 * when it cannot know — a function export, a value computed from the
 * environment, a wrapper it cannot see through. An exposure check built on it
 * must turn every "cannot know" into `unknown`, never into a default.
 */

export type ConfigValue =
  | { kind: 'absent' }
  /** A literal (object/array/string/number/boolean/null), fully evaluated. */
  | { kind: 'literal'; value: unknown; line?: number }
  /** Present, but not a literal: `process.env.X`, a call, a variable, a spread. */
  | { kind: 'non-literal'; line?: number };

export interface NextConfig {
  /** `absent`: no config file (Next defaults apply). `unreadable`: present, not statically readable. */
  status: 'absent' | 'literal' | 'unreadable';
  /** Project-relative config file, when one exists. */
  file?: string;
  /** Why it is unreadable. */
  why?: string;
  /** The value at a dotted key path (`images.unoptimized`). On an unreadable config: non-literal. */
  get(keyPath: string): ConfigValue;
}

export const NEXT_CONFIG_FILES = ['next.config.js', 'next.config.mjs', 'next.config.cjs', 'next.config.ts', 'next.config.mts'];

const NOT_LITERAL = Symbol('not-literal');

/** Evaluate an AST node to a JS value, or NOT_LITERAL. Functions returning a literal count (rewrites()). */
function evalNode(n: any, consts: Map<string, any>, depth = 0): unknown {
  if (!n || depth > 12) return NOT_LITERAL;
  switch (n.type) {
    case 'StringLiteral':
    case 'NumericLiteral':
    case 'BooleanLiteral':
      return n.value;
    case 'NullLiteral':
      return null;
    case 'TemplateLiteral':
      return n.expressions.length === 0 ? (n.quasis[0]?.value.cooked ?? '') : NOT_LITERAL;
    case 'UnaryExpression': {
      const v = evalNode(n.argument, consts, depth + 1);
      if (v === NOT_LITERAL) return NOT_LITERAL;
      if (n.operator === '!') return !v;
      if (n.operator === '-' && typeof v === 'number') return -v;
      return NOT_LITERAL;
    }
    case 'TSAsExpression':
    case 'TSSatisfiesExpression':
    case 'TSNonNullExpression':
    case 'ParenthesizedExpression':
      return evalNode(n.expression, consts, depth + 1);
    case 'Identifier':
      return consts.has(n.name) ? evalNode(consts.get(n.name), consts, depth + 1) : n.name === 'undefined' ? undefined : NOT_LITERAL;
    case 'ArrayExpression': {
      const out: unknown[] = [];
      for (const el of n.elements) {
        if (!el || el.type === 'SpreadElement') return NOT_LITERAL;
        const v = evalNode(el, consts, depth + 1);
        if (v === NOT_LITERAL) return NOT_LITERAL;
        out.push(v);
      }
      return out;
    }
    case 'ObjectExpression': {
      const out: Record<string, unknown> = {};
      for (const p of n.properties) {
        if (p.type === 'SpreadElement') return NOT_LITERAL;
        const key = p.computed ? undefined : p.key?.type === 'Identifier' ? p.key.name : p.key?.type === 'StringLiteral' ? p.key.value : undefined;
        if (key === undefined) return NOT_LITERAL;
        // A per-key failure is recorded on the key, not on the whole object:
        // `{ images: { unoptimized: true }, env: { X: process.env.X } }` still answers `images`.
        out[key] = p.type === 'ObjectMethod' ? evalFunction(p, consts, depth + 1) : evalNode(p.value, consts, depth + 1);
      }
      return out;
    }
    case 'ArrowFunctionExpression':
    case 'FunctionExpression':
      return evalFunction(n, consts, depth + 1);
    default:
      return NOT_LITERAL;
  }
}

/** `async rewrites() { return [ … ] }` / `() => [ … ]`: the literal it returns, tagged as a function result. */
function evalFunction(fn: any, consts: Map<string, any>, depth: number): unknown {
  let ret: any;
  if (fn.body?.type === 'BlockStatement') {
    const stmts = fn.body.body;
    if (stmts.length !== 1 || stmts[0].type !== 'ReturnStatement') return NOT_LITERAL;
    ret = stmts[0].argument;
  } else ret = fn.body;
  const v = evalNode(ret, consts, depth);
  return v === NOT_LITERAL ? NOT_LITERAL : v;
}

function lineOf(n: any): number | undefined {
  return n?.loc?.start?.line;
}

/** The node the config file exports, seen through one single-argument wrapper (`withX({…})`). */
function exportedNode(ast: any, consts: Map<string, any>): { node?: any; why?: string } {
  let exported: any;
  for (const st of ast.program.body) {
    if (st.type === 'VariableDeclaration') {
      for (const d of st.declarations) if (d.id?.type === 'Identifier' && d.init) consts.set(d.id.name, d.init);
    }
    if (st.type === 'ExportDefaultDeclaration') exported = st.declaration;
    if (
      st.type === 'ExpressionStatement' &&
      st.expression.type === 'AssignmentExpression' &&
      st.expression.left.type === 'MemberExpression' &&
      st.expression.left.object?.type === 'Identifier' &&
      st.expression.left.object.name === 'module' &&
      st.expression.left.property?.name === 'exports'
    )
      exported = st.expression.right;
  }
  if (!exported) return { why: 'no default export / module.exports found' };
  let n = exported;
  for (let i = 0; i < 6; i++) {
    if (n?.type === 'Identifier' && consts.has(n.name)) {
      n = consts.get(n.name);
      continue;
    }
    if (n?.type === 'TSAsExpression' || n?.type === 'TSSatisfiesExpression' || n?.type === 'ParenthesizedExpression') {
      n = n.expression;
      continue;
    }
    // `withBundleAnalyzer(config)` / `withX(opts)(config)`: a plugin wrapper keeps the keys it is given.
    if (n?.type === 'CallExpression' && n.arguments.length === 1 && n.arguments[0].type !== 'SpreadElement') {
      n = n.arguments[0];
      continue;
    }
    break;
  }
  if (n?.type === 'ObjectExpression') return { node: n };
  if (n?.type === 'ArrowFunctionExpression' || n?.type === 'FunctionExpression' || n?.type === 'FunctionDeclaration')
    return { why: 'the config is exported as a function (computed per phase/environment)' };
  return { why: 'the exported config is not an object literal' };
}

const UNREADABLE = (file: string | undefined, why: string): NextConfig => ({
  status: 'unreadable',
  ...(file ? { file } : {}),
  why,
  get: () => ({ kind: 'non-literal' }),
});

/** Parse a config's source text. Exposed for tests. */
export function parseNextConfig(code: string, file = 'next.config.js'): NextConfig {
  const ast: any = parseModule(code);
  if (!ast) return UNREADABLE(file, 'the file could not be parsed');
  const consts = new Map<string, any>();
  const { node, why } = exportedNode(ast, consts);
  if (!node) return UNREADABLE(file, why ?? 'not readable');
  return {
    status: 'literal',
    file,
    get(keyPath: string): ConfigValue {
      let cur: any = node;
      const parts = keyPath.split('.');
      for (let i = 0; i < parts.length; i++) {
        if (cur?.type === 'Identifier' && consts.has(cur.name)) cur = consts.get(cur.name);
        if (cur?.type !== 'ObjectExpression') return { kind: 'non-literal', line: lineOf(cur) };
        let found: any;
        for (const p of cur.properties) {
          if (p.type === 'SpreadElement') return { kind: 'non-literal', line: lineOf(p) }; // the key may come from the spread
          const key = p.computed ? undefined : p.key?.type === 'Identifier' ? p.key.name : p.key?.type === 'StringLiteral' ? p.key.value : undefined;
          if (key === undefined) return { kind: 'non-literal', line: lineOf(p) };
          if (key === parts[i]) found = p;
        }
        if (!found) return { kind: 'absent' };
        if (i === parts.length - 1) {
          const v = found.type === 'ObjectMethod' ? evalFunction(found, consts, 0) : evalNode(found.value, consts);
          if (v === NOT_LITERAL || containsNotLiteral(v)) return { kind: 'non-literal', line: lineOf(found) };
          return { kind: 'literal', value: v, line: lineOf(found) };
        }
        cur = found.type === 'ObjectMethod' ? undefined : found.value;
      }
      return { kind: 'absent' };
    },
  };
}

function containsNotLiteral(v: unknown): boolean {
  if (v === NOT_LITERAL) return true;
  if (Array.isArray(v)) return v.some(containsNotLiteral);
  if (v && typeof v === 'object') return Object.values(v).some(containsNotLiteral);
  return false;
}

/** Read the project's Next config (the first of the conventional file names). */
export async function readNextConfig(projectRoot: string): Promise<NextConfig> {
  for (const f of NEXT_CONFIG_FILES) {
    let code: string;
    try {
      code = await fs.readFile(path.join(projectRoot, f), 'utf8');
    } catch {
      continue;
    }
    return parseNextConfig(code, f);
  }
  return { status: 'absent', get: () => ({ kind: 'absent' }) };
}
