import { readFileSync, statSync } from 'node:fs';
import { parseModule, traverse } from './import-extract.js';

/**
 * Human-readable names for call-graph functions — PRESENTATION ONLY.
 *
 * Jelly's call graph identifies a function by its source span and nothing else,
 * so every node reached the flow-graph page as `file:line`. A reader following a
 * chain of calls needs the NAME, and for an anonymous callback the construct that
 * holds it (`useEffect(…)`, `<Button onPress>`), which is how a developer
 * recognises a function they did not write down a name for.
 *
 * Deliberately NOT `FunctionIdentity.functionName`: that field is part of
 * `functionKey`, the cross-run identity the runtime tracer overlays on, and
 * filling it would change every key already persisted. This is a label, and
 * nothing may decide anything on it.
 *
 * Best-effort by construction: an unreadable, oversized or unparseable file, or a
 * span with no function at it, yields `undefined` and the caller falls back to
 * the location.
 */

/** Files above this are skipped — a bundled/minified dependency would cost a
 *  full parse for a label that would read `e` anyway. */
const MAX_FILE_BYTES = 2 * 1024 * 1024;
/** Longest receiver/callee text kept in a derived name. */
const MAX_TEXT = 40;

/** The name of the module-level "function" Jelly records for every file. */
export const MODULE_FUNCTION_NAME = '<module>';

type AnyNode = { type: string; [k: string]: any };

/** A function's span in JELLY's coordinates: 1-based lines AND columns. */
export interface JellySpan {
  startLine: number | null;
  startCol: number | null;
  endLine: number | null;
  endCol: number | null;
}

/**
 * Names functions by their WHOLE span, in Jelly's coordinates (Babel's columns
 * are 0-based, hence the +1 on both ends). The start alone is not enough: a
 * file whose first token is `function f() {}` starts its module and `f` at the
 * same position. One parse per file, cached for the life of the instance.
 */
export class FunctionNamer {
  private readonly byFile = new Map<string, FileIndex | null>();

  nameAt(absFile: string, span: JellySpan): string | undefined {
    const k = spanKey(span);
    return k ? this.file(absFile)?.names.get(k) : undefined;
  }

  /**
   * The function's signature as a developer reads it: `load(path, opts = {})`.
   * Parameters are written WITHOUT type annotations; a descriptive name keeps
   * its parameters apart (`<Button onPress> (event)`), and the module has none.
   */
  signatureAt(absFile: string, span: JellySpan): string | undefined {
    const k = spanKey(span);
    const f = k ? this.file(absFile) : undefined;
    const name = f?.names.get(k!);
    if (!name) return undefined;
    if (name === MODULE_FUNCTION_NAME) return name;
    const params = f!.params.get(k!) ?? '';
    return /^[\w$#.[\]]+$/.test(name) ? `${name}(${params})` : `${name} (${params})`;
  }

  /**
   * The source text inside a span (Jelly's coordinates), whitespace collapsed —
   * the text of a call site, an import. Undefined when the file cannot be read
   * or the span falls outside it.
   */
  textAt(absFile: string, span: JellySpan): string | undefined {
    const f = this.file(absFile);
    if (!f || span.startLine == null || span.startCol == null || span.endLine == null || span.endCol == null) {
      return undefined;
    }
    const from = offsetOf(f.lineStarts, span.startLine, span.startCol - 1);
    const to = offsetOf(f.lineStarts, span.endLine, span.endCol - 1);
    if (from === undefined || to === undefined || to <= from) return undefined;
    return f.code.slice(from, to).replace(/\s+/g, ' ').trim();
  }

  private file(absFile: string): FileIndex | null {
    let f = this.byFile.get(absFile);
    if (f === undefined) {
      f = indexFile(absFile);
      this.byFile.set(absFile, f);
    }
    return f;
  }
}

interface FileIndex {
  code: string;
  /** Offset of each line's first character; index 0 is line 1. */
  lineStarts: number[];
  /** span key -> name. */
  names: Map<string, string>;
  /** span key -> rendered parameter list (no parentheses). */
  params: Map<string, string>;
}

function offsetOf(lineStarts: number[], line: number, col0: number): number | undefined {
  const start = lineStarts[line - 1];
  if (start === undefined || col0 < 0) return undefined;
  return start + col0;
}

function spanKey(s: JellySpan): string | undefined {
  if (s.startLine == null || s.startCol == null || s.endLine == null || s.endCol == null) return undefined;
  return `${s.startLine}:${s.startCol}:${s.endLine}:${s.endCol}`;
}

function indexFile(absFile: string): FileIndex | null {
  let code: string;
  try {
    if (statSync(absFile).size > MAX_FILE_BYTES) return null;
    code = readFileSync(absFile, 'utf8');
  } catch {
    return null;
  }
  const lineStarts = [0];
  for (let i = 0; i < code.length; i++) if (code.charCodeAt(i) === 10) lineStarts.push(i + 1);
  const ast = parseModule(code) as AnyNode | null;
  if (!ast) return { code, lineStarts, names: new Map(), params: new Map() };

  const names = new Map<string, string>();
  const params = new Map<string, string>();
  const key = (n: AnyNode): string | undefined =>
    n.loc?.start && n.loc?.end
      ? spanKey({
          startLine: n.loc.start.line,
          startCol: n.loc.start.column + 1,
          endLine: n.loc.end.line,
          endCol: n.loc.end.column + 1,
        })
      : undefined;
  const text = (n: AnyNode): string => code.slice(n.start, n.end).replace(/\s+/g, ' ');

  // Jelly's module function is `ast.program.loc`.
  const programKey = ast.program ? key(ast.program) : undefined;
  if (programKey) names.set(programKey, MODULE_FUNCTION_NAME);

  try {
    traverse(ast, {
      Function(p: { node: AnyNode; parentPath: any }) {
        const k = key(p.node);
        if (!k || names.has(k)) return;
        const name = nameOf(p, text);
        if (!name) return;
        names.set(k, name);
        params.set(k, (p.node.params ?? []).map((q: AnyNode) => paramText(q, code)).filter(Boolean).join(', '));
      },
    });
  } catch {
    // A traversal failure leaves whatever was named so far — still correct.
  }
  return { code, lineStarts, names, params };
}

/** One parameter as written, minus its type annotation. */
function paramText(p: AnyNode, code: string): string {
  switch (p.type) {
    case 'Identifier':
      // TypeScript's `this` parameter is a type, not an argument.
      return p.name === 'this' ? '' : `${p.name}${p.optional ? '?' : ''}`;
    case 'AssignmentPattern':
      return `${paramText(p.left, code)} = ${clip(code.slice(p.right.start, p.right.end).replace(/\s+/g, ' '))}`;
    case 'RestElement':
      return `...${paramText(p.argument, code)}`;
    case 'TSParameterProperty':
      return paramText(p.parameter, code);
    default: {
      // Destructuring: its own text, cut before the annotation.
      const end = p.typeAnnotation?.start ?? p.end;
      return clip(code.slice(p.start, end).replace(/\s+/g, ' ').trim());
    }
  }
}

/** Wrappers that do not change which function a name refers to. */
const TRANSPARENT = new Set([
  'ParenthesizedExpression',
  'TSAsExpression',
  'TSSatisfiesExpression',
  'TSNonNullExpression',
  'TypeCastExpression',
]);

function nameOf(p: { node: AnyNode; parentPath: any }, text: (n: AnyNode) => string): string | undefined {
  const fn = p.node;
  // Methods carry their own key.
  if (fn.type === 'ObjectMethod' || fn.type === 'ClassMethod' || fn.type === 'ClassPrivateMethod') {
    const k = keyName(fn.key, fn.computed, text);
    if (!k) return undefined;
    const cls = enclosingClassName(p.parentPath);
    return cls ? `${cls}.${k}` : k;
  }
  if (fn.id?.type === 'Identifier') return fn.id.name;

  let parent = p.parentPath;
  while (parent && TRANSPARENT.has(parent.node.type)) parent = parent.parentPath;
  if (!parent) return undefined;
  const pn: AnyNode = parent.node;

  switch (pn.type) {
    case 'VariableDeclarator':
      return pn.id?.type === 'Identifier' ? pn.id.name : undefined;
    case 'AssignmentExpression':
      return clip(text(pn.left));
    case 'ObjectProperty':
      return keyName(pn.key, pn.computed, text);
    case 'ClassProperty':
    case 'ClassPrivateProperty': {
      const k = keyName(pn.key, pn.computed, text);
      const cls = enclosingClassName(parent.parentPath);
      return k && cls ? `${cls}.${k}` : k;
    }
    case 'ExportDefaultDeclaration':
      return 'default export';
    case 'JSXExpressionContainer': {
      const attr = parent.parentPath?.node as AnyNode | undefined;
      if (attr?.type !== 'JSXAttribute') return undefined;
      const el = parent.parentPath.parentPath?.node as AnyNode | undefined;
      const tag = el?.type === 'JSXOpeningElement' ? jsxName(el.name) : undefined;
      const a = jsxName(attr.name);
      return tag ? `<${tag} ${a}>` : `${a} handler`;
    }
    case 'CallExpression':
    case 'NewExpression': {
      // `const onSave = useCallback(() => …)` — the variable is the name a
      // developer knows it by; the hook is only the wrapper.
      let up = parent.parentPath;
      while (up && TRANSPARENT.has(up.node.type)) up = up.parentPath;
      if (up?.node.type === 'VariableDeclarator' && up.node.id?.type === 'Identifier') {
        return up.node.id.name;
      }
      if (pn.callee === fn) return undefined; // an IIFE has no better name
      return `${clip(text(pn.callee))}(…) callback`;
    }
    default:
      return undefined;
  }
}

function keyName(k: AnyNode | undefined, computed: boolean, text: (n: AnyNode) => string): string | undefined {
  if (!k) return undefined;
  if (!computed && k.type === 'Identifier') return k.name;
  if (k.type === 'StringLiteral' || k.type === 'NumericLiteral') return String(k.value);
  if (k.type === 'PrivateName') return `#${k.id.name}`;
  return `[${clip(text(k))}]`;
}

function enclosingClassName(classBodyPath: any): string | undefined {
  if (classBodyPath?.node?.type !== 'ClassBody') return undefined;
  const cls = classBodyPath?.parentPath?.node as AnyNode | undefined;
  if (!cls) return undefined;
  if (cls.id?.type === 'Identifier') return cls.id.name;
  // `const Foo = class { … }`
  const decl = classBodyPath.parentPath.parentPath?.node as AnyNode | undefined;
  return decl?.type === 'VariableDeclarator' && decl.id?.type === 'Identifier' ? decl.id.name : undefined;
}

function jsxName(n: AnyNode): string {
  if (n.type === 'JSXIdentifier') return n.name;
  if (n.type === 'JSXMemberExpression') return `${jsxName(n.object)}.${jsxName(n.property)}`;
  if (n.type === 'JSXNamespacedName') return `${n.namespace.name}:${n.name.name}`;
  return '?';
}

function clip(s: string): string {
  return s.length > MAX_TEXT ? `${s.slice(0, MAX_TEXT - 1)}…` : s;
}
