import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';
import type { Node } from '@babel/types';
import { emptyFileProbe, probeByRegex, probeVisitors, type FileProbe } from './api-usage-probe.js';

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
  /** The API-usage probe's findings for this file, when a probe was requested. */
  probe?: FileProbe;
}

// Literal import/require specifiers — the same forms across TS/Flow/JS. Used only
// as a fallback when Babel cannot parse the file at all.
const LITERAL_IMPORT_RES = [
  /(?:import|export)\b[^;{]*?\bfrom\s*['"]([^'"]+)['"]/g, // import/export … from 'x'
  /\bimport\s*['"]([^'"]+)['"]/g, // side-effect import 'x'
  /\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)/g, // import('x')
  /\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)/g, // require('x')
];
// A require(/import( whose first argument char is NOT a quote → a dynamic load.
const DYNAMIC_CALL_RE = /(?:\brequire|\bimport)\s*\(\s*(?!['")])/;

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
  if (probe) out.probe = probe;
  const ast = parseModule(code);
  if (ast === null) {
    for (const re of LITERAL_IMPORT_RES) {
      re.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = re.exec(code)) !== null) out.statics.push(m[1]!);
    }
    if (DYNAMIC_CALL_RE.test(code)) out.hasExternalDynamic = true;
    // Unparsable text: the probe falls back to a whole-word scan (over-counts, never under-counts).
    if (probe && probeNames) probeByRegex(code, probeNames, probe);
    return out;
  }
  // The probe's visitors ride on the same traversal, so the file is parsed once.
  const extra = probe && probeNames ? probeVisitors(probeNames, probe) : {};
  const importCall = extra.CallExpression;
  traverse(ast, {
    ...extra,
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
    CallExpression(p: { node: Node; parent?: Node }) {
      importCall?.(p);
      const n = p.node as Extract<Node, { type: 'CallExpression' }>;
      const callee = n.callee;
      const isRequire = callee.type === 'Identifier' && callee.name === 'require';
      const isImport = callee.type === 'Import';
      if (!isRequire && !isImport) return;
      const arg = n.arguments[0];
      if (!arg) return;
      if (arg.type === 'StringLiteral') {
        out.statics.push(arg.value);
        return;
      }
      if (arg.type === 'SpreadElement') {
        out.hasExternalDynamic = true; // require(...args) — opaque
        return;
      }
      if (isRelativeDynamicSpecifier(arg as Node)) out.hasLocalDynamic = true;
      else out.hasExternalDynamic = true;
    },
  });
  return out;
}
