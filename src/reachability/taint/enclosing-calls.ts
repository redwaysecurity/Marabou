import { fromReportPath } from '../../util/report-paths.js';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';
import type { Node } from '@babel/types';
import type { TaintPathNode } from './types.js';

// @babel/traverse's CJS default is wrapped by Node's ESM interop; unwrap it.
type TraverseFn = (ast: unknown, visitors: unknown) => void;
const traverse = ((traverseModule as unknown as { default?: unknown }).default ??
  traverseModule) as unknown as TraverseFn;

const BABEL_PLUGINS = ['jsx', 'typescript'] as const;
/** Max rendered call length before eliding — keeps flow-graph nodes compact. */
const MAX_LEN = 52;

/** One Call/`new` expression: source span + how the tainted value can appear in it. */
interface CallInfo {
  start: number;
  end: number;
  /** 1-based line of the call. */
  line: number;
  /** Names that ARE a bare argument (`fn(x)`) — the strongest submission signal. */
  directArgNames: Set<string>;
  /** Identifier names appearing anywhere in the arguments (incl. nested). */
  argNames: Set<string>;
  /** Receiver identifier for a member call `recv.method(...)` (name-based match). */
  receiver?: string;
  /** Full location range, for position-based match of call-result nodes. */
  sl: number;
  sc: number;
  el: number;
  ec: number;
}

/** Collect every identifier name appearing within an AST subtree. */
function collectIdentifiers(node: unknown, out: Set<string>): void {
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node)) {
    for (const c of node) collectIdentifiers(c, out);
    return;
  }
  const n = node as Record<string, unknown> & { type?: string; name?: string };
  if (n.type === 'Identifier' && typeof n.name === 'string') out.add(n.name);
  for (const k in n) {
    if (k === 'loc' || k === 'start' || k === 'end' || k === 'range') continue;
    if (k === 'leadingComments' || k === 'trailingComments') continue;
    const v = n[k];
    if (v && typeof v === 'object') collectIdentifiers(v, out);
  }
}

/** Collect every Call/New expression in a module. */
function collectCalls(code: string): CallInfo[] {
  let ast: unknown;
  try {
    ast = parse(code, { sourceType: 'unambiguous', errorRecovery: true, plugins: [...BABEL_PLUGINS] });
  } catch {
    return [];
  }
  const calls: CallInfo[] = [];
  const record = (n: Extract<Node, { type: 'CallExpression' | 'NewExpression' }>): void => {
    if (n.start == null || n.end == null || !n.loc) return;
    const argNames = new Set<string>();
    const directArgNames = new Set<string>();
    for (const a of n.arguments) {
      collectIdentifiers(a, argNames);
      if (a.type === 'Identifier') directArgNames.add(a.name);
    }
    let receiver: string | undefined;
    if (n.callee?.type === 'MemberExpression' && n.callee.object?.type === 'Identifier') {
      receiver = n.callee.object.name;
    }
    calls.push({
      start: n.start,
      end: n.end,
      line: n.loc.start.line,
      directArgNames,
      argNames,
      ...(receiver ? { receiver } : {}),
      sl: n.loc.start.line,
      sc: n.loc.start.column,
      el: n.loc.end.line,
      ec: n.loc.end.column,
    });
  };
  traverse(ast, {
    CallExpression(p: { node: Node }) {
      record(p.node as Extract<Node, { type: 'CallExpression' }>);
    },
    NewExpression(p: { node: Node }) {
      record(p.node as Extract<Node, { type: 'NewExpression' }>);
    },
  });
  return calls;
}

/**
 * Attach the call AND where it is. `line` on the node stays the variable's
 * declaration (Jelly's anchor); `callLine` is the use the reader actually wants
 * to open — the two differ whenever a binding is declared on one line and
 * submitted on another (`let cfg;` … `load(cfg)`).
 */
function setCall(n: TaintPathNode, code: string, c: CallInfo): void {
  n.call = renderCall(code, c);
  n.callLine = c.line;
  n.callCol = c.sc + 1; // Babel columns are 0-based; the node's `col` is 1-based
}

/** Render a call's source, whitespace-collapsed and elided to `MAX_LEN`. */
function renderCall(code: string, c: CallInfo): string {
  const s = code.slice(c.start, c.end).replace(/\s+/g, ' ').trim();
  return s.length > MAX_LEN ? `${s.slice(0, MAX_LEN - 1)}…` : s;
}

/** The variable name a node carries (its `label` is `'name'`), if any. */
function nodeName(label: string): string | undefined {
  return /^'(.+)'$/.exec(label)?.[1];
}

/** Pick, from candidate calls, the one nearest the node's line (submission ≥ line first). */
function pickNearest(cands: CallInfo[], line: number): CallInfo | undefined {
  let best: CallInfo | undefined;
  let bestScore = Infinity;
  for (const c of cands) {
    // Prefer the call on the node's own line, then the nearest one at/after it,
    // then the nearest before it (a use typically follows the binding).
    const dist = Math.abs(c.line - line);
    const score = c.line >= line ? dist : dist + 0.5;
    if (score < bestScore) {
      bestScore = score;
      best = c;
    }
  }
  return best;
}

/** Whether a 0-based (line, col) position falls within a call's range. */
function callContains(c: CallInfo, line: number, col0: number): boolean {
  const afterStart = line > c.sl || (line === c.sl && col0 >= c.sc);
  const beforeEnd = line < c.el || (line === c.el && col0 <= c.ec);
  return afterStart && beforeEnd;
}

/**
 * Enrich each data-flow node with the call the value is submitted to — "the
 * function the variable is passed to" (`handleAvatarRequest(avatarUrl)`,
 * `apiClient.get(url)`), rendered from source. Taint nodes sit at a variable's
 * BINDING site (a `const`/destructure/parameter), not the call site, so we locate
 * the call by NAME within the same file: the nearest call that takes the node's
 * variable as an argument (or, for a member call, as the receiver). Call-result
 * nodes (no name) resolve by position to the call they sit on. Best-effort: a node
 * with no matching call keeps its bare `label` (never fabricates a flow).
 */
/** `abs path → (code, parsed calls)`, cached across advisories within a run. */
export type CallsCache = Map<string, { code: string; calls: CallInfo[] } | null>;

export async function attachEnclosingCalls(
  sinks: { path: TaintPathNode[] }[],
  projectPath: string,
  cache?: CallsCache,
): Promise<void> {
  // Group nodes needing resolution by their absolute source file.
  const nodesByFile = new Map<string, TaintPathNode[]>();
  for (const s of sinks) {
    for (const n of s.path) {
      if (!n.file || n.file === '(unknown)' || n.line < 0) continue;
      const abs = fromReportPath(n.file, projectPath);
      let list = nodesByFile.get(abs);
      if (!list) nodesByFile.set(abs, (list = []));
      list.push(n);
    }
  }
  for (const [abs, nodes] of nodesByFile) {
    // Run-scoped cache: a sink path file recurs across advisories; read+parse once.
    let entry = cache?.get(abs);
    if (entry === undefined) {
      const c = await fs.readFile(abs, 'utf8').catch(() => null);
      entry = c === null ? null : { code: c, calls: collectCalls(c) };
      cache?.set(abs, entry);
    }
    if (!entry || entry.calls.length === 0) continue;
    const { code, calls } = entry;
    for (const n of nodes) {
      const name = nodeName(n.label);
      if (name) {
        // Named variable: prefer the call that takes it as a DIRECT argument
        // (`fn(x)`), then as a member-call receiver (`x.trim()`), then nested
        // (`fn(`${x}`)`) — the strongest submission signal that still matches.
        const direct = calls.filter((c) => c.directArgNames.has(name));
        const recv = calls.filter((c) => c.receiver === name);
        const nested = calls.filter((c) => c.argNames.has(name));
        const tier = direct.length ? direct : recv.length ? recv : nested;
        const hit = pickNearest(tier, n.line);
        if (hit) setCall(n, code, hit);
      } else {
        // Unnamed (a call result): the call it sits on, by position.
        const col0 = n.col - 1;
        let best: CallInfo | undefined;
        let bestSpan = Infinity;
        for (const c of calls) {
          const span = c.end - c.start;
          if (callContains(c, n.line, col0) && span < bestSpan) {
            bestSpan = span;
            best = c;
          }
        }
        if (best) setCall(n, code, best);
      }
    }
  }
}
