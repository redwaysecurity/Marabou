/**
 * The DEFINITION layer of the enriched flow graph.
 *
 * Jelly's value flow is one constraint variable per BINDING, anchored at the
 * declaration and flow-insensitive, and its edges carry no operation: the
 * solver takes `(from, to)` and nothing else, and `+` / template literals get no
 * variable at all. So the value layer can show THAT `x` reaches `y`, never WHAT
 * was done to it on the way, and `let y = x; y = y + "a"` is a single box.
 *
 * This layer re-reads the program text along the taint traces. A NODE is one
 * definition — a declaration, each later assignment (`y#1`, `y#2`), a parameter,
 * a call's result, an intermediate compound expression, the sink's argument — and
 * an EDGE is the operation written between two of them, labelled with the
 * operator, the callee and the literal operands (`· + "a"`,
 * `decodeURIComponent(·)`, `{ url: · }`). Edges along the finding's trace carry
 * a `seq`, so the order of the steps is explicit.
 *
 * SCOPE: every definition the trace passes through, plus the FULL history of
 * each binding it touches (all of its definitions and the bindings those reads
 * define), plus the direct operands of every included definition — bounded by
 * a budget that keeps whole traces first.
 *
 * SOUNDNESS: presentation only. The taint BFS, `taint.status`, verdicts and the
 * confirmed cut are computed before this runs and never read it. Where the AST
 * cannot explain a step the engine took (an approximate edge, a variable with no
 * node), a `flow` edge keeps the chain unbroken rather than inventing a reason.
 */
import { fromReportPath, toReportPath } from '../../util/report-paths.js';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';
import type { Binding, NodePath } from '@babel/traverse';
import type { Node } from '@babel/types';
import type {
  DefinitionFlowLayer,
  DefinitionNodePayload,
  DefinitionTrace,
  FlowBudget,
  FlowEdge,
  FlowNode,
  FlowProvenance,
  FlowSpan,
  NodeRole,
  TechniqueDescriptor,
  TechniqueId,
  TransformEdgeData,
  TransformOp,
} from '../../core/flow-graph.js';
import { originOf } from '../../core/flow-graph.js';
import { shortRepr, type FlowGraph } from './engine.js';
import { VF_JELLY_DESCRIPTOR, VF_JELLY_TECHNIQUE, bridgeDescriptor } from './flow-subgraph.js';
import { logger } from '../../util/logger.js';

// @babel/traverse's CJS default is wrapped by Node's ESM interop; unwrap it.
type TraverseFn = (ast: unknown, visitors: unknown) => void;
const traverse = ((traverseModule as unknown as { default?: unknown }).default ??
  traverseModule) as unknown as TraverseFn;

const BABEL_PLUGINS = ['jsx', 'typescript', 'decorators-legacy'] as const;

/** Edges derived from the program text alone (history off the engine's trace). */
export const VF_AST_TECHNIQUE: TechniqueId = 'vf.marabou.ast-definition';
const VF_AST_DESCRIPTOR: TechniqueDescriptor = {
  id: VF_AST_TECHNIQUE,
  origin: 'marabou',
  epistemics: 'modeled',
  label: 'definition from program text',
  guarantee:
    'Derived from the program text by a reaching-definition reading of the AST: the edge ' +
    'records the operation written between two definitions, not a value flow the solver ' +
    'produced. Presentation only — it never feeds a verdict or the taint status.',
};

/** The in-house def-use engine's own edges — Jelly solved nothing on that backend. */
const VF_INHOUSE_TECHNIQUE: TechniqueId = 'vf.marabou.inhouse-def-use';
const VF_INHOUSE_DESCRIPTOR: TechniqueDescriptor = {
  id: VF_INHOUSE_TECHNIQUE,
  origin: 'marabou',
  epistemics: 'modeled',
  label: 'in-house def-use value flow',
  guarantee:
    'The in-house Babel def-use engine built this edge (app-only scope); Jelly did not run ' +
    'a value-flow solve on this analysis.',
};

/** One reached sink's chain of representative variables, with the finding it belongs to. */
export interface DefinitionTraceInput {
  advisoryId: string;
  /** The sink as the taint result names it (display path + line), plus the reached argument's own location when the engine recorded one. */
  sink: { file: string; line: number; arg?: { line: number; col: number; name?: string } };
  /** Representative variable indices, source first — what `taintToAllSinks` collected. */
  vars: number[];
}

export interface DefinitionLayerOptions {
  maxNodes?: number;
  maxEdges?: number;
  maxFiles?: number;
  backend?: string;
  sinkVars?: { index: number; origin: string; label: string; meta?: Record<string, string> }[];
  sourceVars?: { index: number; taxonomy: string; label: string }[];
}

/** Node-less Jelly variables a trace may pass through; stepped over, their reason carried. */
const SKIPPABLE_KINDS = new Set(['FunctionReturnVar', 'IntermediateVar', 'ReadResultVar', 'ObjectPropertyVar']);

const MAX_TEXT = 80;
const MAX_LABEL = 60;
const MAX_OPERAND_DEPTH = 6;
const MAX_CALL_SITES = 8;

// ---------------------------------------------------------------------------
// Parsed files
// ---------------------------------------------------------------------------

interface ParsedFile {
  abs: string;
  rel: string;
  idx: number;
  code: string;
  /** `line:col` (1-based col) → every path whose node starts there, outermost first. */
  byStart: Map<string, NodePath[]>;
  /** AST node → its path, so a `Binding`'s identifier can be turned back into a path. */
  pathOf: Map<Node, NodePath>;
  program?: NodePath;
}

function collapse(s: string, max: number): string {
  const t = s.replace(/\s+/g, ' ').trim();
  return t.length > max ? `${t.slice(0, max - 1)}…` : t;
}

function rel(abs: string, projectPath: string): string {
  return toReportPath(abs, projectPath);
}

function spanOf(n: Node): FlowSpan | undefined {
  const l = n.loc;
  if (!l) return undefined;
  return {
    startLine: l.start.line,
    startCol: l.start.column + 1,
    endLine: l.end.line,
    endCol: l.end.column + 1,
  };
}

// ---------------------------------------------------------------------------
// Expression decomposition
// ---------------------------------------------------------------------------

interface Operand {
  path: NodePath;
  role?: string;
  /** Overrides the operation's op for this operand (`spread` inside an object literal). */
  op?: TransformOp;
}

interface Operation {
  op: TransformOp;
  expr: NodePath;
  operands: Operand[];
  literals: string[];
}

const TRANSPARENT = new Set([
  'ParenthesizedExpression',
  'TSAsExpression',
  'TSNonNullExpression',
  'TSTypeAssertion',
  'TSSatisfiesExpression',
  'TSInstantiationExpression',
]);

/** Step through the wrappers that change nothing about the value. */
function unwrap(p: NodePath): NodePath {
  let cur = p;
  for (let i = 0; i < 8 && TRANSPARENT.has(cur.node.type); i++) {
    const inner = cur.get('expression') as NodePath | NodePath[];
    if (Array.isArray(inner) || !inner?.node) break;
    cur = inner;
  }
  return cur;
}

function isLiteral(n: Node): boolean {
  return (
    n.type === 'StringLiteral' ||
    n.type === 'NumericLiteral' ||
    n.type === 'BooleanLiteral' ||
    n.type === 'NullLiteral' ||
    n.type === 'BigIntLiteral' ||
    n.type === 'RegExpLiteral' ||
    (n.type === 'TemplateLiteral' && n.expressions.length === 0) ||
    (n.type === 'Identifier' && n.name === 'undefined')
  );
}

/** Nodes that never carry a flowing value: a function body is not its definition. */
function isOpaqueLeaf(n: Node): boolean {
  return (
    n.type === 'ArrowFunctionExpression' ||
    n.type === 'FunctionExpression' ||
    n.type === 'ClassExpression' ||
    n.type === 'JSXElement' ||
    n.type === 'JSXFragment' ||
    n.type === 'ThisExpression' ||
    n.type === 'Super' ||
    n.type === 'Import' ||
    n.type === 'MetaProperty'
  );
}

/** Flatten `a + b + c` into its leaves (what `sources.ts#flattenPlus` does). */
function plusLeaves(p: NodePath): NodePath[] {
  const u = unwrap(p);
  if (u.node.type === 'BinaryExpression' && u.node.operator === '+') {
    return [...plusLeaves(u.get('left') as NodePath), ...plusLeaves(u.get('right') as NodePath)];
  }
  return [u];
}

function text(file: ParsedFile, n: Node): string {
  if (n.start == null || n.end == null) return '';
  return file.code.slice(n.start, n.end);
}

/**
 * One level of structure: which operation this expression performs and which
 * sub-expressions flow into it. `undefined` for a leaf (an identifier, a
 * literal, a function) — the caller decides what a leaf means.
 */
function decompose(file: ParsedFile, p0: NodePath): Operation | undefined {
  const p = unwrap(p0);
  const n = p.node as any;
  const lit = (q: NodePath): boolean => isLiteral(q.node);
  const ops: Operand[] = [];
  const literals: string[] = [];
  const pushOperand = (q: NodePath | null | undefined, role?: string, op?: TransformOp): void => {
    if (!q?.node) return;
    const u = unwrap(q);
    if (lit(u)) literals.push(collapse(text(file, u.node), 40));
    else ops.push({ path: u, ...(role ? { role } : {}), ...(op ? { op } : {}) });
  };
  switch (n.type) {
    case 'BinaryExpression': {
      if (n.operator === '+') {
        const leaves = plusLeaves(p);
        leaves.forEach((leaf, i) => pushOperand(leaf, leaves.length === 2 ? (i === 0 ? 'left' : 'right') : `operand #${i}`));
        return { op: 'plus', expr: p, operands: ops, literals };
      }
      pushOperand(p.get('left') as NodePath, 'left');
      pushOperand(p.get('right') as NodePath, 'right');
      return { op: 'binary', expr: p, operands: ops, literals };
    }
    case 'UnaryExpression':
      pushOperand(p.get('argument') as NodePath);
      return { op: 'unary', expr: p, operands: ops, literals };
    case 'TemplateLiteral': {
      (p.get('expressions') as NodePath[]).forEach((e, i) => pushOperand(e, `\${} #${i}`));
      for (const q of n.quasis ?? []) {
        const raw = q.value?.raw ?? '';
        if (raw) literals.push(collapse(JSON.stringify(raw), 40));
      }
      return { op: 'template', expr: p, operands: ops, literals };
    }
    case 'TaggedTemplateExpression':
      (p.get('quasi.expressions') as NodePath[]).forEach((e, i) => pushOperand(e, `arg #${i}`));
      return { op: 'call', expr: p, operands: ops, literals };
    case 'CallExpression':
    case 'OptionalCallExpression':
    case 'NewExpression': {
      const callee = p.get('callee') as NodePath;
      const member =
        callee.node.type === 'MemberExpression' || callee.node.type === 'OptionalMemberExpression';
      if (member) pushOperand(callee.get('object') as NodePath, 'receiver');
      (p.get('arguments') as NodePath[]).forEach((a, i) => {
        if (a.node.type === 'SpreadElement') pushOperand(a.get('argument') as NodePath, `spread arg #${i}`, 'spread');
        else pushOperand(a, `arg #${i}`);
      });
      return { op: n.type === 'NewExpression' ? 'new' : member ? 'method' : 'call', expr: p, operands: ops, literals };
    }
    case 'MemberExpression':
    case 'OptionalMemberExpression': {
      pushOperand(p.get('object') as NodePath, 'object');
      if (n.computed) {
        pushOperand(p.get('property') as NodePath, 'key');
        return { op: 'computed', expr: p, operands: ops, literals };
      }
      return { op: 'member', expr: p, operands: ops, literals };
    }
    case 'ObjectExpression': {
      for (const prop of p.get('properties') as NodePath[]) {
        const pn = prop.node as any;
        if (pn.type === 'SpreadElement') pushOperand(prop.get('argument') as NodePath, 'spread', 'spread');
        else if (pn.type === 'ObjectProperty') {
          const key = pn.computed ? '[…]' : (pn.key?.name ?? pn.key?.value ?? '?');
          pushOperand(prop.get('value') as NodePath, `key ${key}`, 'property');
        }
      }
      return { op: 'property', expr: p, operands: ops, literals };
    }
    case 'ArrayExpression': {
      (p.get('elements') as NodePath[]).forEach((e, i) => {
        if (!e?.node) return;
        if (e.node.type === 'SpreadElement') pushOperand(e.get('argument') as NodePath, 'spread', 'spread');
        else pushOperand(e, `[${i}]`, 'element');
      });
      return { op: 'element', expr: p, operands: ops, literals };
    }
    case 'SpreadElement':
      pushOperand(p.get('argument') as NodePath);
      return { op: 'spread', expr: p, operands: ops, literals };
    case 'AwaitExpression':
      pushOperand(p.get('argument') as NodePath);
      return { op: 'await', expr: p, operands: ops, literals };
    case 'YieldExpression':
      pushOperand(p.get('argument') as NodePath);
      return { op: 'return', expr: p, operands: ops, literals };
    case 'ConditionalExpression':
      pushOperand(p.get('consequent') as NodePath, 'consequent');
      pushOperand(p.get('alternate') as NodePath, 'alternate');
      return { op: 'conditional', expr: p, operands: ops, literals };
    case 'LogicalExpression':
      pushOperand(p.get('left') as NodePath, 'left');
      pushOperand(p.get('right') as NodePath, 'right');
      return { op: 'logical', expr: p, operands: ops, literals };
    case 'AssignmentExpression':
      pushOperand(p.get('right') as NodePath);
      return { op: 'assign', expr: p, operands: ops, literals };
    case 'SequenceExpression': {
      const exprs = p.get('expressions') as NodePath[];
      pushOperand(exprs[exprs.length - 1]);
      return { op: 'assign', expr: p, operands: ops, literals };
    }
    default:
      return undefined;
  }
}

/** The operation as written, with the flowing operand replaced by `·`. */
function labelFor(file: ParsedFile, op: Operation, operand: NodePath): string {
  const e = op.expr.node;
  const o = operand.node;
  if (e.start == null || e.end == null || o.start == null || o.end == null || o.start < e.start || o.end > e.end) {
    return collapse(text(file, e), MAX_LABEL);
  }
  const s = file.code.slice(e.start, o.start) + '·' + file.code.slice(o.end, e.end);
  return collapse(s, MAX_LABEL);
}

// ---------------------------------------------------------------------------
// Definitions of a binding
// ---------------------------------------------------------------------------

interface DefSite {
  version: number;
  /** The identifier being defined (a declarator id, a param, an assignment target). */
  target: NodePath;
  /** The construct that defines it — declarator, assignment, param, loop head. */
  stmt: NodePath;
  /** The expression whose value it takes, when there is one. */
  expr?: NodePath;
  /** Operation the definition performs on `expr` beyond taking its value. */
  op?: TransformOp;
  /** Pattern text for a destructuring definition (`{ a }`). */
  pattern?: string;
  kind: 'binding' | 'param';
  /** `+=`-style: the previous version is itself an operand. */
  selfRead?: boolean;
  nodeId: string;
}

interface DefSet {
  binding: Binding;
  file: ParsedFile;
  name: string;
  defs: DefSite[];
}

function controlAncestors(p: NodePath, stopAt: Node | null): NodePath[] {
  const out: NodePath[] = [];
  let cur: NodePath | null = p.parentPath;
  while (cur && cur.node !== stopAt) {
    const t = cur.node.type;
    if (
      t === 'IfStatement' ||
      t === 'SwitchStatement' ||
      t === 'ConditionalExpression' ||
      t === 'LogicalExpression' ||
      t === 'ForStatement' ||
      t === 'ForInStatement' ||
      t === 'ForOfStatement' ||
      t === 'WhileStatement' ||
      t === 'DoWhileStatement' ||
      t === 'TryStatement' ||
      t === 'CatchClause'
    ) {
      out.push(cur);
    }
    cur = cur.parentPath;
  }
  return out;
}

function isLoop(p: NodePath): boolean {
  const t = p.node.type;
  return t === 'ForStatement' || t === 'ForInStatement' || t === 'ForOfStatement' || t === 'WhileStatement' || t === 'DoWhileStatement';
}

function contains(outer: NodePath, inner: NodePath): boolean {
  const o = outer.node;
  const i = inner.node;
  return o.start != null && o.end != null && i.start != null && i.end != null && o.start <= i.start && i.end <= o.end;
}

function functionNode(p: NodePath): Node | null {
  return p.getFunctionParent()?.node ?? null;
}

/**
 * Whether `inner` sits in the part of the control construct `c` that is
 * evaluated whenever `c` is, and before the rest of it: the test of an `if` /
 * conditional / `while`, the left operand of `&&`/`||`/`??`, a `switch`
 * discriminant, a `for` init or test, the iterated expression of `for..of`/
 * `for..in`, the body or test of `do..while` (both run at least once). A
 * definition there is NOT conditional on `c` — the Babel `?.` lowering
 * `(y = o.p) === null || y === void 0 ? void 0 : y.f()` assigns `y` in the test
 * and reads it in the alternate, straight-line in evaluation order.
 */
function unconditionalPart(c: NodePath, inner: NodePath): boolean {
  const n = c.node as any;
  const i = inner.node;
  const within = (part: any): boolean =>
    !!part && part.start != null && part.end != null && i.start != null && i.end != null && part.start <= i.start && i.end <= part.end;
  switch (n.type) {
    case 'IfStatement':
    case 'ConditionalExpression':
    case 'WhileStatement':
      return within(n.test);
    case 'LogicalExpression':
      return within(n.left);
    case 'SwitchStatement':
      return within(n.discriminant);
    case 'ForStatement':
      return within(n.init) || within(n.test);
    case 'ForInStatement':
    case 'ForOfStatement':
      return within(n.right);
    case 'DoWhileStatement':
      return within(n.body) || within(n.test);
    default:
      return false;
  }
}

/** A declaration that binds nothing yet (`var x;`) — its value is `undefined` until an assignment. */
function isBareDeclaration(d: DefSite): boolean {
  return d.kind === 'binding' && !d.expr && d.stmt.isVariableDeclarator() && !d.pattern;
}

/**
 * Which definitions of a binding a READ may see.
 *
 * No CFG is built. Within the read's own function: the last definition that ends
 * before the read and is not inside a branch or loop body the read is outside of
 * is the straight-line one (a definition in the always-evaluated HEAD of such a
 * construct — an `if`/conditional test, the left of `||` — counts as outside it:
 * see {@link unconditionalPart}); definitions after it that ARE inside such a
 * body are merge candidates, as are definitions after the read inside a loop
 * that also contains it (loop-carried). Across functions (a closure, or a
 * definition made inside a callback) every definition is a candidate — except a
 * bare hoisted declaration (`var x;` in the enclosing function, the regenerator
 * and `?.` lowerings' shape) once a real definition dominates the read: it holds
 * `undefined`, which that definition has overwritten. More than one candidate is
 * reported as `merged` — the conservative reading, never a guess at one.
 */
function reachingDefs(set: DefSet, read: NodePath): { defs: DefSite[]; merged: boolean } {
  const rStart = read.node.start ?? 0;
  const rFn = functionNode(read);
  let straight: DefSite | undefined;
  const branchy: DefSite[] = [];
  const loopBack: DefSite[] = [];
  const foreign: DefSite[] = [];
  for (const d of set.defs) {
    if (functionNode(d.target) !== rFn) {
      foreign.push(d);
      continue;
    }
    const dEnd = d.stmt.node.end ?? 0;
    const dStart = d.stmt.node.start ?? 0;
    if (dEnd <= rStart) {
      const nested = controlAncestors(d.stmt, rFn).some((c) => !contains(c, read) && !unconditionalPart(c, d.stmt));
      if (nested) branchy.push(d);
      else straight = d; // later wins
    } else if (dStart > rStart || contains(d.stmt, read)) {
      // After the read, or the read sits inside the defining statement itself
      // (`y = y + "a"`): reaches only around a loop that holds both.
      if (controlAncestors(d.stmt, rFn).some((c) => isLoop(c) && contains(c, read))) loopBack.push(d);
    }
  }
  const after = (d: DefSite) => !straight || (d.stmt.node.start ?? 0) > (straight.stmt.node.start ?? 0);
  const cands: DefSite[] = [];
  const dominated = straight !== undefined && !isBareDeclaration(straight);
  if (straight) cands.push(straight);
  for (const d of branchy) if (after(d)) cands.push(d);
  for (const d of loopBack) cands.push(d);
  for (const d of foreign) if (!(dominated && isBareDeclaration(d))) cands.push(d);
  if (cands.length === 0 && set.defs[0]) cands.push(set.defs[0]);
  return { defs: cands, merged: cands.length > 1 };
}

// ---------------------------------------------------------------------------
// The builder
// ---------------------------------------------------------------------------

interface Anchor {
  varIdx: number;
  v: any;
  file?: ParsedFile;
  path?: NodePath;
  name?: string;
  type?: string;
  repr?: string;
  kind?: string;
}

interface PairMatch {
  /** Node ids on the A side the step leaves from. */
  from: string[];
  /** Node ids on the B side the step arrives at. */
  to: string[];
  /** Edge ids on the sub-path, in order. */
  edges: string[];
}

class DefinitionGraphBuilder {
  readonly nodes = new Map<string, FlowNode<DefinitionNodePayload>>();
  readonly edges = new Map<string, FlowEdge>();
  /** Adjacency over created edges, for the trace sub-path search. */
  private readonly out = new Map<string, string[]>();
  /** Source extent of every located node, so a search can be confined to a construct. */
  private readonly nodeSpan = new Map<string, { file: number; start: number; end: number }>();
  private readonly files = new Map<string, ParsedFile | null>();
  private readonly defSets = new Map<Node, DefSet>();
  private readonly byIndex = new Map<number, any>();
  private readonly historyDone = new Set<Node>();
  private readonly consumersDone = new Set<Node>();
  capped = 0;
  cappedEdges = 0;
  filesSkipped = 0;

  constructor(
    private readonly graph: FlowGraph,
    private readonly projectPath: string,
    private readonly techniques: Record<TechniqueId, TechniqueDescriptor>,
    private readonly opts: Required<Pick<DefinitionLayerOptions, 'maxNodes' | 'maxEdges' | 'maxFiles'>> &
      DefinitionLayerOptions,
  ) {
    // Every variable AND its representative: a chain's last index is the sink's
    // own variable (engine.ts `reconstruct`), the rest are representatives.
    for (const v of graph.allVars) {
      this.byIndex.set(v.index, v);
      const r = graph.rep(v);
      this.byIndex.set(r.index, r);
    }
  }

  /** The representative's index — what the engine's edge/claim keys use. */
  repIndex(varIdx: number): number {
    const v = this.byIndex.get(varIdx);
    return v ? (this.graph.rep(v).index as number) : varIdx;
  }

  // ---- files ---------------------------------------------------------------

  parseFile(abs: string): ParsedFile | undefined {
    const cached = this.files.get(abs);
    if (cached !== undefined) return cached ?? undefined;
    if (this.files.size >= this.opts.maxFiles) {
      this.filesSkipped++;
      return undefined;
    }
    let parsed: ParsedFile | null = null;
    try {
      const code = readFileSync(abs, 'utf8');
      const ast = parse(code, { sourceType: 'unambiguous', errorRecovery: true, plugins: [...BABEL_PLUGINS] });
      const file: ParsedFile = {
        abs,
        rel: rel(abs, this.projectPath),
        idx: this.files.size,
        code,
        byStart: new Map(),
        pathOf: new Map(),
      };
      traverse(ast, {
        enter(p: NodePath) {
          const n = p.node;
          file.pathOf.set(n, p);
          if (n.type === 'Program') file.program = p;
          if (!n.loc) return;
          const key = `${n.loc.start.line}:${n.loc.start.column + 1}`;
          const list = file.byStart.get(key);
          if (list) list.push(p);
          else file.byStart.set(key, [p]);
        },
      });
      parsed = file;
    } catch (err) {
      logger.debug(`definition graph: cannot parse ${abs}: ${err instanceof Error ? err.message : String(err)}`);
      parsed = null;
    }
    this.files.set(abs, parsed);
    return parsed ?? undefined;
  }

  // ---- anchors -------------------------------------------------------------

  /** The chain variable as a position in OUR parse of its file. */
  anchor(varIdx: number): Anchor {
    const v = this.byIndex.get(varIdx);
    const loc = v ? this.graph.locCache.get(v) : undefined;
    // The `dataflow` backend carries the kind as a field; a live Jelly variable
    // IS its class (`FunctionReturnVar`), and its repr is its `toString()`.
    const repr = typeof v?.repr === 'string' ? shortRepr(v.repr) : liveRepr(v);
    const kind =
      typeof v?.kind === 'string' ? v.kind : v && v.constructor?.name && v.constructor.name !== 'Object' ? v.constructor.name : undefined;
    const base: Anchor = { varIdx, v, ...(repr ? { repr } : {}), ...(kind ? { kind } : {}) };
    if (!loc) return base;
    const file = this.parseFile(loc.file);
    if (!file) return { ...base, name: loc.name, type: loc.type };
    const cands = file.byStart.get(`${loc.line}:${loc.col}`) ?? [];
    const node = getNode(v);
    const endLine: number | undefined = node?.loc?.end?.line;
    const endCol: number | undefined = node?.loc?.end?.column;
    let pick: NodePath | undefined;
    if (loc.name) pick = cands.find((c) => c.node.type === 'Identifier' && (c.node as any).name === loc.name);
    if (!pick && loc.type) pick = cands.find((c) => c.node.type === loc.type);
    if (!pick && endLine != null) {
      pick = cands.find((c) => c.node.loc?.end.line === endLine && c.node.loc?.end.column === endCol);
    }
    if (!pick) {
      // Same start, unknown shape: the outermost EXPRESSION there (a statement is
      // never a value), else whatever is there.
      pick = cands.find((c) => c.isExpression()) ?? cands[0];
    }
    // Jelly's variable for a `for (const c of dom)` statement is the ELEMENT it
    // hands to `c` on each pass; the statement itself is not a value. Anchor at
    // the iterated expression, so the step into `c` reads as the `element`
    // operation on `dom` instead of a node whose text is the whole loop.
    if (pick && (pick.isForOfStatement() || pick.isForInStatement())) pick = pick.get('right') as NodePath;
    return { ...base, file, ...(pick ? { path: pick } : {}), name: loc.name, type: loc.type };
  }

  // ---- nodes ---------------------------------------------------------------

  private canAddNode(): boolean {
    if (this.nodes.size < this.opts.maxNodes) return true;
    this.capped++;
    return false;
  }

  private addNode(
    id: string,
    payload: DefinitionNodePayload,
    provenance: FlowProvenance[],
    force = false,
    span?: { file: ParsedFile; node: Node },
  ): string | undefined {
    const existing = this.nodes.get(id);
    if (existing) return id;
    if (!force && !this.canAddNode()) return undefined;
    if (span && span.node.start != null && span.node.end != null) {
      this.nodeSpan.set(id, { file: span.file.idx, start: span.node.start, end: span.node.end });
    }
    this.nodes.set(id, {
      id,
      layer: 'definition',
      origin: originOf(provenance),
      provenance,
      roles: [],
      payload,
      expandable: false,
    });
    return id;
  }

  astProvenance(): FlowProvenance[] {
    this.techniques[VF_AST_TECHNIQUE] = VF_AST_DESCRIPTOR;
    return [{ origin: 'marabou', technique: VF_AST_TECHNIQUE, producer: 'taint/definition-graph.ts' }];
  }

  private enclosingFunctionName(p: NodePath): string | undefined {
    const fn = p.getFunctionParent();
    if (!fn) return undefined;
    const n = fn.node as any;
    if (n.id?.name) return n.id.name;
    if (n.key?.name) return n.key.name;
    const parent = fn.parentPath?.node as any;
    if (parent?.type === 'VariableDeclarator' && parent.id?.type === 'Identifier') return parent.id.name;
    if (parent?.type === 'ObjectProperty' && parent.key?.name) return parent.key.name;
    if (parent?.type === 'AssignmentExpression' && parent.left?.type === 'Identifier') return parent.left.name;
    return '<anonymous>';
  }

  private site(file: ParsedFile, n: Node, withText?: Node): DefinitionNodePayload['site'] {
    const span = spanOf(n) ?? { startLine: 0, startCol: 0, endLine: 0, endCol: 0 };
    const t = withText ? collapse(text(file, withText), MAX_TEXT) : undefined;
    return { file: file.rel, ...span, ...(t ? { text: t } : {}) };
  }

  /** A node for an intermediate expression or a call's result. */
  exprNode(file: ParsedFile, p0: NodePath, force = false): string | undefined {
    const p = unwrap(p0);
    const n = p.node;
    const id = `def:${file.idx}:${n.start ?? -1}:${n.end ?? -1}#e`;
    const isCall = n.type === 'CallExpression' || n.type === 'OptionalCallExpression' || n.type === 'NewExpression';
    const payload: DefinitionNodePayload = {
      kind: isCall ? 'call-result' : 'expression',
      ...(n.type === 'Identifier' ? { name: (n as any).name } : {}),
      version: 1,
      versions: 1,
      site: this.site(file, n, n),
      ...(this.enclosingFunctionName(p) ? { enclosingFunction: this.enclosingFunctionName(p)! } : {}),
    };
    return this.addNode(id, payload, this.astProvenance(), force, { file, node: n });
  }

  /** Is this node written inside the given construct? Unlocated nodes are not. */
  private within(id: string, file: ParsedFile, n: Node): boolean {
    const sp = this.nodeSpan.get(id);
    return !!sp && sp.file === file.idx && n.start != null && n.end != null && n.start <= sp.start && sp.end <= n.end;
  }

  /** A node for a Jelly variable with no source position, so a trace is never broken. */
  unlocatedNode(a: Anchor): string | undefined {
    const id = `def:u:${a.varIdx}`;
    return this.addNode(
      id,
      {
        kind: 'unlocated',
        version: 1,
        versions: 1,
        site: { file: '(unknown)', startLine: -1, startCol: -1, endLine: -1, endCol: -1 },
        ...(a.repr ? { repr: a.repr } : {}),
        ...(a.name ? { name: a.name } : {}),
        varIndex: a.varIdx,
      },
      this.astProvenance(),
      true,
    );
  }

  // ---- definitions of a binding -------------------------------------------

  /** All definitions of a binding, as nodes (declared once per binding). */
  defSet(file: ParsedFile, binding: Binding): DefSet | undefined {
    const key = binding.identifier;
    const have = this.defSets.get(key);
    if (have) return have;
    const name = binding.identifier.name;
    const sites: Omit<DefSite, 'version' | 'nodeId'>[] = [];

    // Definition #1: the declaration.
    const declTarget = file.pathOf.get(binding.identifier);
    if (declTarget) {
      const bp = binding.path;
      const bn = bp.node as any;
      if (bp.isVariableDeclarator()) {
        const init = bp.get('init') as NodePath;
        const isPattern = bn.id?.type !== 'Identifier';
        const loop = bp.parentPath?.parentPath;
        if (loop && (loop.node.type === 'ForOfStatement' || loop.node.type === 'ForInStatement')) {
          sites.push({ target: declTarget, stmt: loop, expr: loop.get('right') as NodePath, op: 'element', kind: 'binding', ...(isPattern ? { pattern: collapse(text(file, bn.id), 40) } : {}) });
        } else {
          sites.push({
            target: declTarget,
            stmt: bp,
            ...(init?.node ? { expr: init } : {}),
            ...(isPattern ? { op: 'destructure' as const, pattern: collapse(text(file, bn.id), 40) } : {}),
            kind: 'binding',
          });
        }
      } else if (binding.kind === 'param') {
        sites.push({ target: declTarget, stmt: bp, kind: 'param', ...(bn.type !== 'Identifier' ? { pattern: collapse(text(file, bn), 40) } : {}) });
      } else if (bp.isCatchClause()) {
        sites.push({ target: declTarget, stmt: bp, kind: 'param' });
      } else {
        // function/class declarations, imports: a leaf definition.
        sites.push({ target: declTarget, stmt: bp, kind: 'binding' });
      }
    }

    // Later definitions: every assignment to the binding.
    for (const cv of binding.constantViolations) {
      const n = cv.node as any;
      if (cv.isAssignmentExpression()) {
        const left = cv.get('left') as NodePath;
        const target = left.isIdentifier() ? left : findIdentifierIn(file, left, name);
        if (!target) continue;
        const isPattern = !left.isIdentifier();
        const opr = n.operator as string;
        sites.push({
          target,
          stmt: cv,
          expr: cv.get('right') as NodePath,
          ...(opr === '+=' ? { op: 'plus-assign' as const, selfRead: true } : opr !== '=' ? { op: 'binary' as const, selfRead: true } : {}),
          ...(isPattern ? { op: 'destructure' as const, pattern: collapse(text(file, left.node), 40) } : {}),
          kind: 'binding',
        });
      } else if (cv.isUpdateExpression()) {
        const arg = cv.get('argument') as NodePath;
        if (arg.isIdentifier()) sites.push({ target: arg, stmt: cv, op: 'unary', selfRead: true, kind: 'binding' });
      } else if (cv.isForXStatement()) {
        const left = cv.get('left') as NodePath;
        const target = left.isIdentifier() ? left : findIdentifierIn(file, left, name);
        if (target) sites.push({ target, stmt: cv, expr: cv.get('right') as NodePath, op: 'element', kind: 'binding' });
      } else if (cv.isFunctionDeclaration() || cv.isClassDeclaration()) {
        const id = cv.get('id') as NodePath;
        if (id?.node) sites.push({ target: id, stmt: cv, kind: 'binding' });
      }
    }
    if (sites.length === 0) return undefined;
    sites.sort((a, b) => (a.target.node.start ?? 0) - (b.target.node.start ?? 0));
    const defs: DefSite[] = sites.map((s, i) => ({
      ...s,
      version: i + 1,
      nodeId: `def:${file.idx}:${s.target.node.start ?? -1}#${i + 1}`,
    }));
    const set: DefSet = { binding, file, name, defs };
    this.defSets.set(key, set);
    return set;
  }

  /** Materialise the nodes of a def set (budget-aware; `force` for trace nodes). */
  ensureDefNodes(set: DefSet, force = false): void {
    for (const d of set.defs) {
      if (this.nodes.has(d.nodeId)) continue;
      const initText =
        d.expr && isLiteral(unwrap(d.expr).node) ? collapse(text(set.file, unwrap(d.expr).node), 40) : undefined;
      const payload: DefinitionNodePayload = {
        kind: d.kind,
        name: set.name,
        version: d.version,
        versions: set.defs.length,
        site: this.site(set.file, d.target.node, d.stmt.node),
        ...(this.enclosingFunctionName(d.target) ? { enclosingFunction: this.enclosingFunctionName(d.target)! } : {}),
        ...(initText ? { init: initText } : {}),
      };
      this.addNode(d.nodeId, payload, this.astProvenance(), force, { file: set.file, node: d.stmt.node });
    }
  }

  // ---- edges ---------------------------------------------------------------

  private addEdge(
    from: string,
    to: string,
    t: TransformEdgeData,
    provenance: FlowProvenance[],
    force = false,
  ): string | undefined {
    // A self edge is truthful: `y = y + "a"` inside a loop feeds its own next
    // iteration, and dropping it would hide a step the data really takes.
    if (!this.nodes.has(from) || !this.nodes.has(to)) return undefined;
    const id = `${from}=>${to}@${t.opId}`;
    const existing = this.edges.get(id);
    if (existing) return id;
    if (!force && this.edges.size >= this.opts.maxEdges) {
      this.cappedEdges++;
      return undefined;
    }
    this.edges.set(id, {
      id,
      from,
      to,
      layer: 'definition',
      origin: originOf(provenance),
      provenance,
      transform: t,
    });
    const list = this.out.get(from);
    if (list) list.push(id);
    else this.out.set(from, [id]);
    return id;
  }

  private opSite(file: ParsedFile, n: Node): TransformEdgeData['site'] {
    const span = spanOf(n);
    if (!span) return undefined;
    return { file: file.rel, ...span, text: collapse(text(file, n), MAX_TEXT) };
  }

  /**
   * Connect what flows INTO `targetId` from `exprPath`: one edge per flowing
   * operand (its reaching definitions, or an intermediate node for a compound
   * operand, recursively), labelled with the operation.
   */
  connectOperands(
    file: ParsedFile,
    exprPath: NodePath,
    targetId: string,
    provenance: FlowProvenance[],
    opOverride: { op?: TransformOp; pattern?: string; stmt?: NodePath } = {},
    depth = 0,
    force = false,
  ): void {
    const p = unwrap(exprPath);
    const operation = decompose(file, p);
    const stmtNode = opOverride.stmt?.node ?? p.node;
    if (!operation) {
      // A leaf: an identifier read is a plain copy (or the destructuring/loop op
      // the definition performs on it); a literal flows nothing.
      if (p.isIdentifier()) {
        const binding = p.scope.getBinding(p.node.name);
        if (!binding) return;
        const set = this.defSet(file, binding);
        if (!set) return;
        this.ensureDefNodes(set, force);
        const { defs, merged } = reachingDefs(set, p);
        const opId = `op:${file.idx}:${stmtNode.start ?? -1}`;
        const op = opOverride.op ?? 'assign';
        const label =
          op === 'assign'
            ? 'pass-through'
            : op === 'destructure'
              ? `${opOverride.pattern ?? '{…}'} = ·`
              : op === 'element'
                ? 'for (… of ·)'
                : // `y += x`, `y -= x`: the statement with the operand as `·`.
                  labelFor(file, { op, expr: opOverride.stmt ?? p, operands: [], literals: [] }, p);
        for (const d of defs) {
          this.addEdge(
            d.nodeId,
            targetId,
            { op, label, opId, ...(merged ? { merged: true } : {}), site: this.opSite(file, stmtNode) },
            provenance,
            force,
          );
        }
      }
      return;
    }
    const opId = `op:${file.idx}:${operation.expr.node.start ?? -1}:${operation.expr.node.end ?? -1}`;
    for (const operand of operation.operands) {
      const u = operand.path;
      const op = opOverride.op === 'destructure' ? 'destructure' : (operand.op ?? operation.op);
      const base: TransformEdgeData = {
        op,
        label: opOverride.op === 'destructure' ? `${opOverride.pattern ?? '{…}'} = ${labelFor(file, operation, u)}` : labelFor(file, operation, u),
        ...(operation.literals.length ? { literals: operation.literals } : {}),
        ...(operand.role ? { role: operand.role } : {}),
        opId,
        site: this.opSite(file, operation.expr.node),
      };
      if (u.isIdentifier()) {
        const binding = u.scope.getBinding(u.node.name);
        if (!binding) continue; // a global (`JSON`, `window`) carries no definition of its own
        const set = this.defSet(file, binding);
        if (!set) continue;
        this.ensureDefNodes(set, force);
        const { defs, merged } = reachingDefs(set, u);
        for (const d of defs) this.addEdge(d.nodeId, targetId, { ...base, ...(merged ? { merged: true } : {}) }, provenance, force);
        continue;
      }
      if (isOpaqueLeaf(u.node) || isLiteral(u.node)) continue;
      const mid = this.exprNode(file, u, force);
      if (!mid) continue;
      this.addEdge(mid, targetId, base, provenance, force);
      if (depth < MAX_OPERAND_DEPTH) this.connectOperands(file, u, mid, provenance, {}, depth + 1, force);
    }
  }

  /** Every definition of a binding, with the operands each one takes. */
  bindingHistory(set: DefSet, force = false): void {
    if (this.historyDone.has(set.binding.identifier)) return;
    this.historyDone.add(set.binding.identifier);
    this.ensureDefNodes(set, force);
    for (const d of set.defs) {
      if (!this.nodes.has(d.nodeId)) continue;
      if (d.selfRead) {
        // `y += a` / `y++`: the previous version is an operand too.
        const prev = set.defs.filter((x) => x.version < d.version).pop();
        if (prev) {
          const n = d.stmt.node as any;
          const label = d.op === 'unary' ? collapse(text(set.file, n), MAX_LABEL) : `· ${n.operator ?? '+='} ${collapse(text(set.file, n.right), 30)}`;
          this.addEdge(
            prev.nodeId,
            d.nodeId,
            { op: d.op ?? 'plus-assign', label, role: 'previous value', opId: `op:${set.file.idx}:${n.start ?? -1}:self`, site: this.opSite(set.file, n) },
            this.astProvenance(),
            force,
          );
        }
      }
      if (d.expr) {
        const over =
          d.op === 'destructure'
            ? { op: 'destructure' as const, pattern: d.pattern, stmt: d.stmt }
            : d.op === 'element'
              ? { op: 'element' as const, stmt: d.stmt }
              : d.selfRead && d.op
                ? { op: d.op, stmt: d.stmt }
                : { stmt: d.stmt };
        this.connectOperands(set.file, d.expr, d.nodeId, this.astProvenance(), over, 0, force);
      } else if (d.kind === 'param') {
        this.localCallSites(set, d, force);
      }
    }
  }

  /** Arguments handed to a parameter at the function's call sites in the same file. */
  private localCallSites(set: DefSet, d: DefSite, force: boolean): void {
    const fn = d.target.getFunctionParent();
    if (!fn) return;
    const idx = paramIndex(fn, d.target);
    if (idx < 0) return;
    const fnName = functionBindingName(fn);
    if (!fnName) return;
    const fb = fn.scope.parent?.getBinding(fnName) ?? fn.scope.getBinding(fnName);
    if (!fb) return;
    let n = 0;
    for (const ref of fb.referencePaths) {
      if (n >= MAX_CALL_SITES) break;
      const call = ref.parentPath;
      if (!call || !(call.isCallExpression() || call.isNewExpression()) || (call.node as any).callee !== ref.node) continue;
      const arg = (call.get('arguments') as NodePath[])[idx];
      if (!arg?.node) continue;
      n++;
      this.paramEdge(set.file, call, arg, idx, d, this.astProvenance(), force);
    }
  }

  /** `arg` of `call` flows into parameter `d`. */
  private paramEdge(
    file: ParsedFile,
    call: NodePath,
    arg: NodePath,
    idx: number,
    d: DefSite,
    provenance: FlowProvenance[],
    force: boolean,
  ): string[] {
    const callee = collapse(text(file, (call.node as any).callee), 30);
    const t: TransformEdgeData = {
      op: 'param',
      label: 'parameter binding',
      role: `arg #${idx} → param #${idx} of ${callee}(…)`,
      opId: `op:${file.idx}:${call.node.start ?? -1}:param${idx}`,
      site: this.opSite(file, call.node),
    };
    const u = unwrap(arg);
    const made: string[] = [];
    if (u.isIdentifier()) {
      const b = u.scope.getBinding(u.node.name);
      const set = b ? this.defSet(file, b) : undefined;
      if (set) {
        this.ensureDefNodes(set, force);
        const { defs, merged } = reachingDefs(set, u);
        for (const s of defs) {
          const e = this.addEdge(s.nodeId, d.nodeId, { ...t, ...(merged ? { merged: true } : {}) }, provenance, force);
          if (e) made.push(e);
        }
        return made;
      }
    }
    if (isLiteral(u.node) || isOpaqueLeaf(u.node)) return made;
    const mid = this.exprNode(file, u, force);
    if (!mid) return made;
    const e = this.addEdge(mid, d.nodeId, t, provenance, force);
    if (e) made.push(e);
    this.connectOperands(file, u, mid, provenance, {}, 1, force);
    return made;
  }

  /** Reads of a binding that DEFINE another binding (or feed a local parameter). */
  consumers(set: DefSet): void {
    if (this.consumersDone.has(set.binding.identifier)) return;
    this.consumersDone.add(set.binding.identifier);
    for (const ref of set.binding.referencePaths) {
      if (this.nodes.size >= this.opts.maxNodes) return;
      const ctx = definingContext(ref);
      if (!ctx) continue;
      if (ctx.kind === 'binding') {
        const b = ctx.target.scope.getBinding((ctx.target.node as any).name);
        const cset = b ? this.defSet(set.file, b) : undefined;
        if (cset) this.bindingHistory(cset);
      } else if (ctx.kind === 'pattern') {
        // Every leaf of the pattern is a binding this read defines.
        const leaves: NodePath[] = [];
        ctx.pattern.traverse({
          Identifier(q: NodePath) {
            const parent = q.parentPath?.node as any;
            if (parent?.type === 'ObjectProperty' && parent.key === q.node && !parent.computed && parent.value !== q.node) return;
            leaves.push(q);
          },
        } as any);
        for (const leaf of leaves) {
          const b = leaf.scope.getBinding((leaf.node as any).name);
          const cset = b && b.identifier === leaf.node ? this.defSet(set.file, b) : undefined;
          if (cset) this.bindingHistory(cset);
        }
      } else {
        const callee = (ctx.call.node as any).callee;
        const fnBinding = callee?.type === 'Identifier' ? ctx.call.scope.getBinding(callee.name) : undefined;
        const fnPath = fnBinding?.path;
        const fn = fnPath && (fnPath.isFunction() ? fnPath : fnPath.isVariableDeclarator() ? (fnPath.get('init') as NodePath) : undefined);
        if (!fn || !fn.isFunction()) continue;
        const param = (fn.get('params') as NodePath[])[ctx.index];
        const pid = param && (param.isIdentifier() ? param : param.isAssignmentPattern() ? (param.get('left') as NodePath) : undefined);
        if (!pid?.isIdentifier()) continue;
        const pb = pid.scope.getBinding(pid.node.name);
        const pset = pb ? this.defSet(set.file, pb) : undefined;
        if (pset) this.bindingHistory(pset);
      }
    }
  }

  // ---- trace ---------------------------------------------------------------

  /** Node ids an anchor stands for (all versions of a binding, else its own node). */
  anchorNodes(a: Anchor, force: boolean): { ids: string[]; set?: DefSet } {
    if (!a.file || !a.path) {
      const id = this.unlocatedNode(a);
      return { ids: id ? [id] : [] };
    }
    const p = a.path;
    if (p.isIdentifier()) {
      const binding = p.scope.getBinding(p.node.name);
      const set = binding ? this.defSet(a.file, binding) : undefined;
      if (set) {
        this.bindingHistory(set, force);
        return { ids: set.defs.map((d) => d.nodeId).filter((id) => this.nodes.has(id)), set };
      }
    }
    // An expression that IS a binding's defining expression stands for that definition.
    const owner = definingContext(p, true);
    if (owner && owner.kind === 'binding') {
      const b = owner.target.scope.getBinding((owner.target.node as any).name);
      const set = b ? this.defSet(a.file, b) : undefined;
      const d = set?.defs.find((x) => x.target.node === owner.target.node);
      if (set && d) {
        this.bindingHistory(set, force);
        return { ids: this.nodes.has(d.nodeId) ? [d.nodeId] : [], set };
      }
    }
    const id = this.exprNode(a.file, p, force);
    if (id) this.connectOperands(a.file, p, id, this.astProvenance(), {}, 0, force);
    return { ids: id ? [id] : [] };
  }

  /** Shortest sub-path over created edges from any of `from` to any of `to`. */
  findPath(from: string[], to: string[], through?: (id: string) => boolean): string[] | undefined {
    const target = new Set(to);
    if (from.some((f) => target.has(f))) return [];
    const parent = new Map<string, string | null>();
    const via = new Map<string, string>();
    const q: string[] = [];
    for (const f of from) {
      if (!parent.has(f)) {
        parent.set(f, null);
        q.push(f);
      }
    }
    for (let i = 0; i < q.length; i++) {
      const cur = q[i]!;
      for (const eid of this.out.get(cur) ?? []) {
        const e = this.edges.get(eid)!;
        if (parent.has(e.to)) continue;
        parent.set(e.to, cur);
        via.set(e.to, eid);
        if (target.has(e.to)) return this.unwind(e.to, parent, via);
        if (through && !through(e.to)) continue;
        q.push(e.to);
      }
    }
    return undefined;
  }

  /**
   * The edges between where a hop's flow ENTERED it and each node it LEAVES
   * from — `y#1 → y#2` when the chain passes through `y` and the sink reads the
   * second version; one path per exit, so a merge (`y#1` and `y#2` both reaching
   * the read) is covered to every version.
   */
  internalPaths(entry: string[], exits: string[]): string[] {
    const out: string[] = [];
    const seen = new Set<string>();
    for (const x of exits) {
      if (entry.includes(x)) continue;
      const sub = this.findPath(entry, [x], (id) => {
        const n = this.nodes.get(id);
        return !!n && n.payload.kind !== 'sink-arg';
      });
      for (const eid of sub ?? []) {
        if (seen.has(eid)) continue;
        seen.add(eid);
        out.push(eid);
      }
    }
    return out;
  }

  private unwind(end: string, parent: Map<string, string | null>, via: Map<string, string>): string[] {
    const out: string[] = [];
    let cur: string | null = end;
    while (cur && parent.get(cur) != null) {
      out.unshift(via.get(cur)!);
      cur = parent.get(cur)!;
    }
    return out;
  }

  /**
   * Attach the engine's reason to an edge the text explained. The generic
   * "read from the program text" tag gives way to it; a reason another trace
   * already attached is kept — two chains may legitimately cross one edge.
   */
  private attachProvenance(eid: string, provenance: FlowProvenance[]): void {
    const e = this.edges.get(eid);
    if (!e) return;
    e.provenance = dedupeProv([...e.provenance.filter((p) => p.technique !== VF_AST_TECHNIQUE), ...provenance]);
    e.origin = originOf(e.provenance);
  }

  /** The engine's own reason for a trace step: Jelly's edge, a bridge, or the in-house engine. */
  pairProvenance(a: number, b: number): FlowProvenance[] {
    const claims = this.graph.bridgeKind.get(`${this.repIndex(a)}->${this.repIndex(b)}`) ?? [];
    const provenance: FlowProvenance[] = [];
    const observed = claims.length === 0 || claims.some((c) => c.corroborated);
    if (observed) {
      if (this.opts.backend === 'inhouse') {
        this.techniques[VF_INHOUSE_TECHNIQUE] = VF_INHOUSE_DESCRIPTOR;
        provenance.push({ origin: 'marabou', technique: VF_INHOUSE_TECHNIQUE, producer: 'taint/backends/inhouse.ts' });
      } else {
        this.techniques[VF_JELLY_TECHNIQUE] = VF_JELLY_DESCRIPTOR;
        provenance.push({ origin: 'jelly', technique: VF_JELLY_TECHNIQUE });
      }
    }
    for (const c of claims) {
      const d = bridgeDescriptor(c.technique);
      this.techniques[d.id] = d;
      provenance.push({
        origin: 'marabou',
        technique: d.id,
        producer: 'taint/engine.ts#addBridgeEdge',
        ...(c.corroborated ? { corroborated: true } : {}),
      });
    }
    return provenance;
  }

  /**
   * One step of the engine's chain, A → B, as definition-layer edges.
   *
   * B's own history is built first, so the operation that defines B from A is
   * already an edge when it is written in the program text; the step is then the
   * shortest path from A's nodes to B's through intermediate expressions. When
   * the text does not explain the step — an argument reaching a parameter, a
   * return reaching a call result, an approximate or node-less edge — one edge
   * is added for it, labelled as precisely as the AST allows, never omitted.
   */
  step(a: Anchor, b: Anchor, provenance: FlowProvenance[]): PairMatch | undefined {
    const A = this.anchorNodes(a, true);
    const B = this.anchorNodes(b, true);
    if (A.ids.length === 0 || B.ids.length === 0) return undefined;
    // Intermediate nodes must be written INSIDE B's defining construct: the step
    // is one engine edge, and the text that explains it is the expression that
    // defines B — not an arbitrary walk through unrelated history.
    const region: Node[] = B.set
      ? B.set.defs.map((d) => d.stmt.node)
      : b.path
        ? [unwrap(b.path).node]
        : [];
    const isMid = (id: string) => {
      const n = this.nodes.get(id);
      if (!n || !(n.payload.kind === 'expression' || n.payload.kind === 'call-result')) return false;
      return !!b.file && region.some((r) => this.within(id, b.file!, r));
    };
    const found = this.findPath(A.ids, B.ids, isMid);
    if (found && found.length > 0) {
      // A merge is several edges of ONE operation; the search returns one path,
      // so the siblings that also leave from A are gathered — otherwise a trace
      // built after another already drew them would show one reaching definition.
      const last = this.edges.get(found[found.length - 1]!)!;
      const siblings = [...this.edges.values()]
        .filter(
          (e) =>
            e.id !== last.id &&
            e.to === last.to &&
            e.transform?.opId === last.transform?.opId &&
            e.transform?.merged &&
            A.ids.includes(e.from) &&
            !found.includes(e.id),
        )
        .map((e) => e.id);
      const all = [...found, ...siblings];
      for (const eid of all) this.attachProvenance(eid, provenance);
      const first = this.edges.get(found[0]!)!;
      return { from: [first.from, ...siblings.map((id) => this.edges.get(id)!.from)], to: [last.to], edges: all };
    }
    if (found && found.length === 0) return { from: A.ids, to: B.ids, edges: [] };

    // Not written as one expression: classify the step from the two endpoints.
    const made: string[] = [];
    const fromIds = A.set ? this.exitVersions(A) : A.ids;
    const toId = B.set ? B.set.defs[0]!.nodeId : B.ids[0]!;

    // argument → parameter
    if (b.file && b.path && B.set && B.set.defs[0]?.kind === 'param' && a.file) {
      const fn = B.set.defs[0].target.getFunctionParent();
      const idx = fn ? paramIndex(fn, B.set.defs[0].target) : -1;
      if (idx >= 0) {
        const reads = A.set ? A.set.binding.referencePaths : a.path ? [a.path] : [];
        for (const r of reads) {
          const call = argumentCall(r);
          if (!call || call.index !== idx) continue;
          if (fn && !calleeMayBe(call.call, fn)) continue;
          made.push(...this.paramEdge(a.file, call.call, call.arg, idx, B.set.defs[0], provenance, true));
        }
        if (made.length) return { from: made.map((e) => this.edges.get(e)!.from), to: [toId], edges: made };
      }
    }
    // return → call result: A leaves its function through a `return` (or an
    // arrow's expression body) and B is what the call evaluated to.
    if (a.file && a.path && b.path) {
      const bNode = unwrap(b.path).node;
      const bIsCall =
        bNode.type === 'CallExpression' || bNode.type === 'OptionalCallExpression' || bNode.type === 'NewExpression' || B.set !== undefined;
      if (bIsCall) {
        // Which function's result B is: the callee of B's own call, or of the
        // call that defines B. A `return` in any OTHER function is not this step.
        const bCall = callOf(b.path, B.set);
        const reads = A.set ? A.set.binding.referencePaths : [a.path];
        for (const r of reads) {
          const rc = returnContext(r);
          if (!rc) continue;
          const retFn = rc.ret.isArrowFunctionExpression() ? rc.ret : rc.ret.getFunctionParent();
          if (!retFn || !bCall || !callInvokes(bCall, retFn)) continue;
          const fnName = this.enclosingFunctionName(r) ?? 'function';
          const t: TransformEdgeData = {
            op: 'return',
            label: `return from ${fnName}(…)`,
            opId: `op:${a.file.idx}:${rc.ret.node.start ?? -1}:return`,
            site: this.opSite(a.file, rc.ret.node),
          };
          const arg = unwrap(rc.arg);
          if (arg.node === unwrap(r).node || arg.node === r.node) {
            // `return p` — straight from the definitions the read sees.
            const from = A.set ? reachingDefs(A.set, r).defs.map((d) => d.nodeId) : fromIds;
            for (const f of from) {
              const e = this.addEdge(f, toId, t, provenance, true);
              if (e) made.push(e);
            }
          } else {
            // `return p.trim()` — the returned expression is a node of its own,
            // fed by the read, and IT is what the call evaluates to.
            const mid = this.exprNode(a.file, arg, true);
            if (!mid) continue;
            this.connectOperands(a.file, arg, mid, this.astProvenance(), {}, 1, true);
            const retFile = a.file;
            const sub =
              this.findPath(A.ids, [mid], (id) => {
                const n = this.nodes.get(id);
                return !!n && (n.payload.kind === 'expression' || n.payload.kind === 'call-result') && this.within(id, retFile, arg.node);
              }) ?? [];
            for (const eid of sub) this.attachProvenance(eid, provenance);
            const e = this.addEdge(mid, toId, t, provenance, true);
            made.push(...sub);
            if (e) made.push(e);
          }
          if (made.length) break;
        }
        if (made.length) {
          const first = this.edges.get(made[0]!)!;
          return { from: [first.from], to: [toId], edges: made };
        }
      }
    }
    // Mutation of B through a method or a property write (`arr.push(x)`,
    // `cfg.url = x`): not a definition of B in the text, but an operation on it.
    if (B.set && a.file && A.set) {
      for (const r of A.set.binding.referencePaths) {
        const mut = mutationOf(r, B.set.binding);
        if (!mut) continue;
        const u = unwrap(r);
        const { defs, merged } = reachingDefs(A.set, u);
        const t: TransformEdgeData = {
          op: mut.kind === 'property' ? 'property' : 'element',
          label: labelFor(a.file, { op: mut.kind === 'property' ? 'property' : 'element', expr: mut.site, operands: [], literals: [] }, u),
          ...(mut.role ? { role: mut.role } : {}),
          opId: `op:${a.file.idx}:${mut.site.node.start ?? -1}:${mut.site.node.end ?? -1}`,
          ...(merged ? { merged: true } : {}),
          site: this.opSite(a.file, mut.site.node),
        };
        for (const d of defs) {
          const e = this.addEdge(d.nodeId, toId, t, provenance, true);
          if (e) made.push(e);
        }
      }
      if (made.length) return { from: made.map((e) => this.edges.get(e)!.from), to: [toId], edges: made };
    }
    // A bridge the text could not be re-read for, else Jelly's own unexplained edge.
    // When that edge lands in an expression reading a FIELD (`this.data.slice(…)`,
    // the shape of a value stored by a constructor and read by a method, which
    // Jelly carries through the object's property variable), name the field: the
    // reader then knows to look for the write, instead of a bare "value flow".
    const bridge = provenance.find((p) => p.technique.startsWith('vf.marabou.') && p.technique !== VF_AST_TECHNIQUE);
    const field = !bridge && b.path ? fieldReadIn(unwrap(b.path)) : undefined;
    const label = bridge
      ? `${bridge.technique.slice('vf.marabou.'.length).replace(/-/g, ' ')}${b.path && b.file ? `: ${collapse(text(b.file, unwrap(b.path).node), 40)}` : ''}`
      : this.opts.backend === 'inhouse'
        ? 'value flow (def-use)'
        : `value flow (Jelly)${a.repr && !a.path ? ` via ${a.repr}` : ''}${field ? ` into a read of ${field}` : ''}`;
    const t: TransformEdgeData = {
      op: bridge ? 'bridge' : 'flow',
      label,
      ...(field ? { role: 'field' } : {}),
      opId: `op:pair:${a.varIdx}->${b.varIdx}`,
      ...(b.file && b.path ? { site: this.opSite(b.file, unwrap(b.path).node) } : {}),
    };
    for (const f of fromIds) {
      const e = this.addEdge(f, toId, t, provenance, true);
      if (e) made.push(e);
    }
    return made.length ? { from: fromIds, to: [toId], edges: made } : undefined;
  }

  /** The node at a recorded argument location: the named identifier there, else the outermost expression. */
  private argAt(file: ParsedFile, arg: { line: number; col: number; name?: string }): NodePath | undefined {
    const cands = file.byStart.get(`${arg.line}:${arg.col}`) ?? [];
    return (
      (arg.name ? cands.find((c) => c.isIdentifier() && (c.node as any).name === arg.name) : undefined) ??
      cands.find((c) => c.isExpression()) ??
      cands[0]
    );
  }

  /** Where a binding's flow LEAVES: its last definition in source order. */
  private exitVersions(A: { ids: string[]; set?: DefSet }): string[] {
    if (!A.set) return A.ids;
    const last = [...A.set.defs].reverse().find((d) => this.nodes.has(d.nodeId));
    return last ? [last.nodeId] : A.ids;
  }

  /**
   * The value as handed to the vulnerable call: one node, fed by the last hop.
   *
   * Handing a value to a call does not change it, so the edge INTO this node is
   * a pass-through (`=`) whose role says where the value goes (`arg #1 of
   * client.get(resourcePath, ·)`); the call itself consumes the value and is not
   * drawn as an operation on it. A bare identifier argument keeps its name — it
   * is the same datum, read at the call. A compound argument (`sink('a' + q)`) IS
   * this node, so its own operations arrive as its incoming edges.
   */
  sinkArg(last: Anchor, sink: DefinitionTraceInput['sink'], provenance: FlowProvenance[]): PairMatch | undefined {
    const abs = fromReportPath(sink.file, this.projectPath);
    const file = this.parseFile(abs);
    if (!file) return undefined;
    const L = this.anchorNodes(last, true);
    if (L.ids.length === 0) return undefined;
    // The constructs on the sink line that TAKE a value: a call's arguments, an
    // assignment's right-hand side (`el.innerHTML = x`, a `write` pattern) and a
    // JSX `dangerouslySetInnerHTML={{ __html: x }}` value — the built-in DOM-XSS
    // sinks are not calls, and a trace into them must still end at the value.
    interface Taker {
      construct: NodePath;
      arg: NodePath;
      handed: (u: NodePath) => string;
    }
    const takers: Taker[] = [];
    for (const [key, paths] of file.byStart) {
      if (!key.startsWith(`${sink.line}:`)) continue;
      for (const p of paths) {
        if (p.isCallExpression() || p.isNewExpression() || p.isOptionalCallExpression()) {
          (p.get('arguments') as NodePath[]).forEach((arg, i) =>
            takers.push({ construct: p, arg, handed: (u) => `arg #${i} of ${labelFor(file, { op: 'call', expr: p, operands: [], literals: [] }, u)}` }),
          );
          // The RECEIVER of a method call takes a value too — `child.normalize()`,
          // `list.set(i, v)` reached through `list`: the method runs on it. Pushed
          // after the arguments, so an argument wins a tie.
          const callee = p.get('callee') as NodePath;
          if (callee.isMemberExpression() || callee.isOptionalMemberExpression()) {
            const recv = callee.get('object') as NodePath;
            takers.push({ construct: p, arg: recv, handed: () => `receiver of ${collapse(text(file, p.node), 40)}` });
          }
        } else if (p.isAssignmentExpression()) {
          const left = p.node.left;
          if (left.type === 'MemberExpression' || left.type === 'OptionalMemberExpression' || left.type === 'Identifier') {
            takers.push({ construct: p, arg: p.get('right') as NodePath, handed: () => `assigned to ${collapse(text(file, left), 40)}` });
          }
        } else if (p.isJSXAttribute()) {
          const name = p.node.name.type === 'JSXIdentifier' ? p.node.name.name : undefined;
          const value = p.get('value') as NodePath;
          if (name === 'dangerouslySetInnerHTML' && value.isJSXExpressionContainer()) {
            const expr = value.get('expression') as NodePath;
            if (expr.isObjectExpression()) {
              for (const prop of expr.get('properties') as NodePath[]) {
                if (prop.isObjectProperty() && prop.node.key.type === 'Identifier' && prop.node.key.name === '__html') {
                  takers.push({ construct: p, arg: prop.get('value') as NodePath, handed: () => 'dangerouslySetInnerHTML __html' });
                }
              }
            }
          }
        }
      }
    }
    // How an argument relates to the last hop — 0: it IS the hop; 1: the hop is
    // read inside it; 2: it lies inside the hop (the hop is a call that takes
    // it); -1: unrelated. The closest relation wins, and only among equals the
    // innermost call: `redirect(resolveReturnTo(candidate))` with the chain
    // ending at `resolveReturnTo(…)` must end at redirect's argument (0), not
    // at `candidate` inside it (2) — the engine's path went THROUGH that call.
    const rank = (arg: NodePath): number => {
      const a = unwrap(arg);
      if (L.set) {
        const refs = L.set.binding.referencePaths;
        if (a.isIdentifier() && refs.some((r) => r.node === a.node)) return 0;
        return refs.some((r) => contains(arg, r)) || contains(arg, L.set.defs[0]!.target) ? 1 : -1;
      }
      if (!last.path) return -1;
      if (unwrap(last.path).node === a.node) return 0;
      if (contains(arg, last.path)) return 1;
      if (contains(last.path, arg)) return 2;
      return -1;
    };
    let pick: (Taker & { rank: number }) | undefined;
    for (const t of takers) {
      const r = rank(t.arg);
      if (r < 0) continue;
      if (!pick || r < pick.rank || (r === pick.rank && contains(pick.construct, t.construct))) pick = { ...t, rank: r };
    }
    // Nothing on the sink line relates to the hop: the engine anchored the sink
    // on a variable Jelly UNIFIED with the argument's binding (cycle elimination
    // — joi's `$_match(value)` and `$_createError(…, value)` share one
    // representative, whose location is the other method's). The engine recorded
    // the argument's own location: end the trace there, and say how it got there.
    let unified = false;
    if (!pick && sink.arg) {
      const argPath = this.argAt(file, sink.arg);
      if (argPath) {
        const t = takers.find((k) => unwrap(k.arg).node === unwrap(argPath).node || contains(k.arg, argPath));
        pick = { construct: t?.construct ?? argPath, arg: argPath, handed: t?.handed ?? (() => 'sink argument'), rank: 3 };
        unified = true;
      }
    }
    if (!pick) return undefined;
    const u = unwrap(pick.arg);
    const argN = u.node;
    // The hop IS the argument — `client.get(url, { params: { q: term } })` with the
    // chain ending at that object literal, `redirect(f(x))` ending at `f(x)`: its
    // node already exists, with its own operand edges. It BECOMES the sink
    // argument; a second node for the same span, joined by a `flow` edge, would
    // draw one value twice.
    const own = `def:${file.idx}:${argN.start ?? -1}:${argN.end ?? -1}#e`;
    if (L.ids.includes(own)) {
      this.nodes.get(own)!.payload.kind = 'sink-arg';
      return { from: [own], to: [own], edges: [] };
    }
    const callText = collapse(text(file, pick.construct.node), MAX_TEXT);
    const handedTo = pick.handed(u);
    const id = `def:${file.idx}:${argN.start ?? -1}:${argN.end ?? -1}#sink`;
    this.addNode(
      id,
      {
        kind: 'sink-arg',
        ...(u.isIdentifier() ? { name: (u.node as any).name } : {}),
        version: 1,
        versions: 1,
        site: { file: file.rel, ...(spanOf(argN) ?? { startLine: 0, startCol: 0, endLine: 0, endCol: 0 }), text: callText },
        ...(this.enclosingFunctionName(pick.arg) ? { enclosingFunction: this.enclosingFunctionName(pick.arg)! } : {}),
      },
      provenance,
      true,
      { file, node: pick.construct.node },
    );
    const site = this.opSite(file, pick.construct.node);
    if (unified) {
      const made: string[] = [];
      for (const f of this.exitVersions(L)) {
        const e = this.addEdge(
          f,
          id,
          { op: 'flow', label: 'same value, unified by Jelly', role: handedTo, opId: `op:${file.idx}:${pick.construct.node.start ?? -1}:sink`, site },
          provenance,
          true,
        );
        if (e) made.push(e);
      }
      return made.length ? { from: this.exitVersions(L), to: [id], edges: made } : undefined;
    }
    if (u.isIdentifier()) {
      // The same datum, read at the call: a pass-through from its reaching definitions.
      const b = u.scope.getBinding(u.node.name);
      const set = b ? this.defSet(file, b) : undefined;
      if (set) {
        this.ensureDefNodes(set, true);
        const { defs, merged } = reachingDefs(set, u);
        const made: string[] = [];
        for (const d of defs) {
          const e = this.addEdge(
            d.nodeId,
            id,
            { op: 'assign', label: 'pass-through', role: handedTo, opId: `op:${file.idx}:${pick.construct.node.start ?? -1}:sink`, ...(merged ? { merged: true } : {}), site },
            provenance,
            true,
          );
          if (e) made.push(e);
        }
        if (made.length) return { from: made.map((e) => this.edges.get(e)!.from), to: [id], edges: made };
      }
    } else if (!isLiteral(argN) && !isOpaqueLeaf(argN)) {
      // The argument is an expression: its operations are this node's incoming edges.
      this.connectOperands(file, u, id, this.astProvenance(), {}, 1, true);
      const callNode = pick.construct.node;
      const isMid = (x: string) => {
        const n = this.nodes.get(x);
        return !!n && (n.payload.kind === 'expression' || n.payload.kind === 'call-result') && this.within(x, file, callNode);
      };
      const sub = this.findPath(L.ids, [id], isMid);
      if (sub && sub.length) {
        for (const eid of sub) this.attachProvenance(eid, provenance);
        return { from: [this.edges.get(sub[0]!)!.from], to: [id], edges: sub };
      }
    }
    // Fallback: the last hop's exit straight into the sink argument.
    const made: string[] = [];
    for (const f of this.exitVersions(L)) {
      const e = this.addEdge(f, id, { op: 'flow', label: `value flow (${handedTo})`, opId: `op:${file.idx}:${pick.construct.node.start ?? -1}:sink`, site }, provenance, true);
      if (e) made.push(e);
    }
    return made.length ? { from: this.exitVersions(L), to: [id], edges: made } : undefined;
  }
}

// ---------------------------------------------------------------------------
// AST helpers
// ---------------------------------------------------------------------------

/** A live constraint variable's own `toString()`, compacted; nothing for a plain object. */
/**
 * The first field read inside an expression — `this.data` in `this.data.slice(0)`
 * or `typeof n === 'undefined' ? this.data.slice(…) : …` — as `this.data` /
 * `obj.data`; undefined when the expression reads no member of an identifier.
 */
function fieldReadIn(p: NodePath): string | undefined {
  let found: string | undefined;
  const visit = (n: any): void => {
    if (found || !n || typeof n.type !== 'string') return;
    if ((n.type === 'MemberExpression' || n.type === 'OptionalMemberExpression') && !n.computed && n.property?.type === 'Identifier') {
      const base = n.object;
      if (base?.type === 'ThisExpression') found = `this.${n.property.name}`;
      else if (base?.type === 'Identifier') found = `${base.name}.${n.property.name}`;
      if (found) return;
    }
    for (const k of Object.keys(n)) {
      if (k === 'loc' || k === 'leadingComments' || k === 'trailingComments' || k === 'innerComments') continue;
      const v = n[k];
      if (Array.isArray(v)) v.forEach(visit);
      else if (v && typeof v.type === 'string') visit(v);
    }
  };
  visit(p.node);
  return found;
}

function liveRepr(v: any): string | undefined {
  if (!v || typeof v.toString !== 'function' || v.constructor?.name === 'Object') return undefined;
  try {
    const s = String(v);
    return s && !s.startsWith('[object ') ? shortRepr(s) : undefined;
  } catch {
    return undefined;
  }
}

function getNode(v: any): any {
  if (v == null) return undefined;
  if (v.node) return v.node;
  if (typeof v.getNode === 'function') {
    try {
      return v.getNode();
    } catch {
      return undefined;
    }
  }
  return undefined;
}

function findIdentifierIn(_file: ParsedFile, pattern: NodePath, name: string): NodePath | undefined {
  if (pattern.isIdentifier()) return (pattern.node as any).name === name ? pattern : undefined;
  let found: NodePath | undefined;
  pattern.traverse({
    Identifier(p: NodePath) {
      if (found) return;
      const parent = p.parentPath?.node as any;
      // The KEY of `{ a: b }` is not a binding; the value is.
      if (parent?.type === 'ObjectProperty' && parent.key === p.node && !parent.computed && parent.value !== p.node) return;
      if ((p.node as any).name === name) found = p;
    },
  } as any);
  return found;
}

function paramIndex(fn: NodePath, target: NodePath): number {
  const params = fn.get('params') as NodePath[];
  for (let i = 0; i < params.length; i++) {
    if (contains(params[i]!, target)) return i;
  }
  return -1;
}

function functionBindingName(fn: NodePath): string | undefined {
  const n = fn.node as any;
  if (n.id?.name) return n.id.name;
  const parent = fn.parentPath?.node as any;
  if (parent?.type === 'VariableDeclarator' && parent.id?.type === 'Identifier') return parent.id.name;
  return undefined;
}

/** Could `call` be calling `fn`? By name when both are known; otherwise yes. */
function calleeMayBe(call: NodePath, fn: NodePath): boolean {
  const callee = (call.node as any).callee;
  const fnName = functionBindingName(fn);
  if (!fnName) return true;
  if (callee?.type === 'Identifier') return callee.name === fnName;
  return true;
}

/** The call B stands for: its own expression, or the call that defines the binding. */
function callOf(bPath: NodePath | undefined, set: DefSet | undefined): NodePath | undefined {
  const cands: (NodePath | undefined)[] = [];
  if (bPath) cands.push(unwrap(bPath));
  if (set) for (const d of set.defs) if (d.expr) cands.push(unwrap(d.expr));
  for (const c of cands) {
    if (!c) continue;
    if (c.isCallExpression() || c.isNewExpression() || c.isOptionalCallExpression()) return c;
    if (c.isAwaitExpression()) {
      const inner = unwrap(c.get('argument') as NodePath);
      if (inner.isCallExpression() || inner.isNewExpression() || inner.isOptionalCallExpression()) return inner;
    }
  }
  return undefined;
}

/** Does `call` invoke `fn`? By binding when resolvable in the same file, else by name. */
function callInvokes(call: NodePath, fn: NodePath): boolean {
  const callee = (call.node as any).callee;
  const fnName = functionBindingName(fn);
  if (callee?.type === 'Identifier') {
    const b = call.scope.getBinding(callee.name);
    if (b) {
      const bp = b.path;
      const target = bp.isFunction() ? bp : bp.isVariableDeclarator() ? (bp.get('init') as NodePath) : undefined;
      if (target?.node) return unwrap(target).node === fn.node;
      // An import or an unresolved binding: the name is all there is.
      return !!fnName && callee.name === fnName;
    }
    return !!fnName && callee.name === fnName;
  }
  if (callee?.type === 'MemberExpression' && callee.property?.type === 'Identifier') {
    return !!fnName && callee.property.name === fnName;
  }
  return false;
}

/**
 * A read used to MUTATE `target`: an argument of a method called on it
 * (`target.push(x)`, `target.headers.set(k, x)`) or the value assigned into one
 * of its properties (`target.url = x`). The root identifier of the receiver or
 * assignment target must be `target`'s binding.
 */
function mutationOf(
  read: NodePath,
  target: Binding,
): { kind: 'element' | 'property'; site: NodePath; role?: string } | undefined {
  const rootBinding = (obj: NodePath): Binding | undefined => {
    let cur: NodePath = obj;
    for (let i = 0; i < 8; i++) {
      const u = unwrap(cur);
      if (u.isIdentifier()) return u.scope.getBinding(u.node.name);
      if (u.isMemberExpression() || u.isOptionalMemberExpression()) {
        cur = u.get('object') as NodePath;
        continue;
      }
      return undefined;
    }
    return undefined;
  };
  const arg = argumentCall(read);
  if (arg) {
    const callee = arg.call.get('callee') as NodePath;
    if ((callee.isMemberExpression() || callee.isOptionalMemberExpression()) && rootBinding(callee.get('object') as NodePath) === target) {
      return { kind: 'element', site: arg.call, role: `arg #${arg.index}` };
    }
  }
  let cur: NodePath = read;
  for (let i = 0; i < 8; i++) {
    const parent = cur.parentPath;
    if (!parent) return undefined;
    if (parent.isAssignmentExpression() && (parent.node as any).right === cur.node) {
      const left = parent.get('left') as NodePath;
      if ((left.isMemberExpression() || left.isOptionalMemberExpression()) && rootBinding(left.get('object') as NodePath) === target) {
        return { kind: 'property', site: parent };
      }
      return undefined;
    }
    if (!TRANSPARENT.has(parent.node.type)) return undefined;
    cur = parent;
  }
  return undefined;
}

/** If `p` (or a transparent wrapper of it) is an argument of a call: which one. */
function argumentCall(p: NodePath): { call: NodePath; arg: NodePath; index: number } | undefined {
  let cur: NodePath = p;
  for (let i = 0; i < 8; i++) {
    const parent = cur.parentPath;
    if (!parent) return undefined;
    if (parent.isCallExpression() || parent.isNewExpression() || parent.isOptionalCallExpression()) {
      const args = (parent.node as any).arguments as Node[];
      const idx = args.indexOf(cur.node);
      if (idx < 0) return undefined;
      return { call: parent, arg: cur, index: idx };
    }
    if (TRANSPARENT.has(parent.node.type)) {
      cur = parent;
      continue;
    }
    return undefined;
  }
  return undefined;
}

type DefiningContext =
  | { kind: 'binding'; target: NodePath }
  | { kind: 'pattern'; pattern: NodePath }
  | { kind: 'param'; call: NodePath; index: number };

/** If `p` is (inside) what a function returns: the `return` (or arrow body) and its expression. */
function returnContext(p: NodePath): { ret: NodePath; arg: NodePath } | undefined {
  let cur: NodePath = p;
  for (let i = 0; i < 12; i++) {
    const parent = cur.parentPath;
    if (!parent) return undefined;
    if (parent.isReturnStatement()) return { ret: parent, arg: cur };
    if (parent.isArrowFunctionExpression() && (parent.node as any).body === cur.node) return { ret: parent, arg: cur };
    if (parent.isFunction() || parent.isStatement() || parent.isVariableDeclarator()) return undefined;
    cur = parent;
  }
  return undefined;
}

/**
 * What a read (or an expression) ultimately DEFINES, climbing through the
 * compound expression it sits in: a declarator's or assignment's target
 * binding, or the parameter slot of a call. `direct` restricts to the
 * expression being the WHOLE defining expression (no compound climb).
 */
function definingContext(p: NodePath, direct = false): DefiningContext | undefined {
  let cur: NodePath = p;
  for (let i = 0; i < 12; i++) {
    const parent = cur.parentPath;
    if (!parent) return undefined;
    const pn = parent.node as any;
    if (parent.isVariableDeclarator() && pn.init === cur.node) {
      const id = parent.get('id') as NodePath;
      return id.isIdentifier() ? { kind: 'binding', target: id } : { kind: 'pattern', pattern: id };
    }
    if (parent.isAssignmentExpression() && pn.right === cur.node) {
      const left = parent.get('left') as NodePath;
      return left.isIdentifier() ? { kind: 'binding', target: left } : left.isPattern() ? { kind: 'pattern', pattern: left } : undefined;
    }
    if (!direct && (parent.isCallExpression() || parent.isNewExpression())) {
      const idx = (pn.arguments as Node[]).indexOf(cur.node);
      return idx >= 0 ? { kind: 'param', call: parent, index: idx } : undefined;
    }
    if (direct) {
      if (!TRANSPARENT.has(pn.type)) return undefined;
      cur = parent;
      continue;
    }
    // Climb through the compound expression the read is part of.
    const t = pn.type;
    if (
      TRANSPARENT.has(t) ||
      t === 'BinaryExpression' ||
      t === 'TemplateLiteral' ||
      t === 'UnaryExpression' ||
      t === 'MemberExpression' ||
      t === 'OptionalMemberExpression' ||
      t === 'ObjectProperty' ||
      t === 'ObjectExpression' ||
      t === 'ArrayExpression' ||
      t === 'SpreadElement' ||
      t === 'AwaitExpression' ||
      t === 'ConditionalExpression' ||
      t === 'LogicalExpression' ||
      t === 'CallExpression' ||
      t === 'OptionalCallExpression' ||
      t === 'NewExpression'
    ) {
      // A call we are the CALLEE or receiver of still climbs (`x.trim()` defines
      // through the call), an argument position was handled above.
      cur = parent;
      continue;
    }
    return undefined;
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

function emptyLayer(opts: { maxNodes: number; maxEdges: number }, backend?: string): DefinitionFlowLayer {
  return {
    kind: 'definition',
    nodes: [],
    edges: [],
    traces: [],
    budget: {
      nodeCap: opts.maxNodes,
      edgeCap: opts.maxEdges,
      hops: 0,
      truncated: false,
      omitted: { capped: 0, unlocated: 0, danglingEdges: 0, cappedEdges: 0 },
    },
    ...(backend ? { backend } : {}),
    omittedReason: 'no-taint-run',
  };
}

/**
 * Build the definition layer from the reached traces.
 *
 * Whole traces first (their nodes and edges are never dropped by the budget),
 * then the full history of every binding they touch, then those bindings'
 * consumers — in that order, so a truncated layer still shows every finding's
 * path end to end.
 */
export function buildDefinitionLayer(
  graph: FlowGraph,
  traces: DefinitionTraceInput[],
  projectPath: string,
  techniques: Record<TechniqueId, TechniqueDescriptor>,
  opts: DefinitionLayerOptions = {},
): DefinitionFlowLayer {
  const maxNodes = opts.maxNodes ?? 300;
  const maxEdges = opts.maxEdges ?? 900;
  const maxFiles = opts.maxFiles ?? 60;
  if (traces.length === 0) return emptyLayer({ maxNodes, maxEdges }, opts.backend);

  const b = new DefinitionGraphBuilder(graph, projectPath, techniques, { ...opts, maxNodes, maxEdges, maxFiles });
  const sinkByIndex = new Map((opts.sinkVars ?? []).map((s) => [s.index, s]));
  const sourceByIndex = new Map((opts.sourceVars ?? []).map((s) => [s.index, s]));
  // Sink/source vars are recorded by REPRESENTATIVE index; a trace's own index may be a member's.
  const sinkFor = (varIdx: number) => sinkByIndex.get(varIdx) ?? sinkByIndex.get(b.repIndex(varIdx));
  const sourceFor = (varIdx: number) => sourceByIndex.get(varIdx) ?? sourceByIndex.get(b.repIndex(varIdx));

  const outTraces: DefinitionTrace[] = [];
  /** Per trace (same index as `outTraces`): operation id → step number. */
  const stepsByOp: Map<string, number>[] = [];
  const touched: DefSet[] = [];
  const traceNodeIds = new Set<string>();

  for (const trace of traces) {
    const anchors = trace.vars.map((idx) => b.anchor(idx));
    // Node-less hops between two located ones (a function's return variable, an
    // intermediate) are stepped over: the step from the hop before to the hop
    // after is classified from the text (`return`, parameter), with the engine's
    // reason for BOTH edges attached.
    const kept: { a: Anchor; prov: FlowProvenance[] }[] = [];
    let carry: FlowProvenance[] = [];
    for (let i = 0; i < anchors.length; i++) {
      const a = anchors[i]!;
      const prov = i > 0 ? b.pairProvenance(trace.vars[i - 1]!, trace.vars[i]!) : [];
      const skippable =
        !a.path && i > 0 && i < anchors.length - 1 && !!a.kind && SKIPPABLE_KINDS.has(a.kind);
      if (skippable) {
        // Fold this hop's reason into the next step's provenance.
        carry = dedupeProv([...carry, ...prov]);
        continue;
      }
      kept.push({ a, prov: dedupeProv([...carry, ...prov]) });
      carry = [];
    }

    const nodeIds: string[] = [];
    const edgeIds: string[] = [];
    const steps: PairMatch[] = [];
    let prevExit: string[] | undefined;
    for (let i = 1; i < kept.length; i++) {
      const prev = kept[i - 1]!;
      const cur = kept[i]!;
      const m = b.step(prev.a, cur.a, cur.prov);
      if (!m) continue;
      // Internal history of the previous hop between where the flow entered it and
      // where it leaves (`y#1 → y#2` when the chain passes through `y`).
      if (prevExit && prevExit.length) {
        const internal = b.internalPaths(prevExit, m.from);
        if (internal.length) steps.push({ from: prevExit, to: m.from, edges: internal });
      }
      steps.push(m);
      prevExit = m.to;
    }
    const last = kept[kept.length - 1];
    if (last) {
      // The sink's argument IS the last hop's variable: the step into the call is
      // read from the text, not from an engine edge.
      const s = b.sinkArg(last.a, trace.sink, b.astProvenance());
      if (s) {
        if (prevExit && prevExit.length) {
          const internal = b.internalPaths(prevExit, s.from);
          if (internal.length) steps.push({ from: prevExit, to: s.from, edges: internal });
        }
        steps.push(s);
        for (const id of s.to) {
          const n = b.nodes.get(id);
          const snk = sinkFor(last.a.varIdx);
          if (n && !n.roles.some((r) => r.kind === 'sink')) {
            n.roles.push({ kind: 'sink', origin: snk?.origin ?? 'spec-match', label: snk?.label ?? collapse(n.payload.site.text ?? 'sink', 40), ...(snk?.meta ? { meta: snk.meta } : {}) });
          }
        }
      } else if (prevExit) {
        const snk = sinkFor(last.a.varIdx);
        for (const id of prevExit) {
          const n = b.nodes.get(id);
          if (n && !n.roles.some((r) => r.kind === 'sink')) n.roles.push({ kind: 'sink', origin: snk?.origin ?? 'spec-match', label: snk?.label ?? 'sink' });
        }
      }
    }
    // Single-hop trace (source IS the sink argument): still a node.
    if (kept.length === 1 && steps.length === 0) {
      const only = b.anchorNodes(kept[0]!.a, true);
      for (const id of only.ids) nodeIds.push(id);
    }

    // Step numbers: one per operation along the trace, in order. They are THIS
    // trace's (`DefinitionTrace.steps`, materialised over the final edge set
    // below), never written onto the edges: an edge is shared by every trace
    // through it, and two advisories over one sink would renumber each other.
    let seq = 0;
    const seqByOp = new Map<string, number>();
    for (const st of steps) {
      for (const eid of st.edges) {
        const e = b.edges.get(eid);
        if (!e?.transform) continue;
        if (!seqByOp.has(e.transform.opId)) seqByOp.set(e.transform.opId, ++seq);
        e.onPath = true;
        edgeIds.push(eid);
        nodeIds.push(e.from, e.to);
      }
    }
    stepsByOp.push(seqByOp);
    const uniqNodes = [...new Set(nodeIds)];
    for (const id of uniqNodes) {
      traceNodeIds.add(id);
      const n = b.nodes.get(id);
      if (n && !n.roles.some((r) => r.kind === 'on-path')) n.roles.push({ kind: 'on-path' });
    }
    // Source role on the entry.
    const first = kept[0];
    if (first) {
      const src = sourceFor(first.a.varIdx);
      const entry = steps[0]?.from ?? uniqNodes.slice(0, 1);
      for (const id of entry) {
        const n = b.nodes.get(id);
        if (n && src && !n.roles.some((r) => r.kind === 'source')) n.roles.push({ kind: 'source', taxonomy: src.taxonomy, label: src.label });
      }
    }
    outTraces.push({ advisoryId: trace.advisoryId, sink: trace.sink, nodeIds: uniqNodes, edgeIds: [...new Set(edgeIds)] });
    for (const k of kept) {
      const an = b.anchorNodes(k.a, true);
      if (an.set) touched.push(an.set);
    }
  }

  // Full history of every binding the traces touch, then their consumers.
  for (const set of touched) b.bindingHistory(set);
  for (const set of touched) b.consumers(set);

  const nodes = [...b.nodes.values()];
  const edges = [...b.edges.values()];
  // Drop edges whose endpoint never materialised (cannot happen by construction,
  // but a dangling edge would corrupt the layout).
  const ids = new Set(nodes.map((n) => n.id));
  const kept = edges.filter((e) => ids.has(e.from) && ids.has(e.to));
  // Each trace numbers its own edges — and the sibling operands of its
  // operations (history sharing an `opId`, drawn with the step but not on the
  // path) — over the final edge set, so history built after the trace is covered.
  // An edge no operation of the trace produced gets no number in that trace.
  outTraces.forEach((t, i) => {
    const byOp = stepsByOp[i]!;
    const steps: Record<string, number> = {};
    for (const e of kept) {
      const n = e.transform ? byOp.get(e.transform.opId) : undefined;
      if (n !== undefined) steps[e.id] = n;
    }
    t.steps = steps;
  });
  const unlocated = nodes.filter((n) => n.payload.kind === 'unlocated').length;
  const budget: FlowBudget = {
    nodeCap: maxNodes,
    edgeCap: maxEdges,
    hops: 1,
    truncated: b.capped > 0 || b.cappedEdges > 0 || b.filesSkipped > 0,
    omitted: { capped: b.capped, unlocated, danglingEdges: edges.length - kept.length, cappedEdges: b.cappedEdges },
  };
  return {
    kind: 'definition',
    nodes,
    edges: kept,
    traces: outTraces,
    budget,
    ...(opts.backend ? { backend: opts.backend } : {}),
  };
}

function dedupeProv(list: FlowProvenance[]): FlowProvenance[] {
  const seen = new Set<string>();
  const out: FlowProvenance[] = [];
  for (const p of list) {
    const k = `${p.origin}|${p.technique}|${p.corroborated ? 1 : 0}`;
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(p);
  }
  return out;
}
