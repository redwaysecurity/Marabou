import { toReportPath } from '../../util/report-paths.js';
import path from 'node:path';
import { readFileSync } from 'node:fs';
import { parse as babelParse } from '@babel/parser';
import traverseModule from '@babel/traverse';
import { logger } from '../../util/logger.js';
import type {
  AutoSinkAliasHit,
  DomXssHit,
  ReactStateBridge,
  ReturnedSinkHit,
  SinkAliasHit,
} from './sources.js';
import { sourceRuntime, type Runtime } from './runtime.js';
import type {
  BridgeRequest,
  BridgeTechnique,
  CustomTaintSource,
  EndpointRef,
  PromiseValueBridge,
  ReturnedSinkInput,
  SinkAliasInput,
  TaintPathNode,
  TaintSourceHit,
} from './types.js';
import { BRIDGE_FAMILY } from './types.js';

/**
 * Taint engine over Jelly's value-flow graph (`fragmentState.subsetEdges`).
 *
 * An edge `A → B` means "the value of A flows into B" (verified empirically:
 * argument-into-parameter). We BFS forward from user-input source vars to the
 * vulnerable call's argument vars. Two synthetic edge sets model gaps Jelly
 * leaves that are taint-transparent in reality (see FINDINGS): native string
 * methods (`x.trim()`), and React `useState` setters (`setX(v)` taints `x`).
 */

/** Native String/Array methods that return a value derived from the receiver. */
const PASS_THROUGH_METHODS = new Set([
  // String → derived value (result carries the receiver's tainted content).
  'trim', 'trimStart', 'trimEnd', 'toLowerCase', 'toUpperCase', 'normalize',
  'replace', 'replaceAll', 'slice', 'substring', 'substr', 'concat', 'padStart',
  'padEnd', 'repeat', 'at', 'toString', 'valueOf', 'charAt', 'split', 'join',
  'match', 'matchAll',
  // Array → derived array/element (elements come from the tainted receiver).
  'filter', 'map', 'flat', 'flatMap', 'reverse', 'sort', 'fill', 'copyWithin',
  'find', 'findLast', 'entries', 'keys', 'values',
  // File / Blob → a view of the same bytes (`file.stream()`, `blob.slice()` above).
  'stream',
]);

/** Unwrap `(expr)` — Jelly's parser keeps ParenthesizedExpression nodes. */
function unwrapParens(n: any): any {
  while (n?.type === 'ParenthesizedExpression') n = n.expression;
  return n;
}

/** Flatten a nested `a + b + c` chain into its leaf operand AST nodes. */
function flattenPlusNode(node: any): any[] {
  const n = unwrapParens(node);
  if (n?.type === 'BinaryExpression' && n.operator === '+') {
    return [...flattenPlusNode(n.left), ...flattenPlusNode(n.right)];
  }
  return [n];
}

/** True for `recv.<passThroughMethod>(...)` (non-computed member call). */
function isPassThroughCall(n: any): boolean {
  return (
    n?.type === 'CallExpression' &&
    n.callee?.type === 'MemberExpression' &&
    !n.callee.computed &&
    n.callee.property?.type === 'Identifier' &&
    PASS_THROUGH_METHODS.has(n.callee.property.name)
  );
}

interface VarLoc {
  file: string; // absolute
  base: string;
  line: number;
  col: number;
  name?: string;
  type?: string;
}

/** One construct's claim over a synthetic value-flow edge. */
export interface BridgeClaim {
  technique: BridgeTechnique;
  /**
   * The edge already existed when this claim was made — either Jelly's own
   * subset edge, or one an earlier bridge added. The taint path only marks a hop
   * as bridged when an edge was actually ADDED, so this keeps today's rendering
   * exactly while making the difference visible to the flow graph.
   */
  corroborated: boolean;
  /** The detail a technique carries for its hop (the storage key and both sites). */
  note?: string;
}

export interface FlowGraph {
  fragmentState: any;
  fwd: Map<number, Set<any>>;
  allVars: any[];
  byNode: Map<unknown, any>;
  rep: (v: any) => any;
  /**
   * `${srcIdx}->${dstIdx}` for synthetic edges → every technique that justified
   * one.
   *
   * An ARRAY, and recorded even when the edge was NOT added, for two reasons the
   * old single-value map could not express:
   *  - one pair is routinely requested by several constructs (a template literal
   *    and a `+` concat over the same operands), and first-writer-wins silently
   *    dropped the rest;
   *  - a bridge that duplicates an edge Jelly already has is CORROBORATION, not
   *    modelling — worth telling apart from an edge only Marabou asserts.
   */
  bridgeKind: Map<string, BridgeClaim[]>;
  // ---- var-locator indexes (B2): built ONCE over allVars so the per-source /
  // per-sink / per-advisory finders are O(1)/O(bucket) instead of O(allVars),
  // with `varLoc` memoized. Buckets preserve allVars order → identical first-match.
  /** Memoized `varLoc(v)` for every var in allVars. */
  locCache: Map<any, VarLoc | undefined>;
  /** `${base}:${line}` → vars located there (allVars order). */
  byBaseLine: Map<string, any[]>;
  /** identifier name → Identifier vars with that name (allVars order). */
  byIdentName: Map<string, any[]>;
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

function varLoc(v: any): VarLoc | undefined {
  const node = getNode(v);
  const loc = node?.loc;
  if (!loc?.start) return undefined;
  const file: string | undefined = loc.module?.getPath?.() ?? loc.filename;
  if (!file) return undefined;
  return {
    file,
    base: path.basename(file),
    line: loc.start.line,
    col: loc.start.column + 1,
    name: node.type === 'Identifier' ? node.name : undefined,
    type: node.type,
  };
}

/** Elision budget for a fallback label, matching `enclosing-calls.ts`. */
const MAX_REPR_LEN = 52;

/**
 * Jelly's `toString()` for a constraint variable, however this backend supplies
 * it: the `dataflow` backend rebuilds variables as plain objects and carries the
 * string on `repr`, while the in-process backends hold the real class instances.
 * Taking both keeps the two surfaces labelling the same hop the same way.
 */
function reprOf(v: any): string | undefined {
  if (typeof v?.repr === 'string') return v.repr;
  if (!v || typeof v.toString !== 'function' || v.constructor?.name === 'Object') return undefined;
  const s = String(v);
  return s && !s.startsWith('[object ') ? s : undefined;
}

/**
 * Compact a variable's `repr` for a trace row: drop the `<pkg>@<version>`
 * qualifier and the end of a span, keeping the basename and the start line.
 * `Array[taint-transitive@1.0.0:src/server.js:1:1:11:1].0` is accurate and
 * unreadable; `Array[server.js:1].0` still names the object AND stays distinct
 * from its siblings, which is the point — these are the hops that otherwise all
 * render identically.
 *
 * Lossy on purpose: dropping the span END lets two tokens that START on one line
 * coincide. Measured on `fixtures/taint-transitive`, 542 location-less variables
 * (ONE label before this) yield 513 distinct labels; carrying the start column
 * too buys 523 and makes every label noisier, which is a bad trade for hops that
 * are unopenable context either way.
 */
export function shortRepr(repr: string): string {
  // Innermost brackets only (`[^\][]`), so a nested `Ancestors[*[pkg@1.0.0]]`
  // is rewritten from the inside out by the global pass.
  const s = repr.replace(/\[([^\][]+)\]/g, (_m, inner: string) => `[${shortReprLoc(inner)}]`);
  return s.length > MAX_REPR_LEN ? `${s.slice(0, MAX_REPR_LEN - 1)}…` : s;
}

function shortReprLoc(inner: string): string {
  // A package token (`pkg@1.0.0`) → the package name.
  const pkgOnly = /^(.+)@[^@:]+$/.exec(inner);
  if (pkgOnly?.[1]) return pkgOnly[1];
  // `pkg@1.0.0:dir/file.js[:sl:sc:el:ec]` → `file.js:sl`.
  const m = /^(.+)@[^@:]+:([^:]+)((?::\d+){0,4})$/.exec(inner);
  if (!m?.[2]) return inner;
  const base = m[2].split('/').pop() || m[2];
  const startLine = m[3] ? m[3].split(':')[1] : undefined;
  return startLine ? `${base}:${startLine}` : base;
}

function pathNode(v: any, projectPath: string, technique?: BridgeTechnique): TaintPathNode {
  const l = varLoc(v);
  // No location ⇒ no name and no node type either, so the label is all this hop
  // has to distinguish it from its neighbours. Jelly's own repr does that; the
  // constructor name (`ObjectPropertyVar`, and `Object` on the dataflow backend)
  // is shared by hundreds of variables and reads as a duplicate row.
  const repr = l ? undefined : reprOf(v);
  const label = l?.name
    ? `'${l.name}'`
    : (l?.type ?? (repr ? shortRepr(repr) : undefined) ?? v?.constructor?.name ?? 'value');
  const file = l ? displayPath(l.file, projectPath) : '(unknown)';
  // `bridge` stays the COARSE family both renderers are keyed on; `technique`
  // carries which construct it actually was.
  return {
    label,
    file,
    line: l?.line ?? -1,
    col: l?.col ?? -1,
    ...(technique ? { bridge: BRIDGE_FAMILY[technique], technique } : {}),
  };
}

function displayPath(abs: string, projectPath: string): string {
  return toReportPath(abs, projectPath);
}

/** Build the forward flow graph and apply native string-method bridging. */
export function buildFlowGraph(fragmentState: any): FlowGraph {
  const rep = (v: any) => fragmentState.getRepresentative(v);
  const allVars: any[] = [];
  const seen = new Set<number>();
  const push = (v: any) => {
    if (v && !seen.has(v.index)) {
      seen.add(v.index);
      allVars.push(v);
    }
  };

  const fwd = new Map<number, Set<any>>();
  const addEdge = (s: any, d: any): boolean => {
    const sr = rep(s);
    const dr = rep(d);
    let bucket = fwd.get(sr.index);
    if (!bucket) fwd.set(sr.index, (bucket = new Set()));
    if (bucket.has(dr)) return false;
    bucket.add(dr);
    return true;
  };

  for (const [src, dsts] of fragmentState.subsetEdges as Iterable<[any, Set<any>]>) {
    push(rep(src));
    for (const d of dsts) {
      push(rep(d));
      addEdge(src, d);
    }
  }
  // Include EVERY var Jelly knows (has tokens / reverse edges), not just
  // subset-edge endpoints — a source/operand that only flows into unmodeled
  // natives (e.g. `JSON.parse(q)`) has no subset edge but must still be
  // bridge-able. The forward adjacency (`fwd`) stays from `subsetEdges` + bridges.
  try {
    for (const [src, dsts] of fragmentState.reverseSubsetEdges as Iterable<[any, Set<any>]>) {
      push(rep(src));
      for (const d of dsts) push(rep(d));
    }
  } catch {
    /* reverseSubsetEdges may be absent on some Jelly versions */
  }
  try {
    for (const [v] of fragmentState.getAllVarsAndTokens() as Iterable<[any, unknown, number]>) {
      push(rep(v));
    }
  } catch {
    /* getAllVarsAndTokens may be absent on some Jelly versions */
  }

  return finalizeFlowGraph(rep, allVars, fwd, fragmentState);
}

/**
 * Finalize a FlowGraph from its raw pieces (representative fn, all vars, forward
 * adjacency). Builds the locator indexes (B2) and applies the generic
 * string-method pass-through bridge. Backend-agnostic: both the Jelly backend
 * (`buildFlowGraph`) and an alternative backend (e.g. the in-house def-use engine)
 * produce `{rep, allVars, fwd}` and call this to get an identical downstream graph.
 * A var must expose `.index` and `.node`/`.getNode()` with a located AST node.
 */
export function finalizeFlowGraph(
  rep: (v: any) => any,
  allVars: any[],
  fwd: Map<number, Set<any>>,
  fragmentState?: any,
): FlowGraph {
  const addEdge = (s: any, d: any): boolean => {
    const sr = rep(s);
    const dr = rep(d);
    let bucket = fwd.get(sr.index);
    if (!bucket) fwd.set(sr.index, (bucket = new Set()));
    if (bucket.has(dr)) return false;
    bucket.add(dr);
    return true;
  };

  const byNode = new Map<unknown, any>();
  // B2 indexes, built in one pass over the now-complete allVars (memoize varLoc;
  // bucket by base:line and by identifier name, preserving order).
  const locCache = new Map<any, VarLoc | undefined>();
  const byBaseLine = new Map<string, any[]>();
  const byIdentName = new Map<string, any[]>();
  for (const v of allVars) {
    const n = getNode(v);
    if (n) byNode.set(n, v);
    const l = varLoc(v);
    locCache.set(v, l);
    if (!l) continue;
    const kBL = `${l.base}:${l.line}`;
    let bl = byBaseLine.get(kBL);
    if (!bl) byBaseLine.set(kBL, (bl = []));
    bl.push(v);
    if (l.type === 'Identifier' && l.name !== undefined) {
      let bn = byIdentName.get(l.name);
      if (!bn) byIdentName.set(l.name, (bn = []));
      bn.push(v);
    }
  }

  const graph: FlowGraph = {
    fragmentState, fwd, allVars, byNode, rep, bridgeKind: new Map(),
    locCache, byBaseLine, byIdentName,
  };

  // Builtin pass-through: `x.trim()` / `arr.filter(f)` carry x/arr's taint.
  // Native calls have no value-flow edges in Jelly, and in a CHAIN
  // (`x.trim().split(/ /).filter(Boolean)`) the intermediate call results have
  // no constraint var at all — so walk the receiver chain DOWN through nested
  // pass-through calls to the base value and bridge base → outermost result.
  for (const v of allVars) {
    const n = getNode(v);
    if (!isPassThroughCall(n)) continue;
    let base = unwrapParens(n.callee.object);
    while (isPassThroughCall(base)) base = unwrapParens(base.callee.object);
    const file = graph.locCache.get(v)!.file;
    // The base value that flows to the chain result. If it's a `+` concat
    // (`('a' + q).trim()`), bridge each operand; else the single receiver.
    const baseNodes =
      base?.type === 'BinaryExpression' && base.operator === '+' ? flattenPlusNode(base) : [base];
    for (const bn of baseNodes) {
      const recvVar =
        byNode.get(bn) ??
        (bn?.type === 'Identifier'
          ? findVarByName(graph, file, bn.name, bn.loc?.start?.line)
          : undefined);
      // Same rule as `addBridgeEdge`: the claim is recorded whether or not the
      // edge was new, and APPENDED — a pair Jelly already related is corroboration,
      // and a pair another construct also claims keeps both reasons.
      if (recvVar) {
        const added = addEdge(recvVar, v);
        const key = `${rep(recvVar).index}->${rep(v).index}`;
        const claim: BridgeClaim = { technique: 'passthrough-chain', corroborated: !added };
        const claims = graph.bridgeKind.get(key);
        if (claims) claims.push(claim);
        else graph.bridgeKind.set(key, [claim]);
      }
    }
  }

  return graph;
}

/**
 * Add a synthetic forward edge from→to (honoring representatives).
 *
 * Provenance is recorded ALWAYS; the edge is added only when absent. The old
 * code did both inside the same guard, so a construct whose edge duplicated an
 * existing one left no trace at all and its hop rendered as ordinary flow.
 */
function addBridgeEdge(
  graph: FlowGraph,
  from: any,
  to: any,
  technique: BridgeTechnique,
  note?: string,
): void {
  const sr = graph.rep(from);
  const dr = graph.rep(to);
  if (sr.index === dr.index) return;
  let bucket = graph.fwd.get(sr.index);
  if (!bucket) graph.fwd.set(sr.index, (bucket = new Set()));
  const corroborated = bucket.has(dr);
  if (!corroborated) bucket.add(dr);
  const key = `${sr.index}->${dr.index}`;
  const claims = graph.bridgeKind.get(key);
  const claim = { technique, corroborated, ...(note ? { note } : {}) };
  if (claims) claims.push(claim);
  else graph.bridgeKind.set(key, [claim]);
}

/** Apply React useState setter bridges: setX(arg) makes state var x tainted. */
export function applyReactStateBridges(graph: FlowGraph, bridges: ReactStateBridge[]): void {
  for (const b of bridges) {
    const argVar =
      findVarAt(graph, b.argFile, b.argLine, b.argName) ??
      (b.argName ? findVarByName(graph, b.argFile, b.argName, b.argLine) : undefined);
    const stateVar = findVarAt(graph, b.stateFile, b.stateLine, b.stateName);
    if (argVar && stateVar) addBridgeEdge(graph, argVar, stateVar, 'react-state');
  }
}

/** Resolve a source endpoint to a flow-graph var: by identifier name first
 * (robust to read-vs-binding canonicalization), else by location (same line,
 * nearest column). */
function resolveEndpoint(graph: FlowGraph, ep: EndpointRef): any | undefined {
  const base = path.basename(ep.file);
  if (ep.name) {
    const byName = findVarByName(graph, ep.file, ep.name, ep.line);
    if (byName) return byName;
  }
  // Loc fallback: nearest column among the vars AT (base, line). Use the
  // byBaseLine index (O(bucket)) + memoized locCache instead of scanning every var
  // — a whole-graph scan here is O(requests × allVars) and dominated the taint pass
  // on a large app (~100s on a 1400-file closure). Same result: the bucket is in
  // allVars order, so ties pick the same first var the linear scan did.
  //
  // The bucket is keyed by BASENAME, so it must be narrowed to the endpoint's own
  // file before picking a column: an endpoint with no name (a call result, an
  // object literal) has nothing else to go on, and "nearest column" across every
  // `index.js` in the closure is a lottery. Same fallback rule as the locators.
  const all = graph.byBaseLine.get(`${base}:${ep.line}`);
  if (!all) return undefined;
  const sameFile = all.filter((v) => sameSourceFile(graph.locCache.get(v)?.file, ep.file));
  const bucket = sameFile.length > 0 ? sameFile : all;
  let best: any;
  let bestD = Infinity;
  for (const v of bucket) {
    const l = graph.locCache.get(v);
    if (!l) continue;
    // A NAMED endpoint is an identifier: the variable standing for it, when Jelly
    // made one, is found by name above or starts at exactly this column (the
    // expression it heads — `text.trim()`). Nothing else on the line stands for
    // it. "Nearest column" is for NAMELESS endpoints (a call result, an object
    // literal); applied to an identifier Jelly never modelled it picks whatever
    // expression is closest — `_.template(text)` with no var for `text` bridged
    // its own callee `_.template`, 11 columns away, into its result.
    if (ep.name && l.col !== ep.col) continue;
    // Column distance first; at a tie, the var whose node is the endpoint's own
    // kind — `q.split('.')`, its callee `q.split` and `q` all start at one column.
    const d = Math.abs(l.col - ep.col) + (ep.nodeType && l.type && l.type !== ep.nodeType ? 0.5 : 0);
    if (d < bestD) {
      bestD = d;
      best = v;
    }
  }
  return best;
}

/**
 * Apply the taint-transparent bridge requests from the Babel traversal (string
 * concat, template literals, JSON.parse/decodeURIComponent/…): each `from`
 * endpoint's taint flows into `to`.
 */
export function applyBridgeRequests(graph: FlowGraph, requests: BridgeRequest[]): void {
  for (const req of requests) {
    const to = resolveEndpoint(graph, req.to);
    if (!to) continue;
    for (const f of req.from) {
      const fv = resolveEndpoint(graph, f);
      if (fv) addBridgeEdge(graph, fv, to, req.kind, req.note);
    }
  }
}

const PROMISE_FULFILLED_PROP = '%PROMISE_FULFILLED_VALUES';

/**
 * Jelly's repr for a promise's fulfilled-values variable, e.g.
 * `Promise[app@1.0.0:src/services/templateService.ts:27:10:27:33].%PROMISE_FULFILLED_VALUES`.
 * The bracketed part is `<pkg>@<ver>:<path-in-package>:<span>` — the ALLOCATING
 * node's source span, which is what lets a `PromiseValueBridge` name its target
 * exactly rather than by name.
 */
const PROMISE_FULFILLED_RE =
  /^Promise\[(.+?):((?:\d+:){3}\d+)\]\.%PROMISE_FULFILLED_VALUES$/;

/**
 * Bridge values into the promises they fulfil (`PromiseValueBridge`).
 *
 * Jelly writes such a value token-wise, so the points-to set is right but there
 * is no subset edge — and the taint walk, which traverses edges, stops at the
 * last variable before the promise. The OUTGOING side is already wired by Jelly
 * (the fulfilled-values var is bound to the `.then` callback's parameter), so
 * restoring this one edge reconnects the whole continuation, across files,
 * without resolving the callback here.
 *
 * Only ADDS edges, so it cannot manufacture a false `not-reachable`.
 */
export function applyPromiseBridges(graph: FlowGraph, bridges: PromiseValueBridge[]): void {
  if (bridges.length === 0) return;
  // Index the fulfilled-values vars by span (one pass). Jelly's path is relative
  // to the PACKAGE and the bridge's is absolute, so the span alone is the key and
  // the path is kept per candidate to disambiguate — two files can share a
  // basename, and a wrong match here would bridge into an unrelated promise.
  const bySpan = new Map<string, { v: any; rel: string }[]>();
  for (const v of graph.allVars) {
    if (graph.locCache.get(v)) continue; // an ObjectPropertyVar has no AST node
    // Cheap pre-filter before `reprOf`, which BUILDS the string on the in-process
    // backend (`String(v)`) — a large app has many location-less vars, and paying
    // a repr for each is the shape of the O(req x vars) bridge pathology that once
    // cost ~100 s. In-process: an ObjectPropertyVar exposes `prop` directly.
    // Dataflow backend: `repr` is already a plain string. Neither ⇒ not our var.
    const prop = (v as { prop?: unknown }).prop;
    if (typeof prop === 'string') {
      if (prop !== PROMISE_FULFILLED_PROP) continue;
    } else if (typeof (v as { repr?: unknown }).repr !== 'string') continue;
    const repr = reprOf(v);
    if (!repr) continue;
    const m = PROMISE_FULFILLED_RE.exec(repr);
    if (!m) continue;
    // `pkg@1.0.0:src/a/b.ts` → `src/a/b.ts` (the package qualifier ends at the
    // first `:` that precedes the path).
    const qualified = m[1]!;
    const rel = qualified.slice(qualified.indexOf(':') + 1);
    const bucket = bySpan.get(m[2]!);
    if (bucket) bucket.push({ v, rel });
    else bySpan.set(m[2]!, [{ v, rel }]);
  }
  if (bySpan.size === 0) return;
  for (const b of bridges) {
    const p = b.promise;
    const candidates = bySpan.get(`${p.line}:${p.col}:${p.endLine}:${p.endCol}`);
    if (!candidates) continue;
    const file = p.file.replace(/\\/g, '/');
    const hit =
      candidates.length === 1 && file.endsWith(`/${candidates[0]!.rel}`)
        ? candidates[0]
        : candidates.find((c) => file.endsWith(`/${c.rel}`));
    if (!hit) continue;
    for (const f of b.from) {
      const fv = resolveEndpoint(graph, f);
      if (fv) addBridgeEdge(graph, fv, hit.v, b.kind);
    }
  }
}

/** Opt-in stderr diagnostic: log each detected source that fails to map to a
 *  value-flow var (`MARABOU_DEBUG_UNRESOLVED=1`). Off by default (zero cost). */
const DEBUG_UNRESOLVED = !!process.env.MARABOU_DEBUG_UNRESOLVED;

/** Resolve user-input source hits (+ custom pins) to flow-graph vars. */
export function resolveSourceVars(
  graph: FlowGraph,
  hits: TaintSourceHit[],
  custom: CustomTaintSource[],
): {
  vars: any[];
  labels: string[];
  runtimes: Runtime[];
  /** Taxonomy id per var (`react-native:text-input`, …), parallel to `vars`. */
  taxonomies: string[];
  unresolved: number;
} {
  const vars: any[] = [];
  const labels: string[] = [];
  const runtimes: Runtime[] = [];
  const taxonomies: string[] = [];
  const seen = new Set<number>();
  // A hit/custom source that mapped to NO value-flow var — detected in the AST
  // but not found in Jelly's graph (a mapping gap, distinct from "no source").
  let unresolved = 0;
  const add = (v: any, label: string, runtime: Runtime, taxonomy: string, dbg?: string) => {
    if (!v) {
      unresolved++;
      // Gap diagnostic (opt-in): which detected source failed to map to a
      // value-flow var — the raw material for closing recall gaps (P2).
      if (DEBUG_UNRESOLVED && dbg) {
        (process.stderr as NodeJS.WriteStream).write(`  [unresolved] ${dbg}\n`);
      }
      return;
    }
    const r = graph.rep(v);
    if (seen.has(r.index)) return;
    seen.add(r.index);
    vars.push(r);
    labels.push(label);
    runtimes.push(runtime);
    taxonomies.push(taxonomy);
  };
  for (const h of hits) {
    const base = path.basename(h.file);
    const v =
      h.anchor === 'call'
        ? findCallExprAt(graph, h.file, h.line, h.col)
        : (!h.name && h.nodeType ? resolveEndpoint(graph, { file: h.file, line: h.line, col: h.col, nodeType: h.nodeType }) : undefined) ??
          findVarAt(graph, h.file, h.line, h.name, h.col) ??
          (h.name ? findVarByName(graph, h.file, h.name, h.line) : undefined);
    add(
      v,
      h.label,
      sourceRuntime(h.taxonomy),
      h.taxonomy,
      DEBUG_UNRESOLVED
        ? `${h.taxonomy} '${h.name ?? `call@${h.line}:${h.col}`}' @ ${base}:${h.line} (${h.label})`
        : undefined,
    );
  }
  for (const c of custom) {
    if (!c.identifier && c.line === undefined) continue;
    const v =
      (c.line !== undefined && c.file ? findVarAt(graph, c.file, c.line, c.identifier) : undefined) ??
      (c.identifier ? findVarByNameAnyFile(graph, c.file, c.identifier, c.line) : undefined);
    add(v, c.label ?? `custom source '${c.identifier ?? `${c.file}:${c.line}`}'`, 'unknown', 'custom');
  }
  return { vars, labels, runtimes, taxonomies, unresolved };
}

/**
 * Which mechanism anchored a sink.
 *
 * `spec-match` is Jelly's own pattern match on the advisory's `apiPattern`;
 * every other value is a Marabou model anchoring a sink Jelly's access-path
 * match cannot express (a detached wrapper method, a hook-returned callable, a
 * spec-less builtin).
 */
export type SinkOrigin =
  | 'spec-match'
  | 'wrapper-alias'
  | 'auto-wrapper'
  | 'returned-callable'
  | 'builtin';

/** A vulnerable call site (sink) with its candidate argument vars. */
export interface SinkSite {
  /** Absolute file path of the call expression. */
  file: string;
  line: number;
  /** Callee label, e.g. "contentClient.get()". */
  label: string;
  /** The anchored argument (or fallback call-result) vars — each the sink's OWN variable, not its representative. */
  vars: any[];
  /**
   * The argument's own source location per anchored variable (1-based column).
   * When Jelly unified that argument's binding with a variable elsewhere, the
   * reached variable's location is the OTHER one; the flow graph ends the trace
   * here instead, and says so.
   */
  args?: { var: any; line: number; col: number; name?: string }[];
  /**
   * How this sink was anchored.
   *
   * Previously discoverable only by substring-matching the DISPLAY label for
   * `[wrapper]` / `[auto-wrapper`, which made "is this sink Jelly's or
   * Marabou's?" a question about prose. The labels are unchanged; the structure
   * rides alongside.
   */
  origin: SinkOrigin;
  /** Structured detail behind the label, for the enrichment card. */
  meta?: { package?: string; factory?: string; receiver?: string; method?: string; via?: string };
}

/** One tainted sink: a call site reached by user input, with the flow path. */
export interface SinkPath {
  /** Display path of the call site. */
  file: string;
  line: number;
  label: string;
  path: TaintPathNode[];
  /** Execution runtime of the sink (web only): `client` | `server`. */
  runtime?: Runtime;
}

/** The call shapes a spec's apiPatterns say the vulnerable API can take. */
export interface SinkShapeFilter {
  /** Allowed member-call property names (e.g. {append}). */
  methods: Set<string>;
  /** Allow an Identifier-callee call: the package called/constructed directly. */
  allowBareCall: boolean;
  /** A pattern we can't reduce to a concrete shape → disable filtering (fail open). */
  wildcard: boolean;
}

/** Fail-open filter: keep every sink (used when no apiPatterns are supplied). */
const NO_SINK_FILTER: SinkShapeFilter = { methods: new Set(), allowBareCall: false, wildcard: true };

/**
 * Derive the allowed sink call shapes from a spec's apiPatterns, so sink sites
 * whose callee cannot be the vulnerable API get dropped. This removes the
 * spurious matches Jelly's approximate interpretation (`--approx`) attributes to
 * unrelated receivers — e.g. a `.get()` call flagged for a form-data spec whose
 * only method is `.append`.
 *
 * Rule per `call <glob>SUFFIX` pattern, on the LAST access-path step:
 *   - no step / `()` / only `.default` (the ESM default-export model, which has
 *     no literal member in the source) → the package is CALLED directly → bare call
 *   - trailing `.name` → the vulnerable call is `x.name(...)` → member method `name`
 * Non-`call` patterns or wildcards (`**`, `?`, arg/type filters) → fail open.
 * Empty patterns → fail open (no filtering).
 */
export function allowedSinkShapes(patterns: string[]): SinkShapeFilter {
  const methods = new Set<string>();
  let allowBareCall = false;
  let wildcard = patterns.length === 0;
  for (const raw of patterns) {
    const p = raw.trim();
    if (!p.startsWith('call ')) { wildcard = true; continue; } // read/write/import/component
    const gt = p.indexOf('>', p.indexOf('<'));
    if (gt < 0) { wildcard = true; continue; }
    const suffix = p.slice(gt + 1).trim();
    if (/[*?[\]:]/.test(suffix)) { wildcard = true; continue; } // wildcards / arg / type filters
    // Tokenize the trailing access path into `.name` and `()` steps; the default
    // export model step has no literal member in source, so ignore it.
    const steps = (suffix.match(/\.[A-Za-z_$][\w$]*|\(\)/g) ?? []).filter((s) => s !== '.default');
    const last = steps[steps.length - 1];
    if (!last || last === '()') allowBareCall = true;
    else methods.add(last.slice(1));
  }
  return { methods, allowBareCall, wildcard };
}

/** Whether a resolved call site's callee can be the vulnerable API. */
export function sinkShapeAllowed(callNode: any, f: SinkShapeFilter): boolean {
  if (f.wildcard) return true;
  const c = callNode.callee;
  if (c?.type === 'MemberExpression' || c?.type === 'OptionalMemberExpression') {
    // `x.prop(...)` — keep only if `prop` is a named vulnerable method. A dynamic
    // property (`x[e]()`) can't be disproven, so keep it.
    if (c.computed || c.property?.type !== 'Identifier') return true;
    return f.methods.has(c.property.name);
  }
  // `name(...)` — either the package called directly (`allowBareCall`) OR the
  // NAMED-import form of a `<pkg>.name` method: `import { name } from 'pkg'` then
  // a bare `name(...)`. The access path Jelly matched is the same `<pkg>.name`,
  // only the call syntax differs, so accept a bare callee whose identifier is one
  // of the vulnerable method names.
  if (c?.type === 'Identifier') return f.allowBareCall || f.methods.has(c.name);
  // Call-result callee (`foo()(...)`) or anything unusual → can't disprove → keep.
  return true;
}

/**
 * Group the vulnerable call sites (from Jelly matches) into DISTINCT sinks, each
 * carrying its argument vars. Deduped by call site, so an advisory's many
 * apiPatterns collapse to the actual call expressions. `filter` (from the spec's
 * apiPatterns) drops call sites whose shape can't be the vulnerable API.
 */
/**
 * Recover a sink's CallExpression node by RE-PARSING its source file, for the
 * case where Jelly created no value-flow var for the call — a VOID/side-effect
 * sink whose result is discarded (`_.set(obj, path, value);`, `parseString(xml,
 * cb)`). Without a call var `findCallExprAt` returns nothing and the sink is
 * skipped entirely, so a genuinely-reached vulnerable call never taint-confirms.
 * The call's ARGUMENTS (params/bindings) still have vars, resolvable by name — so
 * recovering the AST lets the sink anchor on them. Best-effort; parse failure →
 * undefined (unchanged behaviour). Cached per file (one parse per sink file).
 */
const REPARSE_CACHE = new Map<string, any | null>();
const REPARSE_PLUGINS = [
  'jsx', 'typescript', 'classProperties', 'classPrivateProperties', 'classPrivateMethods',
  'decorators-legacy', 'objectRestSpread', 'exportDefaultFrom', 'dynamicImport',
] as const;
/** The file's Babel AST (one parse per file, shared by every re-parse consumer); null when unparseable. */
function parseSourceCached(file: string): any | null {
  let ast = REPARSE_CACHE.get(file);
  if (ast === undefined) {
    try {
      const code = readFileSync(file, 'utf8');
      ast = babelParse(code, { sourceType: 'module', errorRecovery: true, plugins: [...REPARSE_PLUGINS] });
    } catch {
      ast = null;
    }
    REPARSE_CACHE.set(file, ast);
  }
  return ast;
}

// @babel/traverse's CJS default is wrapped by Node's ESM interop; unwrap it.
const babelTraverse = ((traverseModule as unknown as { default?: unknown }).default ??
  traverseModule) as unknown as (ast: unknown, visitors: unknown) => void;

/**
 * Per file: every identifier READ, keyed `line:col` (1-based column), mapped to
 * the location of the binding that GOVERNS it by Babel's scope rules. Built once
 * per sink file.
 */
const BINDING_CACHE = new Map<string, Map<string, { line: number; col: number }> | null>();

/**
 * The binding a name read at (`line`, `col`) resolves to — scope-accurate, where
 * {@link findVarByName}'s "last same-named binding before the line" is a
 * heuristic. The two differ exactly when a same-named binding of ANOTHER function
 * sits between the governing one and the read (joi's `base.js` binds `value`
 * in a dozen methods): the heuristic then anchors the sink on a parameter the
 * value never flows through. Used first; the heuristic stays as the fallback
 * for a binding Jelly gave no variable (so no reach is ever lost to this).
 */
function governingBindingAt(file: string, line: number, col: number, name: string): { line: number; col: number } | undefined {
  let idx = BINDING_CACHE.get(file);
  if (idx === undefined) {
    const ast = parseSourceCached(file);
    if (!ast) idx = null;
    else {
      const map = new Map<string, { line: number; col: number }>();
      try {
        babelTraverse(ast, {
          Identifier(p: any) {
            const l = p.node.loc;
            if (!l) return;
            const b = p.scope.getBinding(p.node.name);
            const bl = b?.identifier?.loc;
            if (!bl) return;
            map.set(`${l.start.line}:${l.start.column + 1}`, { line: bl.start.line, col: bl.start.column + 1 });
          },
        });
        idx = map;
      } catch {
        idx = null;
      }
    }
    BINDING_CACHE.set(file, idx);
  }
  const hit = idx?.get(`${line}:${col}`);
  return hit && name ? hit : undefined;
}

/** The variable declared exactly at a binding's location (same file, line, name and column). */
function varAtBinding(graph: FlowGraph, file: string, at: { line: number; col: number }, name: string): any | undefined {
  const bucket = graph.byBaseLine.get(`${path.basename(file)}:${at.line}`);
  if (!bucket) return undefined;
  return bucket.find((v) => {
    const l = graph.locCache.get(v);
    return !!l && l.name === name && l.col === at.col && sameSourceFile(l.file, file);
  });
}

/** A name read at a node: its governing binding's variable, when Jelly has one. */
function varByScope(graph: FlowGraph, file: string, id: { name: string; loc?: any }): any | undefined {
  const start = id.loc?.start;
  if (!start) return undefined;
  const at = governingBindingAt(file, start.line, start.column + 1, id.name);
  return at ? varAtBinding(graph, file, at, id.name) : undefined;
}

function findCallNodeInSource(file: string, line: number, col: number): any | undefined {
  const ast = parseSourceCached(file);
  if (!ast) return undefined;
  // Collect every CallExpression on the match line; pick the one whose start
  // column best matches the match (Babel columns are 0-based; Jelly match cols
  // have been seen as either, so compare against both). Falls back to the
  // narrowest CallExpression spanning the position.
  const onLine: any[] = [];
  const spanning: any[] = [];
  const visit = (n: any): void => {
    if (!n || typeof n.type !== 'string') return;
    if ((n.type === 'CallExpression' || n.type === 'OptionalCallExpression' || n.type === 'NewExpression') && n.loc) {
      if (n.loc.start.line === line) onLine.push(n);
      if (n.loc.start.line <= line && n.loc.end.line >= line) spanning.push(n);
    }
    for (const k of Object.keys(n)) {
      const v = (n as any)[k];
      if (k === 'loc' || k === 'leadingComments' || k === 'trailingComments') continue;
      if (Array.isArray(v)) { for (const c of v) if (c && typeof c.type === 'string') visit(c); }
      else if (v && typeof v.type === 'string') visit(v);
    }
  };
  visit(ast.program ?? ast);
  if (onLine.length > 0) {
    onLine.sort((a, b) => {
      const da = Math.min(Math.abs(a.loc.start.column - col), Math.abs(a.loc.start.column - (col - 1)));
      const db = Math.min(Math.abs(b.loc.start.column - col), Math.abs(b.loc.start.column - (col - 1)));
      return da - db;
    });
    return onLine[0];
  }
  // narrowest spanning
  spanning.sort((a, b) => (a.end - a.start) - (b.end - b.start));
  return spanning[0];
}

/**
 * The calls chained ON a call's result that start at the same position and pass
 * the spec's shape filter (`a([]).process(x).css` → `[a([]).process(x)]`), from
 * the file's cached re-parse (the graph's node carries no parent link).
 */
function chainedCallsAtSameStart(file: string, callNode: any, filter: SinkShapeFilter): any[] {
  const start = callNode?.loc?.start;
  // A fail-open filter names no method, so no chained call is "named by the spec".
  if (!start || filter.wildcard) return [];
  const ast = parseSourceCached(file);
  if (!ast) return [];
  const out: any[] = [];
  const visit = (n: any): void => {
    if (!n || typeof n.type !== 'string') return;
    if (
      (n.type === 'CallExpression' || n.type === 'OptionalCallExpression') &&
      n.loc?.start.line === start.line &&
      n.loc.start.column === start.column &&
      (n.callee?.type === 'MemberExpression' || n.callee?.type === 'OptionalMemberExpression') &&
      !(n.loc.end.line === callNode.loc.end.line && n.loc.end.column === callNode.loc.end.column) &&
      n.loc.end.line >= callNode.loc.end.line &&
      sinkShapeAllowed(n, filter)
    )
      out.push(n);
    for (const k of Object.keys(n)) {
      if (k === 'loc' || k === 'leadingComments' || k === 'trailingComments') continue;
      const v = n[k];
      if (Array.isArray(v)) for (const c of v) visit(c);
      else if (v && typeof v.type === 'string') visit(v);
    }
  };
  visit(ast.program ?? ast);
  return out;
}

export function resolveSinkSites(
  graph: FlowGraph,
  matchLocs: string[],
  filter: SinkShapeFilter = NO_SINK_FILTER,
  /**
   * Calls a request stream is piped INTO (`req.pipe(SINK(...))`), keyed
   * `basename:line`. For these the tainted input is the piped stream, not an
   * argument, so the call's RESULT var is added as a candidate (the matching
   * source is anchored there). Empty/absent → unchanged behaviour.
   */
  pipeSinkKeys: Set<string> = new Set(),
): SinkSite[] {
  const parsed = matchLocs
    .map(parseMatchLoc)
    .filter((p): p is ParsedMatch => p != null)
    .sort((a, b) => a.span - b.span); // narrowest first = the call expression

  const seenCall = new Set<number>();
  const seenReparse = new Set<string>();
  const sites: SinkSite[] = [];
  // Sibling of MARABOU_DEBUG_UNRESOLVED (which covers sources): per-match detail
  // for the sink side. `bucket` vs `sameFile` is the interesting pair — a wide
  // bucket with few same-file entries is the basename collision this resolver
  // used to lose to.
  const DBG = process.env.MARABOU_DEBUG_SINKS === '1';
  if (DBG) logger.warn(`sinks: resolving ${parsed.length} match location(s)`);
  for (const m of parsed) {
    const callVar = findCallExprAt(graph, m.file, m.line, m.col);
    if (DBG) {
      const b = graph.byBaseLine.get(`${path.basename(m.file)}:${m.line}`) ?? [];
      const same = b.filter((v: any) => graph.locCache.get(v)?.file === m.file);
      const chosen = callVar ? graph.locCache.get(callVar)?.file : undefined;
      logger.warn(
        `sinks:   ${path.basename(m.file)}:${m.line}:${m.col} bucket=${b.length} ` +
          `same-file=${same.length} call=${callVar ? 'yes' : 'no'}` +
          (callVar ? ` anchored-in=${chosen === m.file ? 'the matched file' : String(chosen)}` : ''),
      );
    }
    let callNode: any;
    if (callVar) {
      const callRep = graph.rep(callVar);
      if (seenCall.has(callRep.index)) continue;
      seenCall.add(callRep.index);
      callNode = getNode(callVar);
    } else {
      // GAP A — the sink call produced NO value-flow var: a void/side-effect call
      // whose result is discarded (`_.set(obj, path, value);`, `parseString(xml,
      // cb)`). Recover the call from source so its argument vars (resolvable by
      // name) can still anchor the sink; without this the whole finding is skipped
      // and a genuinely-reached vulnerable call never taint-confirms.
      const rkey = `${path.basename(m.file)}:${m.line}:${m.col}`;
      if (seenReparse.has(rkey)) continue;
      seenReparse.add(rkey);
      callNode = findCallNodeInSource(m.file, m.line, m.col);
      if (DBG) logger.warn(`sinks:     no call var — re-parse ${callNode ? 'recovered the call' : 'found no call'}`);
    }
    if (callNode?.type !== 'CallExpression' && callNode?.type !== 'OptionalCallExpression' && callNode?.type !== 'NewExpression') {
      if (DBG) logger.warn(`sinks:     dropped — node is ${callNode?.type}, not a call or constructor call`);
      continue;
    }
    // H1: curried-invoke sink (`_.template(v)(data)`) — the matched call is the INNER
    // `<pkg>.method(v)`, but the col-tie resolver may land on the OUTER call whose args
    // are `(data)`, missing the tainted inner arg `v`. Unwrap to the inner call when the
    // callee is itself a call that matches the spec's sink shape.
    while (
      (callNode.callee?.type === 'CallExpression' || callNode.callee?.type === 'OptionalCallExpression') &&
      sinkShapeAllowed(callNode.callee, filter)
    ) {
      callNode = callNode.callee;
    }
    if (!sinkShapeAllowed(callNode, filter)) {
      if (DBG) logger.warn(`sinks:     dropped — call shape not named by the spec's apiPattern`);
      continue;
    }

    const vars: any[] = [];
    const args: NonNullable<SinkSite['args']> = [];
    const seenVar = new Set<number>();
    // The sink's OWN variable goes in (one per representative): `firstReached`
    // returns it, so the path ends where the sink reads the value.
    const add = (v: any): boolean => {
      if (!v) return false;
      const r = graph.rep(v);
      if (seenVar.has(r.index)) return false;
      seenVar.add(r.index);
      vars.push(v);
      return true;
    };
    // `add`, remembering which argument the variable stands for.
    const addAt = (v: any, argNode: any): void => {
      if (!add(v)) return;
      const l = argNode?.loc?.start;
      if (l) args.push({ var: v, line: l.line, col: l.column + 1, ...(argNode.type === 'Identifier' ? { name: argNode.name } : {}) });
    };
    // Resolve one argument to its tainted value-flow var(s). A string built by `+`
    // concatenation (`baseUrl + '/users/' + id`) has no var of its own — Jelly gives
    // the `+` result no constraint var — so descend into the operands and anchor on
    // any tainted one; likewise a template literal's interpolated expressions. This
    // catches the ubiquitous URL-building sink (`api.get('/s?q=' + userInput)`), which
    // otherwise fell through to the call-result fallback and was never reached.
    const addArg = (argIn: any): void => {
      // Jelly's parser keeps parentheses as nodes: `sink((<svg/>))`, `sink((a + b))`.
      const arg = unwrapParens(argIn);
      if (!arg) return;
      if (arg.type === 'Identifier') {
        addAt(graph.byNode.get(arg) ?? varByScope(graph, m.file, arg) ?? findVarByName(graph, m.file, arg.name, arg.loc?.start?.line), arg);
      } else if (arg.type === 'BinaryExpression' && arg.operator === '+') {
        addArg(arg.left);
        addArg(arg.right);
      } else if (arg.type === 'TemplateLiteral') {
        for (const e of arg.expressions) addArg(e);
        addAt(graph.byNode.get(arg), arg);
      } else if (arg.type === 'JSXElement' || arg.type === 'JSXFragment') {
        // `new ImageResponse(<svg><text>{label}</text></svg>)` — the argument is an
        // element TREE; what the user controls is an expression inside it (a child,
        // or an attribute value). The element itself has no taint of its own, so
        // anchor on every embedded expression, at any depth.
        const visit = (n: any): void => {
          if (!n || typeof n !== 'object') return;
          if (n.type === 'JSXExpressionContainer') {
            if (n.expression && n.expression.type !== 'JSXEmptyExpression') addArg(n.expression);
            return;
          }
          if (n.type === 'JSXSpreadAttribute' || n.type === 'JSXSpreadChild') return addArg(n.argument ?? n.expression);
          for (const k of ['openingElement', 'attributes', 'children', 'value']) {
            const c = n[k];
            if (Array.isArray(c)) c.forEach(visit);
            else visit(c);
          }
        };
        visit(arg);
        addAt(graph.byNode.get(arg), arg);
      } else if (arg.type === 'SpreadElement') {
        // `sink(...xs)` — Jelly does not model a spread in a call's arguments
        // (`operations.ts` warns "SpreadElement in arguments" and hands the
        // argument NO constraint var), so this node resolves to nothing and the
        // site fell through to the call-RESULT fallback below. The result is the
        // wrong end: taint flows INTO the call, not out of it, so the sink could
        // never be reached.
        //
        // Anchor on the spread's own operand instead: if `xs` is tainted then
        // some element of it lands in a parameter. Coarser than knowing WHICH
        // parameter — but the over-approximation contract cuts this way, and the
        // alternative is losing the flow entirely.
        addArg(arg.argument);
      } else if (arg.type === 'MemberExpression' || arg.type === 'OptionalMemberExpression') {
        // `sink(obj.prop)` / `sink(rest.filter)` / `sink(patch.path)` — Jelly does
        // not propagate a property READ, so the member expression has no var of its
        // own. Anchor on the precise member var if one exists, ELSE on the ROOT
        // object binding: if the object is tainted the property conservatively is
        // too (over-approximation-safe — only ADDS a candidate). Covers a property
        // read off a request binding, a `{...rest}` destructure, or a
        // `JSON.parse(body)` result reaching a sink argument.
        const precise = graph.byNode.get(arg);
        if (precise) addAt(precise, arg);
        let root: any = arg;
        while (root && (root.type === 'MemberExpression' || root.type === 'OptionalMemberExpression')) {
          root = root.object;
          // Every object ALONG the chain, not only its two ends: in
          // `sink(req.body.address)` the source is `req.body` — neither the full
          // read (no edge into it) nor the root `req` (never tainted as a whole).
          if (root && (root.type === 'MemberExpression' || root.type === 'OptionalMemberExpression')) {
            const mid = graph.byNode.get(root);
            if (mid) addAt(mid, root);
          }
        }
        if (root?.type === 'Identifier')
          addAt(graph.byNode.get(root) ?? varByScope(graph, m.file, root) ?? findVarByName(graph, m.file, root.name, root.loc?.start?.line), root);
      } else {
        addAt(graph.byNode.get(arg), arg);
      }
    };
    if (Array.isArray(callNode.arguments)) {
      for (const arg of callNode.arguments) addArg(arg);
    }
    // A method CHAINED on the matched call at the same start position —
    // `postcss([]).process(css)`: the inner `postcss([])` and the outer
    // `.process(…)` both start at the match column, and the column tie landed on
    // the inner call, whose argument is the plugin list. When the spec names the
    // chained method, its arguments are the sink's too (the H1 unwrap's mirror:
    // that one steps OUT to the inner call, this steps IN to the outer).
    for (const outer of chainedCallsAtSameStart(m.file, callNode, filter)) {
      for (const arg of outer.arguments) addArg(arg);
    }
    // Fallback: no resolvable args → anchor on the call-result var itself (only
    // available on the Jelly-var path; the re-parse path has no call var).
    if (vars.length === 0 && callVar) add(callVar);
    // AFTER the call-result fallback, so a receiver never stands in for missing arguments
    // (the fallback is how a bare handler parameter passed straight to the sink is found).
    // The RECEIVER of a matched method call on a local value: `candidate.isInSubnet(NET)`
    // where `candidate` was built from user input is the vulnerable method running on an
    // attacker-shaped object, whatever its argument is. The site is a Jelly match, so
    // the receiver is an instance of the package; a namespace or module binding is never
    // tainted, so this only ever adds a candidate for a VALUE.
    if (callNode.type !== 'NewExpression' && (callNode.callee?.type === 'MemberExpression' || callNode.callee?.type === 'OptionalMemberExpression')) {
      const recv = callNode.callee.object;
      if (recv?.type === 'Identifier') addArg(recv);
    }
    // Piped-into sink (`req.pipe(tar.x({cwd}))`): the tainted stream reaches the
    // CALL, not its options argument, so add the call-result var as a candidate
    // (the request-stream source is anchored on the same var). Over-approximation-
    // safe — only ADDS a candidate, and only for calls the source pass flagged.
    if (callVar && pipeSinkKeys.has(`${path.basename(m.file)}:${m.line}`)) add(callVar);
    // Re-parse path with no resolvable argument var: nothing to anchor, skip
    // (never happens on the Jelly-var path — the call-result fallback guarantees ≥1).
    if (vars.length === 0) {
      if (DBG) logger.warn(`sinks:     dropped — no resolvable sink var (void call, args unresolved)`);
      continue;
    }

    const cl = callVar ? varLoc(callVar) : undefined;
    sites.push({
      file: cl?.file ?? m.file,
      line: cl?.line ?? m.line,
      label: calleeLabel(callNode),
      vars,
      ...(args.length ? { args } : {}),
      origin: 'spec-match',
    });
  }
  return sites;
}

/**
 * Build extra sink sites from app WRAPPER calls (`sinkAliases`). For each hit
 * matching a declared alias, resolve the tainted argument to a value-flow var
 * and anchor a sink there — app code reachable from user input, bridging the
 * factory/dynamic-dispatch indirection Jelly can't trace (e.g. `Api(base).GET(url)`
 * where `GET` is `axios.get`). Only ADDS sinks — over-approximation-safe.
 */
/**
 * Anchor sinks on AUTO-detected wrapper call sites (`resolveSinkAliasSites`'
 * generic sibling). Each hit is already PROVEN to route its argument through an
 * app wrapper that forwards to `hit.package`.`hit.method`; the caller passes only
 * the hits whose (package, method) match the advisory. Anchors the URL argument
 * (index 0 — the forwarded value). Only ADDS sinks — over-approximation-safe.
 */
export function resolveAutoSinkAliasSites(graph: FlowGraph, hits: AutoSinkAliasHit[]): SinkSite[] {
  const sites: SinkSite[] = [];
  const seen = new Set<number>();
  for (const h of hits) {
    const argRef = h.args.find((x) => x.index === 0);
    if (!argRef) continue;
    const v =
      findVarAt(graph, h.file, argRef.line, argRef.name) ??
      (argRef.name ? findVarByName(graph, h.file, argRef.name, argRef.line) : undefined);
    if (!v) continue;
    const rep = graph.rep(v);
    if (seen.has(rep.index)) continue; // one sink per distinct tainted var
    seen.add(rep.index);
    sites.push({
      file: h.file,
      line: h.line,
      label: `${h.via}(...).${h.method}() [auto-wrapper → ${h.package}]`,
      vars: [rep],
      origin: 'auto-wrapper',
      meta: { package: h.package, method: h.method, via: h.via },
    });
  }
  return sites;
}

export function resolveSinkAliasSites(
  graph: FlowGraph,
  hits: SinkAliasHit[],
  aliases: SinkAliasInput[],
): SinkSite[] {
  const sites: SinkSite[] = [];
  const seen = new Set<number>();
  for (const h of hits) {
    for (const a of aliases) {
      if (a.method !== h.method) continue;
      if (a.receiver && a.receiver !== h.receiver) continue;
      if (a.file && !h.file.endsWith(a.file)) continue;
      const argRef = h.args.find((x) => x.index === (a.arg ?? 0));
      if (!argRef) continue;
      const v =
        findVarAt(graph, h.file, argRef.line, argRef.name) ??
        (argRef.name ? findVarByName(graph, h.file, argRef.name, argRef.line) : undefined);
      if (!v) continue;
      const rep = graph.rep(v);
      if (seen.has(rep.index)) continue; // one sink per distinct tainted var
      seen.add(rep.index);
      sites.push({
        file: h.file,
        line: h.line,
        label: `${h.receiver ? `${h.receiver}.` : ''}${h.method}() [wrapper]`,
        vars: [rep],
        origin: 'wrapper-alias',
        ...(h.receiver ? { meta: { receiver: h.receiver, method: h.method } } : { meta: { method: h.method } }),
      });
    }
  }
  return sites;
}

/**
 * Build sink sites from calls of a factory-returned callable (`returnedSinks`).
 * For each `nav(arg)` where `nav` was bound from a matching factory (e.g.
 * `useNavigate()`), anchor a sink on the declared argument. Bridges the
 * hook-returns-callable indirection Jelly's access-path match can't express (it
 * lands on the factory call, which takes no tainted arg). Only ADDS sinks.
 */
export function resolveReturnedSinkSites(
  graph: FlowGraph,
  hits: ReturnedSinkHit[],
  returnedSinks: ReturnedSinkInput[],
): SinkSite[] {
  const sites: SinkSite[] = [];
  const seen = new Set<number>();
  for (const h of hits) {
    for (const rs of returnedSinks) {
      if (rs.factory !== h.factory) continue;
      const argRef = h.args.find((x) => x.index === (rs.arg ?? 0));
      if (!argRef) continue;
      // An identifier argument by name, else the exact value at the position; a
      // member-chain argument (`validate(req.body)`) has no var of its own, so it
      // anchors on the chain's ROOT binding — the same coarse, over-approximation-
      // safe rule the spec-match resolver applies to member arguments.
      const v = argRef.name
        ? (varByScope(graph, h.file, { name: argRef.name, loc: { start: { line: argRef.line, column: argRef.col - 1 } } }) ??
          findVarAt(graph, h.file, argRef.line, argRef.name) ??
          findVarByName(graph, h.file, argRef.name, argRef.line))
        : argRef.root
          ? // a member chain starts at its root identifier, so the argument's position IS the root's
            (varByScope(graph, h.file, { name: argRef.root, loc: { start: { line: argRef.line, column: argRef.col - 1 } } }) ??
            findVarByName(graph, h.file, argRef.root, argRef.line) ??
            findVarAt(graph, h.file, argRef.line, undefined, argRef.col))
          : findVarAt(graph, h.file, argRef.line, undefined, argRef.col);
      if (!v) continue;
      const rep = graph.rep(v);
      if (seen.has(rep.index)) continue; // one sink per distinct tainted var
      seen.add(rep.index);
      sites.push({
        file: h.file,
        line: h.line,
        label: `${h.factory}()→callable`,
        vars: [rep],
        origin: 'returned-callable',
        meta: { factory: h.factory },
      });
    }
  }
  return sites;
}

/** Resolve built-in DOM-XSS sink sites (`el.innerHTML = x`, `eval(x)`, …). */
export function resolveDomXssSites(graph: FlowGraph, hits: DomXssHit[]): SinkSite[] {
  const sites: SinkSite[] = [];
  const seen = new Set<number>();
  for (const h of hits) {
    const v =
      // A NAMELESS argument written as a call (`el.innerHTML = store.getItem('k')`,
      // `= render(x)`): the value is the call's RESULT, resolved the way a bridge
      // endpoint is — by position and node type, never "some variable on the line".
      (!h.arg.name && (h.arg.nodeType === 'CallExpression' || h.arg.nodeType === 'AwaitExpression' || h.arg.nodeType === 'MemberExpression')
        ? resolveEndpoint(graph, { file: h.file, line: h.arg.line, col: h.arg.col, nodeType: h.arg.nodeType })
        : undefined) ??
      findVarAt(graph, h.file, h.arg.line, h.arg.name) ??
      (h.arg.name ? varByScope(graph, h.file, { name: h.arg.name, loc: { start: { line: h.arg.line, column: h.arg.col - 1 } } }) : undefined) ??
      (h.arg.name ? findVarByName(graph, h.file, h.arg.name, h.arg.line) : undefined);
    // A member read (`el.innerHTML = data.html`): a field of a tainted object is
    // tainted, and Jelly gives the read no edge from an object it has no tokens
    // for — so the object the field is read off is a sink variable too.
    const root = h.arg.rootName
      ? (varByScope(graph, h.file, { name: h.arg.rootName, loc: { start: { line: h.arg.line, column: h.arg.col - 1 } } }) ?? findVarByName(graph, h.file, h.arg.rootName, h.arg.line))
      : undefined;
    if (!v && !root) continue;
    const own = v ?? root;
    const rep = graph.rep(own);
    if (seen.has(rep.index)) continue;
    seen.add(rep.index);
    sites.push({
      file: h.file,
      line: h.line,
      label: h.label,
      vars: v && root && graph.rep(root).index !== rep.index ? [v, root] : [own],
      args: [{ var: own, line: h.arg.line, col: h.arg.col, ...(h.arg.name ? { name: h.arg.name } : {}) }],
      origin: 'builtin',
    });
  }
  return sites;
}

/**
 * Data-flow from user input to EVERY reachable sink (not just the first). One
 * full BFS from all sources, then per sink reconstruct the shortest path.
 * Surfacing all reachable sinks lets a genuinely-unguarded sink show alongside a
 * sanitized one — Marabou has no sanitizer model, so it reports every reachable
 * sink and leaves the "is this guarded?" call to the analyst (over-approx).
 */
export function taintToAllSinks(
  graph: FlowGraph,
  sources: any[],
  sinkSites: SinkSite[],
  projectPath: string,
  runtimeScope?: { sourceRuntimes: Runtime[]; sinkRuntimes: Runtime[] },
  /**
   * Optional sink for the reached VARIABLE chains, one per hit, in hit order.
   * Supplied only when a caller intends to build the enriched flow graph; the
   * taint result itself is unchanged either way.
   */
  collectChains?: number[][],
  /**
   * Parallel to `collectChains`: the reached sink argument's own source location
   * (from `SinkSite.args`), or undefined when the site recorded none.
   */
  collectSinkArgs?: ({ line: number; col: number; name?: string } | undefined)[],
): SinkPath[] {
  if (sources.length === 0 || sinkSites.length === 0) return [];

  const toHit = (
    site: SinkSite,
    parent: Map<number, any | null>,
    reached: any,
    runtime?: Runtime,
  ): SinkPath => {
    const { path, vars } = reconstruct(graph, parent, reached, projectPath);
    // The variable chain is what the flow-graph serializer seeds from; it is
    // collected out of band so `SinkPath` stays the display shape it has always
    // been (and stays JSONB-compatible for the persisted taint result).
    collectChains?.push(vars);
    if (collectSinkArgs) {
      const a = site.args?.find((x) => x.var === reached || graph.rep(x.var) === graph.rep(reached));
      collectSinkArgs.push(a ? { line: a.line, col: a.col, ...(a.name ? { name: a.name } : {}) } : undefined);
    }
    return {
      file: displayPath(site.file, projectPath),
      line: site.line,
      label: site.label,
      path,
      ...(runtime && runtime !== 'unknown' ? { runtime } : {}),
    };
  };

  // Is there an actual runtime split to enforce? Only when some source AND some
  // sink are runtime-specific. Otherwise (RN, all-client SPA) this is a no-op and
  // we take the original single-BFS path — preserving existing behavior exactly.
  const scoped =
    !!runtimeScope &&
    runtimeScope.sourceRuntimes.some((r) => r !== 'unknown') &&
    runtimeScope.sinkRuntimes.some((r) => r !== 'unknown');

  /**
   * Ask, of concrete points in real code, whether the taint BFS reached them:
   * `MARABOU_DEBUG_TAINT_AT=pageA/index.js:190,_base/index.js:318`.
   *
   * This answers "where does the flow actually die", which is the one question a
   * fixture cannot answer — a fixture reproduces a construct you already suspect,
   * and the whole difficulty is that the suspicion is usually wrong. Each entry is
   * a PATH SUFFIX plus a line, because a basename alone is ambiguous in exactly the
   * apps worth probing. The reported `bucket` vs `sameFile` counts are also how the
   * basename collision was sized.
   */
  const probe = (parent: Map<number, any>, tag: string): void => {
    const spec = process.env.MARABOU_DEBUG_TAINT_AT;
    if (!spec) return;
    logger.warn(`taint[${tag}]: ${parent.size} vars reached from ${sources.length} sources`);
    for (const at of spec.split(',')) {
      const i = at.trim().lastIndexOf(':');
      const suffix = at.trim().slice(0, i);
      const ln = at.trim().slice(i + 1);
      const bucket = graph.byBaseLine.get(`${path.basename(suffix)}:${ln}`) ?? [];
      const same = bucket.filter((v: any) => sameSourceFile(graph.locCache.get(v)?.file, suffix));
      const reached = same.filter((v: any) => parent.has(graph.rep(v).index));
      // Name AND type, because at a line like `K.prototype.m = function (cfg)`
      // "one Identifier reached" is ambiguous between `K` and the parameter, and
      // that ambiguity is the difference between two very different diagnoses.
      const describe = (v: any): string => {
        const l = graph.locCache.get(v);
        return l?.name ? `${l.type}:${l.name}` : `${l?.type}`;
      };
      const kinds = [...new Set(reached.map(describe))].join(',');
      const missed = [...new Set(same.filter((v: any) => !reached.includes(v)).map(describe))].join(',');
      logger.warn(
        `taint[${tag}]:   ${at} bucket=${bucket.length} sameFile=${same.length} ` +
          `reached=${reached.length}` +
          (reached.length ? ` [${kinds}]` : '') +
          (missed ? ` missed=[${missed}]` : ''),
      );
    }
  };

  if (!scoped) {
    const parent = bfsParents(graph, sources);
    probe(parent, 'single');
    const hits: SinkPath[] = [];
    sinkSites.forEach((site, i) => {
      const reached = firstReached(graph, site, parent);
      if (reached) hits.push(toHit(site, parent, reached, runtimeScope?.sinkRuntimes[i]));
    });
    return hits;
  }

  // Runtime-scoped: a client sink is only reachable from client (or unknown)
  // sources, a server sink from server (or unknown) sources; an unknown sink from
  // either. Two BFS passes cover both compatible source sets.
  const { sourceRuntimes, sinkRuntimes } = runtimeScope;
  const clientSeeds: any[] = [];
  const serverSeeds: any[] = [];
  sources.forEach((s, i) => {
    const rt = sourceRuntimes[i] ?? 'unknown';
    if (rt !== 'server') clientSeeds.push(s); // client + unknown
    if (rt !== 'client') serverSeeds.push(s); // server + unknown
  });
  const parentClient = bfsParents(graph, clientSeeds);
  const parentServer = bfsParents(graph, serverSeeds);
  probe(parentClient, 'client');
  probe(parentServer, 'server');

  const hits: SinkPath[] = [];
  sinkSites.forEach((site, i) => {
    const rt = sinkRuntimes[i] ?? 'unknown';
    const maps: Map<number, any | null>[] =
      rt === 'client' ? [parentClient] : rt === 'server' ? [parentServer] : [parentClient, parentServer];
    for (const parent of maps) {
      const reached = firstReached(graph, site, parent);
      if (reached) {
        hits.push(toHit(site, parent, reached, rt));
        break;
      }
    }
  });
  return hits;
}

/** BFS from `seeds` over the forward flow graph; returns first-visit parents. */
function bfsParents(graph: FlowGraph, seeds: any[]): Map<number, any | null> {
  const parent = new Map<number, any | null>();
  const q: any[] = [];
  for (const s of seeds) {
    const r = graph.rep(s);
    if (!parent.has(r.index)) {
      parent.set(r.index, null);
      q.push(r);
    }
  }
  for (let i = 0; i < q.length; i++) {
    const cur = q[i]!;
    for (const nxt of graph.fwd.get(cur.index) ?? []) {
      if (!parent.has(nxt.index)) {
        parent.set(nxt.index, cur);
        q.push(nxt);
      }
    }
  }
  return parent;
}

/**
 * The first of a sink's candidate vars that the BFS reached, if any — the
 * sink's OWN variable, not its representative. Jelly's cycle elimination
 * unifies variables that always hold the same values (`$_match(value)` and the
 * `$_createError(…, value)` it calls, in joi) under one representative whose
 * location is one member's; the path must end where the sink reads the value.
 */
function firstReached(graph: FlowGraph, site: SinkSite, parent: Map<number, any | null>): any | undefined {
  for (const v of site.vars) {
    if (parent.has(graph.rep(v).index)) return v;
  }
  return undefined;
}

function calleeLabel(node: any): string {
  const c = node.callee;
  if (c?.type === 'MemberExpression' && c.property?.type === 'Identifier') {
    const obj =
      c.object?.type === 'Identifier'
        ? `${c.object.name}.`
        : c.object?.type === 'CallExpression'
          ? '().'
          : '';
    return `${obj}${c.property.name}()`;
  }
  if (c?.type === 'Identifier') return `${c.name}()`;
  return 'call';
}

/**
 * Rebuild a source→sink chain as display hops AND as variable indices.
 *
 * `TaintPathNode` is a display shape with no variable index on it, so a path
 * alone cannot be rejoined to the graph that produced it. The flow-graph
 * serializer needs exactly that join, and re-walking `parent` afterwards would
 * risk drifting from the walk that produced the displayed path.
 */
function reconstruct(
  graph: FlowGraph,
  parent: Map<number, any | null>,
  end: any,
  projectPath: string,
): { path: TaintPathNode[]; vars: number[] } {
  // `end` is the sink's own variable (see `firstReached`); the parents are
  // representatives, so the walk up starts from its representative.
  const chain: any[] = [end];
  let n: any = parent.get(graph.rep(end).index) ?? null;
  while (n) {
    chain.unshift(n);
    n = parent.get(n.index) ?? null;
  }
  // Representatives, except the last: the sink's own variable, so the flow
  // graph anchors the final hop where the sink reads it (its representative
  // may sit in another function entirely).
  const vars = chain.map((v, i) => (i === chain.length - 1 ? v.index : graph.rep(v).index) as number);
  const path = chain.map((v, i) => {
    const prev = chain[i - 1];
    const claims = prev
      ? graph.bridgeKind.get(`${graph.rep(prev).index}->${graph.rep(v).index}`)
      : undefined;
    // A hop is MARKED bridged only when a construct actually added the edge it
    // arrived by. A claim that merely corroborates an edge Jelly (or an earlier
    // bridge) already had describes real flow, not a modelled hop — labelling it
    // would overstate how much of the path is asserted rather than observed.
    const added = claims?.find((c) => !c.corroborated);
    return { ...pathNode(v, projectPath, added?.technique), ...(added?.note ? { note: added.note } : {}) };
  });
  return { path, vars };
}

// ---- var locators -------------------------------------------------------
/**
 * Do these two paths denote the same source file?
 *
 * The flow graph's `VarLoc.file` is whatever the backend could supply — absolute
 * for the in-process backends, possibly package-relative for a rebuilt one — while
 * the caller always holds an absolute path. So exact equality is tried first and a
 * suffix match second, anchored on a separator: without that anchor `a/index.js`
 * would match `banana/index.js`, which is the very confusion this exists to stop.
 */
function sameSourceFile(varFile: string | undefined, file: string): boolean {
  if (!varFile) return false;
  if (varFile === file) return true;
  const [long, short] = varFile.length >= file.length ? [varFile, file] : [file, varFile];
  return long.endsWith(short) && long[long.length - short.length - 1] === path.sep;
}

/**
 * These locators take the FULL path, not a basename.
 *
 * Both indexes are keyed by basename, which in a real app is a heavy collision:
 * `index.js` is the single most common filename in a `dist/` tree, and the bucket
 * for one `index.js:<line>` can hold variables from hundreds of unrelated files.
 * Resolving on the basename alone therefore anchors a source, a bridge endpoint or
 * a sink in an arbitrary OTHER file, where it is unreachable — measured on a real
 * micro-frontend, this is why 27 axios findings whose taint chain was fully modelled
 * still came out `no-path`.
 *
 * So the full path filters the bucket first, and the basename remains only as a
 * FALLBACK, for a backend that cannot supply a comparable path. That fallback is
 * the pre-existing behaviour, kept so this can only ever narrow a wrong match, never
 * lose a right one.
 */
function findVarAt(
  graph: FlowGraph,
  file: string,
  line: number,
  name?: string,
  col?: number,
): any | undefined {
  const bucket = graph.byBaseLine.get(`${path.basename(file)}:${line}`);
  if (!bucket) return undefined;
  const sameFile = bucket.filter((v) => sameSourceFile(graph.locCache.get(v)?.file, file));
  const candidates = sameFile.length > 0 ? sameFile : bucket;
  if (!name) {
    // No identifier name (a member read like `req.body`, a browser property): pick
    // the var NEAREST the hit's column when we have one — strictly more precise than
    // the arbitrary first var on the line, which could be any of several. This is
    // what lets an inline `f(req.body)` argument resolve to the request-read var
    // (and thus propagate into the callee) instead of a neighbouring var.
    if (col === undefined) return candidates[0];
    let best: any;
    let bestD = Infinity;
    for (const v of candidates) {
      const l = graph.locCache.get(v);
      if (!l) continue;
      const d = Math.abs(l.col - col);
      if (d < bestD) {
        bestD = d;
        best = v;
      }
    }
    return best ?? candidates[0];
  }
  for (const v of candidates) {
    if (graph.locCache.get(v)!.name === name) return v;
  }
  return undefined;
}

/**
 * The variable named `name` in `file` — and, when `nearLine` is given, the one
 * whose BINDING governs that line.
 *
 * A name is not unique within a file. Measured on `@acme/common`, one module
 * binds `config` four times: two parameters and two `var`s, in four different
 * scopes. Returning whichever came first in the index anchored the
 * `axios.request(config)` sink on a `config` from an unrelated function, so the
 * sink could never be reached even though the taint arrived at the right one.
 *
 * A read has no constraint variable of its own — Jelly resolves it to the binding
 * — so the binding is what must be found, and lexically a binding precedes its
 * use. Hence: among same-file candidates, the LAST one at or before `nearLine`;
 * failing that the first one after it (a hoisted declaration); failing that the
 * old first-match. A heuristic, but strictly closer than "first in the file", and
 * it cuts both error directions at once — the wrong binding can just as easily be
 * tainted as not.
 */
function findVarByName(
  graph: FlowGraph,
  file: string,
  name: string,
  nearLine?: number,
): any | undefined {
  const bucket = graph.byIdentName.get(name); // Identifier vars with this name
  if (!bucket) return undefined;
  const base = path.basename(file);
  const sameFile: any[] = [];
  let fallback: any;
  for (const v of bucket) {
    const l = graph.locCache.get(v)!;
    if (sameSourceFile(l.file, file)) sameFile.push(v);
    else if (fallback === undefined && l.base === base) fallback = v;
  }
  if (sameFile.length === 0) return fallback;
  if (nearLine === undefined || sameFile.length === 1) return sameFile[0];
  const lineOf = (v: any): number => graph.locCache.get(v)!.line;
  let before: any;
  let after: any;
  for (const v of sameFile) {
    const line = lineOf(v);
    if (line <= nearLine) {
      if (!before || line > lineOf(before)) before = v;
    } else if (!after || line < lineOf(after)) after = v;
  }
  return before ?? after ?? sameFile[0];
}

function findVarByNameAnyFile(
  graph: FlowGraph,
  file: string | undefined,
  name: string,
  nearLine?: number,
): any | undefined {
  const bucket = graph.byIdentName.get(name);
  if (!bucket) return undefined;
  if (!file) return bucket[0];
  return findVarByName(graph, file, name, nearLine);
}

/** Find the CallExpression var whose location covers/starts at line:col. */
/**
 * The call expression at `file:line:col`, or undefined.
 *
 * The index is keyed by BASENAME, which in a real app is a heavy collision: a
 * 1400-file closure put 1512 variables under `index.js:38` alone, from every
 * `index.js` in scope. Picking the nearest column out of that bucket is picking
 * an essentially arbitrary file's call, so the sink gets anchored somewhere else
 * entirely and can never be reached.
 *
 * `VarLoc` already carries the ABSOLUTE path, so prefer entries whose file
 * actually matches; fall back to the whole bucket only when nothing does, which
 * keeps the old behaviour for any backend that cannot supply a path.
 */
export function findCallExprAt(
  graph: FlowGraph,
  file: string,
  line: number,
  col: number,
): any | undefined {
  const bucket = graph.byBaseLine.get(`${path.basename(file)}:${line}`);
  if (!bucket) return undefined;
  // Same comparison as `findVarAt`/`findVarByName` (`sameSourceFile`): a strict `===`
  // missed a backend that reports the same file under a different path form, and the
  // lookup then fell back to the whole basename bucket — the wrong-file anchoring
  // those locators were fixed for.
  const sameFile = bucket.filter((v: any) => sameSourceFile(graph.locCache.get(v)?.file, file));
  const candidates = sameFile.length > 0 ? sameFile : bucket;
  let best: any;
  let bestCol = Infinity;
  for (const v of candidates) {
    const l = graph.locCache.get(v)!;
    // A constructor call is a call: `new Address6(input)` is what a `call <pkg>.Address6`
    // pattern matches, and its argument is the sink. A plain call wins a column tie
    // (`new X().method(a)`: both start at `new`), which keeps every existing anchor.
    if (l.type !== 'CallExpression' && l.type !== 'NewExpression') continue;
    const d = Math.abs(l.col - col) + (l.type === 'NewExpression' ? 0.5 : 0);
    if (d < bestCol) {
      bestCol = d;
      best = v;
    }
  }
  return best;
}

interface ParsedMatch {
  file: string;
  line: number;
  col: number;
  span: number;
}
const MATCH_LOC_RE = /^(.*):(\d+):(\d+):(\d+):(\d+)$/;
function parseMatchLoc(loc: string): ParsedMatch | undefined {
  const m = MATCH_LOC_RE.exec(loc);
  if (!m) return undefined;
  const [, file, sl, sc, el, ec] = m;
  const startLine = Number(sl);
  const span = (Number(el) - startLine) * 10000 + (Number(ec) - Number(sc));
  return { file: file!, line: startLine, col: Number(sc), span };
}
