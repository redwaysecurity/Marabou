/**
 * Value-flow backend that reads Jelly's `dataflow.json` instead of solving a
 * second Andersen fixpoint in this process.
 *
 * Jelly already computes the value flow during pass 1; `--dataflow-json`
 * serializes it. Consuming that artifact means the taint pass pays a JSON load
 * and a parse instead of a full solve — and, unlike the fused strategy, pass 1
 * can stay a subprocess whose heap is freed on exit.
 *
 * WHAT THIS DOES NOT DO: it does not reinterpret, filter or project the graph.
 * Jelly's fixpoint is not decomposable by scope (an excluded package's tokens
 * create edges between in-scope variables, with no way to tell them apart), so
 * the artifact is consumed exactly as produced.
 *
 * Edges come from `subset` alone — that is not a simplification, it is what
 * `buildFlowGraph` already does with `subsetEdges`. `pointsTo` plays the role
 * `getAllVarsAndTokens()` plays there: it SEEDS the node set, so a variable
 * holding tokens but no subset edge is still present and still bridge-able.
 *
 * Output is a `FlowGraph` from the shared `finalizeFlowGraph`, so everything
 * downstream — sources, sinks, bridges, the BFS, runtime scoping, the confirmed
 * cut — runs unchanged.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { finalizeFlowGraph, type FlowGraph } from '../engine.js';
import { logger } from '../../../util/logger.js';

/**
 * Jelly parses AND DESUGARS its inputs (`parsing/parser.ts#parseAndDesugar`):
 * implicit class constructors are synthesized, TypeScript assertions erased,
 * template literals rewritten to concatenation. Constraint variables are
 * anchored to THAT tree, so re-attaching AST nodes with a plain parse yields a
 * different shape at exactly the places the bridge walker inspects — measured
 * as silently lost string-method bridges. Reuse Jelly's own function; it needs
 * no solver, it is a pure parse.
 */
const jellyRequire = createRequire(import.meta.url);
type ParseAndDesugar = (src: string, file: string, f?: unknown) => { program?: unknown } | null;
let parseAndDesugar: ParseAndDesugar | undefined;
function getParser(): ParseAndDesugar {
  if (!parseAndDesugar) {
    const mod = jellyRequire('@cs-au-dk/jelly/lib/parsing/parser.js') as {
      parseAndDesugar: ParseAndDesugar;
    };
    parseAndDesugar = mod.parseAndDesugar;
  }
  return parseAndDesugar;
}
/** Truthy stand-in for the FragmentState: selects the transform variant the
 *  analysis uses, and swallows the diagnostics it would report. */
const PARSE_CTX = { error: () => {}, warn: () => {} };

/** Variable kinds whose live counterpart exposes an AST node via `getNode`. */
const NODE_BEARING = new Set(['NodeVar', 'IntermediateVar']);

export interface DataFlowArtifact {
  version: number;
  /** Analysis root the relative paths resolve against (schema >= 2). */
  basedir?: string;
  files: string[];
  variables: Array<{
    kind: string;
    loc?: string;
    nodeType?: string;
    name?: string;
    file?: number;
    /** Property name, for ObjectPropertyVar / ReadResultVar. */
    prop?: string;
    /** IntermediateVar label (`callee`, `arguments`, …). */
    label?: string;
    /** Enclosing (or owning, for FunctionReturnVar) function index. */
    function?: number;
    repr: string;
  }>;
  subset: Array<[number, number]>;
  pointsTo: Array<[number, number[]]>;
  redirections: Array<[number, number]>;
  approx?: boolean;
  ignoreDependencies?: boolean;
  includePackages?: string[];
}

/** Lowest schema version this consumer understands. */
export const MIN_DATAFLOW_VERSION = 2;

interface Var {
  index: number;
  node: unknown;
  /**
   * Jelly's own `toString()` for this variable, kept ONLY for the variables that
   * got no AST node — the hops a taint path renders as `(unknown):-1`. Without
   * it every one of them collapses to the SAME label (these are plain objects,
   * so `constructor.name` is literally `Object`) and distinct hops read as
   * duplicated rows. Held by reference from the parsed artifact, never rebuilt,
   * and never consulted by a variable that does have a node.
   */
  repr?: string;
  /**
   * Jelly's variable KIND (`NodeVar`, `FunctionReturnVar`, `ObjectPropertyVar`, …)
   * and, when the kind has one, its property name / intermediate label. Carried
   * so a node-less hop can be explained by what it IS (a function's return value,
   * a property read) rather than shown as an opaque repr. Read by the definition
   * layer only; nothing in the taint BFS consults it.
   */
  kind?: string;
  prop?: string;
  label?: string;
}

/** `"fileIdx:sl:sc:el:ec"`; columns are 1-indexed in the artifact. */
function parseLoc(loc: string): { file: number; sl: number; sc: number; el: number; ec: number } | undefined {
  const p = loc.split(':');
  if (p.length !== 5 || p.slice(1).some((x) => x === '?')) return undefined;
  const n = p.map(Number);
  if (n.some((x) => !Number.isFinite(x))) return undefined;
  return { file: n[0]!, sl: n[1]!, sc: n[2]!, el: n[3]!, ec: n[4]! };
}

/**
 * Index a file's nodes by exact span, and by span+type. Several nodes can share
 * one span — in shorthand destructuring (`const {x} = …`) the ObjectProperty and
 * its Identifier are identical spans, and Jelly's variable is the Identifier —
 * so the exported `nodeType` disambiguates.
 */
function indexNodesBySpan(src: string, file: string): Map<string, unknown> {
  const byspan = new Map<string, unknown>();
  let ast: unknown;
  try {
    ast = getParser()(src, file, PARSE_CTX);
  } catch {
    return byspan;
  }
  if (!ast) return byspan;
  const walk = (n: any): void => {
    if (!n || typeof n !== 'object') return;
    if (Array.isArray(n)) {
      for (const c of n) walk(c);
      return;
    }
    if (typeof n.type === 'string' && n.loc) {
      if (!n.loc.filename) n.loc.filename = file;
      const k = `${n.loc.start.line}:${n.loc.start.column + 1}:${n.loc.end.line}:${n.loc.end.column + 1}`;
      const kt = `${k}|${n.type}`;
      if (!byspan.has(kt)) byspan.set(kt, n);
      if (!byspan.has(k)) byspan.set(k, n);
    }
    for (const key in n) {
      if (key === 'loc' || key === 'leadingComments' || key === 'trailingComments') continue;
      walk(n[key]);
    }
  };
  walk(ast);
  return byspan;
}

export interface DataFlowBackendStats {
  variables: number;
  subsetEdges: number;
  pointsToVars: number;
  redirections: number;
  filesParsed: number;
  filesMissing: number;
  nodesAttached: number;
  nodesSynthesized: number;
}

export function loadDataFlowArtifact(artifactPath: string): DataFlowArtifact {
  const a = JSON.parse(readFileSync(artifactPath, 'utf-8')) as DataFlowArtifact;
  if (typeof a.version !== 'number' || !Array.isArray(a.files) || !Array.isArray(a.subset))
    throw new Error(`dataflow artifact at ${artifactPath} is malformed`);
  if (a.version < MIN_DATAFLOW_VERSION)
    throw new Error(
      `dataflow artifact schema v${a.version} is too old (need >= v${MIN_DATAFLOW_VERSION}); regenerate it with the bundled Jelly`,
    );
  return a;
}

/**
 * Build the normalized flow graph from a dataflow artifact.
 *
 * `basedirOverride` is for a RELOCATED tree: every path in the artifact is
 * relative to its recorded root, so a copy of the sources elsewhere is read
 * correctly by pointing the adapter at that path.
 */
export function buildDataflowFlowGraph(
  artifact: DataFlowArtifact,
  basedirOverride?: string,
): { graph: FlowGraph; stats: DataFlowBackendStats } {
  const basedir = basedirOverride ?? artifact.basedir;
  if (!basedir)
    throw new Error('dataflow artifact has no `basedir` and no override was supplied');

  // ---- 1. re-attach AST nodes -------------------------------------------
  const spans = new Map<number, Map<string, unknown>>();
  let filesParsed = 0;
  let filesMissing = 0;
  artifact.files.forEach((rel, i) => {
    const abs = path.resolve(basedir, rel);
    try {
      spans.set(i, indexNodesBySpan(readFileSync(abs, 'utf-8'), abs));
      filesParsed++;
    } catch {
      spans.set(i, new Map());
      filesMissing++;
    }
  });

  // ---- 2. one Var per exported variable ----------------------------------
  const allVars: Var[] = [];
  let nodesAttached = 0;
  let nodesSynthesized = 0;
  for (let i = 0; i < artifact.variables.length; i++) {
    const v = artifact.variables[i]!;
    let node: unknown;
    if (NODE_BEARING.has(v.kind) && v.loc) {
      const l = parseLoc(v.loc);
      const bucket = l && spans.get(l.file);
      const span = l && `${l.sl}:${l.sc}:${l.el}:${l.ec}`;
      // Match on span AND type. A span-only fallback is unsound when the type is
      // known: Jelly synthesizes nodes carrying an enclosing node's location (a
      // class's implicit constructor yields RestElement/Super/... all at the
      // ClassDeclaration's span), and borrowing an unrelated real node collapses
      // distinct variables onto one location.
      const real = span && bucket ? (v.nodeType ? bucket.get(`${span}|${v.nodeType}`) : bucket.get(span)) : undefined;
      if (real) {
        node = real;
        nodesAttached++;
      } else if (l) {
        // Synthetic in the analysis too (Jelly's module-wrapper identifiers sit
        // at a line 0 matching no source text). Keep its own type, name and
        // location; it carries no structure, which is correct.
        node = {
          type: v.nodeType ?? 'Identifier',
          ...(v.name !== undefined ? { name: v.name } : {}),
          loc: {
            filename: path.resolve(basedir, artifact.files[l.file] ?? ''),
            start: { line: l.sl, column: l.sc - 1 }, // varLoc re-adds the +1
            end: { line: l.el, column: l.ec - 1 },
          },
        };
        nodesSynthesized++;
      }
    }
    const meta = {
      kind: v.kind,
      ...(v.prop !== undefined ? { prop: v.prop } : {}),
      ...(v.label !== undefined ? { label: v.label } : {}),
    };
    allVars.push(node === undefined ? { index: i, node, repr: v.repr, ...meta } : { index: i, node, ...meta });
  }

  // ---- 3. representatives -------------------------------------------------
  const repIndex = new Map<number, number>();
  for (const [from, to] of artifact.redirections) repIndex.set(from, to);
  const rep = (x: Var): Var => {
    const t = repIndex.get(x.index);
    return t === undefined ? x : (allVars[t] ?? x);
  };

  // ---- 4. forward adjacency from the subset relation ---------------------
  const fwd = new Map<number, Set<unknown>>();
  for (const [a, b] of artifact.subset) {
    const s = rep(allVars[a]!);
    const d = rep(allVars[b]!);
    if (s.index === d.index) continue;
    let bucket = fwd.get(s.index);
    if (!bucket) fwd.set(s.index, (bucket = new Set()));
    bucket.add(d);
  }

  // ---- 5. nodes are REPRESENTATIVES only ---------------------------------
  // `buildFlowGraph` seeds allVars with `push(rep(v))`, so a variable merged by
  // cycle elimination is never itself a node. Listing them would add entries to
  // the locator indexes and change which variable a source or bridge receiver
  // resolves to.
  const seen = new Set<number>();
  const repVars: Var[] = [];
  for (const v of allVars) {
    const r = rep(v);
    if (seen.has(r.index)) continue;
    seen.add(r.index);
    repVars.push(r);
  }

  const graph = finalizeFlowGraph(rep as (v: unknown) => unknown, repVars, fwd, undefined);
  return {
    graph,
    stats: {
      variables: artifact.variables.length,
      subsetEdges: artifact.subset.length,
      pointsToVars: artifact.pointsTo.length,
      redirections: artifact.redirections.length,
      filesParsed,
      filesMissing,
      nodesAttached,
      nodesSynthesized,
    },
  };
}

/** Load an artifact and build its flow graph, logging what was consumed. */
export function buildFlowGraphFromArtifact(
  artifactPath: string,
  basedirOverride?: string,
): FlowGraph {
  const artifact = loadDataFlowArtifact(artifactPath);
  const { graph, stats } = buildDataflowFlowGraph(artifact, basedirOverride);
  logger.debug(
    `taint: value flow from ${artifactPath} — ${stats.variables} vars, ${stats.subsetEdges} subset edges, ` +
      `${stats.filesParsed} files parsed (${stats.filesMissing} missing), ` +
      `${stats.nodesAttached} nodes attached / ${stats.nodesSynthesized} synthesized` +
      `${artifact.approx ? ', approx' : ''}`,
  );
  if (stats.filesMissing > 0)
    logger.warn(
      `taint: ${stats.filesMissing} file(s) referenced by the dataflow artifact could not be read; ` +
        'their value flow is present but their source positions are approximate.',
    );
  return graph;
}
