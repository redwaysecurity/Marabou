import { useCallback, useEffect, useMemo, useRef, type ReactNode } from 'react';
import ReactFlow, {
  Background,
  BaseEdge,
  Controls,
  EdgeLabelRenderer,
  Handle,
  NodeResizer,
  Position,
  getBezierPath,
  useEdgesState,
  useNodesState,
  type Edge,
  type EdgeProps,
  type Node,
  type NodeChange,
  type NodeProps,
  type ReactFlowInstance,
  type EdgeChange,
} from 'reactflow';
import 'reactflow/dist/style.css';
import type {
  CallNodePayload,
  DefinitionNodePayload,
  DependencyNodePayload,
  FlowEdge,
  FlowNode,
  ValueNodePayload,
  CodeSpan,
} from '../types';
import {
  MARABOU,
  ON_PATH,
  callEdgeLabel,
  callNodeSignature,
  CALL_KIND_META,
  DEFINITION_KIND_META,
  callNodeParts,
  definitionNodeLabel,
  definitionNodeParts,
  dependencyNodeParts,
  type KindMeta,
  definitionSpan,
  transformEdgeSpan,
  dependencyEdgeLabel,
  edgeStroke,
  filterConflict,
  orderedLayout,
  primaryTechnique,
  selectVisible,
  spanText,
  transformEdgeLabel,
  type OriginFilter,
} from '../flow';

type AnyNode =
  | FlowNode<CallNodePayload>
  | FlowNode<ValueNodePayload>
  | FlowNode<DependencyNodePayload>
  | FlowNode<DefinitionNodePayload>;

interface Props {
  nodes: AnyNode[];
  edges: FlowEdge[];
  /** Node ids this finding puts on its own evidence path. */
  highlight: Set<string>;
  filter: OriginFilter;
  /** Only show elements whose technique is in this set (empty = no restriction). */
  techniqueFilter: Set<string>;
  selected?: string;
  /** Technique id -> descriptor, so an empty view can explain ITSELF. */
  techniques?: Record<string, { origin: string; label: string }>;
  onSelect: (id: string | undefined) => void;
  /** Open a node's source, when it has one; `endLine` spans a function's body. */
  onOpen: (file: string, line?: number, endLine?: number, span?: CodeSpan) => void;
  /**
   * The reader pressed Delete/Backspace on the selection: hide these ids. The
   * page owns the hidden set (so it outlives filters, focus and layer switches);
   * nothing is removed from the graph data.
   */
  onHide?: (ids: string[]) => void;
  /**
   * Edges on THIS finding's path, when the layer cannot tell by its own ids
   * (the dependency layer, whose path is projected from the call layer's).
   */
  pathEdges?: ReadonlySet<string>;
  /** Call node id -> the dependency-layer file the path continues into. */
  continuations?: ReadonlyMap<string, string>;
  /** Follow a continuation badge to the dependency layer. */
  onContinue?: (dependencyNodeId: string) => void;
  /** Re-fit the view whenever this changes (the canvas was resized, e.g. full screen). */
  fitKey?: unknown;
}

const isCall = (n: AnyNode): n is FlowNode<CallNodePayload> => n.layer === 'call';
const isDependency = (n: AnyNode): n is FlowNode<DependencyNodePayload> => n.layer === 'dependency';
const isDefinition = (n: AnyNode): n is FlowNode<DefinitionNodePayload> => n.layer === 'definition';

/** A dependency's file relative to the project root (its own path is package-relative). */
const projectPath = (pkg: string, file: string) => (pkg === '<app>' ? file : `node_modules/${pkg}/${file}`);

/**
 * An edge whose label is two lines of HTML — the call as written, then who
 * makes it and where. ReactFlow's built-in label is a single SVG text run,
 * which can hold neither.
 */
interface EdgeLabelData {
  call?: string;
  where?: string;
  color?: string;
  /** The page's current selection is this edge: its label box is highlighted too. */
  selected?: boolean;
  /** Opens the code this edge refers to — absent when it points nowhere. */
  open?: () => void;
}

/**
 * An edge whose label is two lines of HTML — the call as written, then who
 * makes it and where. ReactFlow's built-in label is a single SVG text run,
 * which can hold neither.
 *
 * The box is drawn like the edge (same colour, dashed), wraps its text rather
 * than abbreviating it, can be ENLARGED from its corner, and opens the
 * referenced code when clicked.
 */
function LabelledEdge(props: EdgeProps<EdgeLabelData>) {
  const [path, labelX, labelY] = getBezierPath(props);
  const d = props.data;
  // A resize drag ends in a click on the same box; only a click that did not
  // change its size means "open".
  const sizeAtDown = useRef<string>('');
  const size = (el: HTMLElement) => `${el.offsetWidth}x${el.offsetHeight}`;
  return (
    <>
      <BaseEdge id={props.id} path={path} {...(props.style ? { style: props.style } : {})} />
      {d?.call && (
        <EdgeLabelRenderer>
          <div
            // `nodrag nopan`: the pointer belongs to the box (click, resize),
            // not to the canvas underneath.
            className={`flow-edge-label nodrag nopan${d.open ? ' openable' : ''}${d.selected ? ' selected' : ''}`}
            style={{
              transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY}px)`,
              borderColor: d.color,
            }}
            title={d.open ? 'Open this code in the viewer · drag the corner to enlarge' : 'Drag the corner to enlarge'}
            onPointerDown={(ev) => {
              const el = ev.currentTarget;
              sizeAtDown.current = size(el);
              // The width cap is only the starting size: once the reader
              // reaches for the corner, the box may grow past it.
              el.style.maxWidth = 'none';
            }}
            onClick={(ev) => {
              ev.stopPropagation();
              if (size(ev.currentTarget) !== sizeAtDown.current) return; // a resize
              d.open?.();
            }}
          >
            <div className="mono">{d.call}</div>
            {d.where && <div className="muted">{d.where}</div>}
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  );
}

const EDGE_TYPES = { labelled: LabelledEdge };

/** Smallest a node may be resized to — below this its first line stops fitting. */
const MIN_NODE = { width: 140, height: 44 };

/**
 * A node the reader can ENLARGE: select it, then drag any edge or corner of its
 * frame. The default node has no such affordance, and a signature or a long
 * file path is exactly what a fixed 196px box cuts short.
 */
/**
 * A kinded box, on every layer: the KIND and `file:line` small and muted on
 * top, the datum or function in the code font, then a detail. Each part has its
 * own look, so the position is never mistaken for code, and the kind's colour
 * (tint + left bar, set on the node style) says what the box is before its text
 * is read.
 */
function KindLabel({ parts, meta, tooltip }: { parts: { where: string; title: string; detail?: string }; meta: KindMeta; tooltip: string }) {
  return (
    <div className="def-node" title={tooltip}>
      <div className="def-node-where">
        <span className="def-node-kind" style={{ color: meta.accent }} title={meta.hint}>
          {meta.label}
        </span>
        <span className="mono">{parts.where}</span>
      </div>
      <div className="def-node-title mono">{parts.title}</div>
      {parts.detail && <div className="def-node-detail">{parts.detail}</div>}
    </div>
  );
}

/** The colour scheme and parts of a box, for the layers that have one (all but the raw value layer). */
function kinded(n: AnyNode): { parts: { where: string; title: string; detail?: string }; meta: KindMeta } | undefined {
  if (isDefinition(n)) {
    const parts = definitionNodeParts(n.payload);
    return { parts, meta: DEFINITION_KIND_META[parts.kind] };
  }
  if (isCall(n)) {
    const parts = callNodeParts(n);
    return { parts, meta: CALL_KIND_META[parts.kind] };
  }
  if (isDependency(n)) {
    const parts = dependencyNodeParts(n.payload);
    return { parts, meta: CALL_KIND_META[parts.kind] };
  }
  return undefined;
}

function ResizableNode({ data, selected }: NodeProps<{ label: ReactNode }>) {
  return (
    <>
      <NodeResizer
        isVisible={selected}
        minWidth={MIN_NODE.width}
        minHeight={MIN_NODE.height}
        color={MARABOU}
        lineClassName="flow-resize-line"
        handleClassName="flow-resize-handle"
      />
      <Handle type="target" position={Position.Left} />
      <div className="flow-node-body">{data.label}</div>
      <Handle type="source" position={Position.Right} />
    </>
  );
}

const NODE_TYPES = { resizable: ResizableNode };

/** Where a node points at source, if anywhere. */
function locate(n: AnyNode): { file: string; line: number; endLine?: number } | undefined {
  if (isDependency(n)) return { file: projectPath(n.payload.package, n.payload.file), line: 1 };
  if (isCall(n)) {
    const id = n.payload.identity;
    // A dependency's `file` is relative to ITS package root (the FunctionIdentity
    // contract), so it has to be re-rooted before the viewer can find it.
    const file = projectPath(id.package, id.file);
    // A file's top level spans the whole file — marking all of it says nothing,
    // so the module "function" keeps the single-line mark.
    const whole = n.payload.name === '<module>';
    const endLine = !whole ? (n.payload.span?.endLine ?? n.payload.endLine) : undefined;
    return { file, line: id.line, ...(endLine != null ? { endLine } : {}) };
  }
  if (isDefinition(n)) {
    const s = n.payload.site;
    return s.startLine > 0 ? { file: s.file, line: s.startLine } : undefined;
  }
  const loc = n.payload.loc;
  return loc ? { file: loc.file, line: loc.line } : undefined;
}

function label(n: AnyNode): string {
  if (isDefinition(n)) return definitionNodeLabel(n.payload);
  if (isDependency(n)) {
    const p = n.payload;
    return `${p.file}\n${p.inApp ? 'app' : `${p.package}@${p.version}`}`;
  }
  if (isCall(n)) {
    const p = n.payload;
    const id = p.identity;
    const base = id.file.split('/').pop() ?? id.file;
    // Signature first — it is what the reader follows along a chain of calls —
    // then exactly where the function sits, start to end.
    // Package, then exactly where the function sits, then the function itself.
    const at = p.span ? `${base} · ${spanText(p.span)}` : `${base}:${id.line >= 0 ? id.line : '?'}`;
    return p.name ? `${id.package}\n${at}\n${callNodeSignature(p)}` : `${id.package}\n${at}`;
  }
  const loc = n.payload.loc;
  const base = loc ? (loc.file.split('/').pop() ?? loc.file) : '(no location)';
  const p = n.payload;
  // Where the value is declared, then the call it is submitted to — on the
  // call's own line when that differs (a `let cfg;` read sixteen lines later).
  const where = `${base}${loc ? `:${loc.line}` : ''}${p.call && p.callLine != null && loc && p.callLine !== loc.line ? ` → :${p.callLine}` : ''}`;
  // A source or sink says so on the box itself: `CallExpression` alone told the
  // reader nothing about why the flow starts or ends here.
  const role = n.roles.find((r) => r.kind === 'source' || r.kind === 'sink');
  const roleLine = role ? `\n${role.kind} · ${role.label}` : '';
  return `${where}\n${p.call ?? p.label}${roleLine}`;
}

/**
 * The exact token a value node points at, for the viewer to mark. A named
 * variable with a recorded use → its name inside that call (`col` is the
 * call's start, so the occurrence inside `JSON.parse(rawConfig)` wins over an
 * earlier mention on the line); a named one without → its declaration; an
 * unnamed one (a call result) → its own position, where that call starts.
 * Same rule as `hopSpan` for the taint trace.
 */
function valueSpan(p: ValueNodePayload): CodeSpan | undefined {
  const loc = p.loc;
  if (!loc || loc.line < 1) return undefined;
  const name = /^'(.+)'$/.exec(p.label)?.[1];
  if (name) {
    if (p.callLine != null && p.callLine >= 1)
      return { line: p.callLine, col: p.callCol ?? 1, name, also: { line: loc.line, col: loc.col, name } };
    return { line: loc.line, col: loc.col, name };
  }
  return loc.col >= 1 ? { line: loc.line, col: loc.col } : undefined;
}

/**
 * Layered layout: x by longest-path depth, y by index within the layer.
 *
 * The same approach `CallGraph`/`TaintFlow` use — adequate because the subgraph
 * is bounded at build time to a few hundred nodes, which is the range where a
 * flat layered graph still reads.
 */
function layout(nodes: AnyNode[], edges: FlowEdge[]): Map<string, { x: number; y: number }> {
  const out = new Map<string, string[]>();
  const indeg = new Map<string, number>();
  const present = new Set(nodes.map((n) => n.id));
  for (const n of nodes) indeg.set(n.id, 0);
  for (const e of edges) {
    if (!present.has(e.from) || !present.has(e.to)) continue;
    (out.get(e.from) ?? out.set(e.from, []).get(e.from)!).push(e.to);
    indeg.set(e.to, (indeg.get(e.to) ?? 0) + 1);
  }
  const depth = new Map<string, number>();
  const queue = nodes.filter((n) => (indeg.get(n.id) ?? 0) === 0).map((n) => n.id);
  for (const id of queue) depth.set(id, 0);
  const seen = new Set(queue);
  for (let i = 0; i < queue.length; i++) {
    const id = queue[i]!;
    const d = depth.get(id) ?? 0;
    for (const m of out.get(id) ?? []) {
      depth.set(m, Math.max(depth.get(m) ?? 0, d + 1));
      if (!seen.has(m)) {
        seen.add(m);
        queue.push(m);
      }
    }
  }
  const lane = new Map<number, number>();
  const pos = new Map<string, { x: number; y: number }>();
  for (const n of nodes) {
    const d = depth.get(n.id) ?? 0; // cycles/orphans land in lane 0
    const y = lane.get(d) ?? 0;
    lane.set(d, y + 1);
    // Columns 430px apart: a 196px node leaves a ~230px gap, which is where the
    // edge's label box sits — any tighter and the nodes cover it.
    pos.set(n.id, { x: d * 430, y: y * 110 });
  }
  return pos;
}

/**
 * The enriched graph, one layer at a time.
 *
 * Solid grey = Jelly observed it. Dashed teal = a Marabou model asserts it, with
 * the technique on the edge. That is the entire visual grammar, and it is the
 * same one the taint view already uses for modelled hops.
 */
export function EnrichedFlow({
  nodes,
  edges,
  highlight,
  filter,
  techniqueFilter,
  selected,
  techniques,
  onSelect,
  onOpen,
  onHide,
  pathEdges,
  continuations,
  onContinue,
  fitKey,
}: Props) {
  // The canvas changes size on entering/leaving full screen; ReactFlow keeps the
  // old viewport, so the graph would sit in a corner of the new space.
  const instance = useRef<ReactFlowInstance | null>(null);
  useEffect(() => {
    const id = requestAnimationFrame(() => instance.current?.fitView({ padding: 0.2, maxZoom: 1 }));
    return () => cancelAnimationFrame(id);
  }, [fitKey]);

  /**
   * Where the reader has DRAGGED each node, by node id.
   *
   * A ref, not state: it must survive every rebuild of the graph without
   * causing one. `rfNodes` is rebuilt whenever the selection changes — clicking
   * any node produced a fresh array — and re-seeding ReactFlow from the computed
   * layout then threw away the hand placement, so a drag survived exactly until
   * the next click.
   *
   * Keyed by node id, so a node that disappears under a filter and comes back
   * returns to where it was put. Lives as long as the component: leaving the
   * page resets, which is the intended scope.
   */
  const draggedPos = useRef(new Map<string, { x: number; y: number }>());
  /** Where the reader has RESIZED a node — kept for the same reason as `draggedPos`. */
  const resized = useRef(new Map<string, { width: number; height: number }>());

  const { rfNodes, rfEdges } = useMemo(() => {
    // The filter decision lives in `flow.ts` and is covered by tests there —
    // every bug this page has had was in it, and none was reachable while it sat
    // inside this `useMemo`.
    const { nodes: visible, edges: drawnEdges } = selectVisible(
      nodes,
      edges,
      filter,
      techniqueFilter,
    );

    // The definition layer is laid out by STEP ORDER (its edges carry `seq`);
    // the others by longest-path depth.
    const definitionLayer = visible.length > 0 && visible.every(isDefinition);
    const pos = definitionLayer
      ? orderedLayout(visible as FlowNode<DefinitionNodePayload>[], drawnEdges)
      : layout(visible, drawnEdges);

    const rfNodes: Node[] = visible.map((n) => {
      // In the definition layer the highlight IS this finding's trace; the
      // `on-path` role marks every finding's, so it only stands in when no
      // per-finding selection exists.
      const onPath = isDefinition(n) && highlight.size > 0
        ? highlight.has(n.id)
        : highlight.has(n.id) || n.roles.some((r) => r.kind === 'on-path');
      const enriched = n.origin === 'marabou' && !isDefinition(n);
      const loc = locate(n);
      const openable = isCall(n) || isDependency(n) ? loc!.line >= 0 : isDefinition(n) ? !!loc : n.payload.openable;
      const role = n.roles.find((r) => r.kind === 'source' || r.kind === 'sink' || r.kind === 'entry');
      const continuesTo = continuations?.get(n.id);
      // A definition box is drawn in parts — where, the datum, a detail — with
      // the kind's colour, so file:line never reads like code.
      const kind = kinded(n);
      const text: ReactNode = kind ? <KindLabel parts={kind.parts} meta={kind.meta} tooltip={label(n)} /> : label(n);
      const kindMeta = kind?.meta;
      const size = resized.current.get(n.id);
      return {
        id: n.id,
        type: 'resizable',
        // Kept in sync with the page's selection, so the resize frame stays up
        // across the rebuild that selecting a node causes.
        selected: selected === n.id,
        // Hand placement wins over the layout, and outlives a rebuild.
        position: draggedPos.current.get(n.id) ?? pos.get(n.id) ?? { x: 0, y: 0 },
        data: {
          label: continuesTo ? (
            <>
              {text}
              {/* The call layer shows calls only: where the path goes on through an
                  import, say so and offer the way there, or it just stops here. */}
              <button
                type="button"
                className="flow-continue"
                title="This finding's path continues through an import — open it in the dependency graph"
                onClick={(ev) => {
                  ev.stopPropagation();
                  onContinue?.(continuesTo);
                }}
              >
                ↪ continues via import
              </button>
            </>
          ) : (
            text
          ),
          openable,
          ...(loc ?? {}),
          ...(isCall(n) || isDependency(n) ? {} : isDefinition(n) ? { span: definitionSpan(n.payload) } : { span: valueSpan(n.payload) }),
        },
        sourcePosition: Position.Right,
        targetPosition: Position.Left,
        style: {
          // Origin decides the colour, as on edges: a Marabou node stays teal on
          // the path, which is marked by weight instead.
          border: `${onPath ? 2.5 : 1}px ${enriched ? 'dashed' : 'solid'} ${
            enriched ? MARABOU : onPath ? ON_PATH : 'var(--line-strong)'
          }`,
          background: selected === n.id ? 'var(--accent-soft)' : kindMeta?.tint ?? 'var(--surface)',
          borderRadius: 10,
          padding: kindMeta ? '6px 8px 8px 11px' : 8,
          fontSize: 11,
          width: size?.width ?? 196,
          ...(size ? { height: size.height } : {}),
          textAlign: 'center',
          whiteSpace: 'pre-line',
          // A value node's second line is a CALL EXPRESSION (`payload.call`),
          // whitespace-collapsed and elided to 52 chars — and code routinely has no
          // space to break at (`axios.get(this.config.baseURL+path)`). `pre-line`
          // wraps only at whitespace, so such a token stayed on one line and, with
          // ReactFlow's centred node text, spilled out of BOTH sides of the box.
          // `anywhere` breaks a token only when it cannot fit on a line of its own,
          // so labels that already fit are unaffected. Same fix as `TaintFlow`.
          overflowWrap: 'anywhere',
          color: 'var(--text)',
          fontWeight: onPath ? 600 : 400,
          // A node with neighbours left out of the bounded subgraph says so,
          // rather than looking like a leaf.
          // The sink's red ring rides on box-shadow (not `outline`), so the
          // selection ring — drawn with `outline` by `.react-flow__node.selected`
          // in styles.css — can never be hidden by it.
          boxShadow: [
            role?.kind === 'sink' ? `0 0 0 2px ${ON_PATH}` : '',
            kindMeta ? `inset 4px 0 0 ${kindMeta.accent}` : '',
            n.expandable ? 'inset -3px 0 0 var(--line-strong)' : '',
          ]
            .filter(Boolean)
            .join(', ') || undefined,
          cursor: openable ? 'pointer' : 'default',
          opacity: openable ? 1 : 0.72,
        },
      };
    });

    const byId = new Map(visible.map((n) => [n.id, n]));
    const callPayload = (id: string) => {
      const n = byId.get(id);
      return n && isCall(n) ? n.payload : undefined;
    };
    const rfEdges: Edge[] = drawnEdges.map((e) => {
      // Every definition-layer edge is Marabou's by construction (read from the
      // text); dashing them all would say nothing, so the modelled style is kept
      // for the bridges only — the steps the engine could not observe.
      const enriched = e.origin === 'marabou' && (e.layer !== 'definition' || !!e.provenance.find((p) => p.technique.startsWith('vf.marabou.') && !p.technique.endsWith('ast-definition') && !p.technique.endsWith('inhouse-def-use')));
      const onPath = pathEdges
        ? pathEdges.has(e.id)
        : e.onPath || (highlight.has(e.from) && highlight.has(e.to));
      const color = edgeStroke(e, onPath);
      // Call edges quote the call and its caller; dependency edges the import;
      // a value edge keeps only its technique, as before.
      const text =
        e.layer === 'call'
          ? callEdgeLabel(e, callPayload(e.from), callPayload(e.to))
          : e.layer === 'dependency'
            ? dependencyEdgeLabel(e)
            : e.layer === 'definition'
              ? transformEdgeLabel(e)
              : enriched
                ? { call: primaryTechnique(e)?.split(':').pop() ?? '', where: '' }
                : undefined;
      // The code an edge refers to is its first site, in the CALLER's file (the
      // importer's, for a dependency edge) — the same file the source node opens.
      // A transformation edge carries its own site: the operation expression.
      const from = byId.get(e.from);
      const to = byId.get(e.to);
      const fromFile = from && (isCall(from) || isDependency(from)) ? locate(from)?.file : e.transform?.site?.file;
      const site = e.sites?.[0] ?? e.transform?.site;
      const line = site?.startLine ?? e.callLine;
      // A transformation edge marks the OPERAND it carries, read at the
      // operation — not the statement around it.
      const span =
        e.layer === 'definition'
          ? transformEdgeSpan(e, from && isDefinition(from) ? from.payload : undefined, to && isDefinition(to) ? to.payload : undefined)
          : undefined;
      const open =
        fromFile && line != null && line > 0
          ? () => {
              onSelect(e.id);
              onOpen(fromFile, line, site && site.endLine > line && !span ? site.endLine : undefined, span);
            }
          : undefined;
      const isSelected = selected === e.id;
      return {
        id: e.id,
        source: e.from,
        target: e.to,
        type: 'labelled',
        animated: onPath,
        // Kept in sync with the page's selection: ReactFlow adds `.selected`,
        // which styles.css turns into the glow every graph shares.
        selected: isSelected,
        data: { ...(text ?? {}), color, selected: isSelected, ...(open ? { open } : {}) },
        style: {
          stroke: color,
          // Weight, not colour, marks the path — so origin stays readable on it.
          // The selected edge gains weight on top, whatever it was.
          strokeWidth: (onPath ? 3 : 1.5) + (isSelected ? 2 : 0),
          ...(enriched ? { strokeDasharray: '6 4' } : {}),
        },
      };
    });

    return { rfNodes, rfEdges };
  }, [nodes, edges, highlight, filter, techniqueFilter, selected, pathEdges, continuations, onContinue, onOpen, onSelect]);

  // ReactFlow owns the live positions; `draggedPos` is what makes them outlive a
  // rebuild. The computed layout is only the starting point for a node the reader
  // has not moved.
  const [drawnNodes, setDrawnNodes, onNodesChange] = useNodesState(rfNodes);
  // Remember every position ReactFlow reports, including mid-drag, so an
  // interrupted drag sticks too.
  const handleNodesChange = useCallback(
    (changes: NodeChange[]) => {
      // A `remove` is the delete key on the selection: it becomes a HIDE the
      // page remembers, never a removal ReactFlow would forget on the next
      // rebuild (and never a change to the graph data).
      const removed = changes.filter((c) => c.type === 'remove').map((c) => c.id);
      if (removed.length > 0) onHide?.(removed);
      for (const c of changes) {
        if (c.type === 'position' && c.position) draggedPos.current.set(c.id, c.position);
        if (c.type === 'dimensions' && c.resizing && c.dimensions) resized.current.set(c.id, c.dimensions);
      }
      onNodesChange(changes.filter((c) => c.type !== 'remove'));
    },
    [onNodesChange, onHide],
  );
  const [drawnEdgeEls, setDrawnEdges, onEdgesChangeRaw] = useEdgesState(rfEdges);
  const onEdgesChange = useCallback(
    (changes: EdgeChange[]) => {
      const removed = changes.filter((c) => c.type === 'remove').map((c) => c.id);
      if (removed.length > 0) onHide?.(removed);
      onEdgesChangeRaw(changes.filter((c) => c.type !== 'remove'));
    },
    [onEdgesChangeRaw, onHide],
  );
  useEffect(() => setDrawnNodes(rfNodes), [rfNodes, setDrawnNodes]);
  useEffect(() => setDrawnEdges(rfEdges), [rfEdges, setDrawnEdges]);

  if (rfNodes.length === 0) {
    // An empty view that only says "nothing matches" reads as a fault. The most
    // common cause is not a fault at all: asking for one origin AND a technique
    // belonging to the other is asking for the intersection of two disjoint
    // sets — no edge is Jelly's AND enriched by Marabou. Say so, because the
    // reader cannot tell that from the chips.
    const clash = filterConflict(filter, techniqueFilter, techniques);
    const name = (t: string) => techniques?.[t]?.label ?? t.split(':').pop() ?? t;
    return (
      <div className="callgraph flow-empty">
        {clash ? (
          <p className="muted small" style={{ maxWidth: 460, textAlign: 'center' }}>
            <strong>{name(clash)}</strong> is a{' '}
            {techniques?.[clash]?.origin === 'marabou' ? 'Marabou' : 'Jelly'} technique, and
            the origin filter is set to <strong>{filter === 'jelly' ? 'Jelly' : 'Marabou'}</strong> —
            nothing can be both. Switch the origin to <strong>All</strong>, or clear the technique.
          </p>
        ) : (
          <p className="muted small">Nothing matches the current filter.</p>
        )}
      </div>
    );
  }

  return (
    <div className="callgraph flow-canvas">
      <ReactFlow
        nodes={drawnNodes}
        edges={drawnEdgeEls}
        onInit={(i) => {
          instance.current = i;
        }}
        edgeTypes={EDGE_TYPES}
        nodeTypes={NODE_TYPES}
        onNodesChange={handleNodesChange}
        onEdgesChange={onEdgesChange}
        fitView
        fitViewOptions={{ padding: 0.2, maxZoom: 1 }}
        minZoom={0.2}
        // Hand-placing nodes is how a dense graph becomes readable: the layered
        // layout cannot know which of two crossing edges the reader is following.
        nodesDraggable
        onNodeClick={(_e, node) => {
          onSelect(node.id);
          const d = node.data as { file?: string; line?: number; endLine?: number; openable?: boolean; span?: CodeSpan };
          if (d.openable && d.file) {
            // A value node opens at the line its value is USED on (the call),
            // marking the token itself; other layers open at their own line.
            const line = d.span ? d.span.line : d.line != null && d.line >= 0 ? d.line : undefined;
            onOpen(d.file, line, line != null && !d.span ? d.endLine : undefined, d.span);
          }
        }}
        onEdgeClick={(_e, edge) => onSelect(edge.id)}
        onPaneClick={() => onSelect(undefined)}
        // Delete or Backspace hides the selection (see handleNodesChange).
        deleteKeyCode={onHide ? ['Backspace', 'Delete'] : null}
      >
        <Background />
        <Controls showInteractive={false} />
      </ReactFlow>
    </div>
  );
}
