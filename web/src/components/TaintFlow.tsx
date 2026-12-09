import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import ReactFlow, {
  Background,
  Controls,
  Position,
  useEdgesState,
  useNodesState,
  type Edge,
  type Node,
  type NodeChange,
  type EdgeChange,
} from 'reactflow';
import 'reactflow/dist/style.css';
import type { TaintPathNode } from '../types';
import { bridgeLabel, isOpenableNode, useLine, usedElsewhere } from '../taint';

interface Props {
  /** One or more data-flow paths, each source (first) → vulnerable sink (last). */
  paths: TaintPathNode[][];
  /** Called when a node is clicked, with its file + line. */
  onSelect: (file: string, line?: number) => void;
}

const TEAL = '#13B5A6'; // user-input source
const RED = '#E5484D'; // vulnerable sink
const MID = '#7A8290';

const keyOf = (n: TaintPathNode) => `${n.file}:${n.line}:${n.col}:${n.label}`;

/**
 * Visual taint graph. Multiple paths are MERGED into one DAG: shared prefixes
 * (e.g. the same user-input source) collapse, then the flow branches out to each
 * vulnerable sink — so a genuinely-unguarded sink and a sanitized one appear
 * side by side. Left→right by depth; teal = source, red = sink, dashed = a
 * modeled (bridged) hop.
 *
 * Nodes are hand-placeable, exactly as in `EnrichedFlow`: the lane layout below
 * cannot know which of two crossing edges the reader is following, so moving a
 * box is how a branching DAG becomes readable.
 */
export function TaintFlow({ paths, onSelect }: Props) {
  /**
   * Where the reader has DRAGGED each node, by node id.
   *
   * A ref, not state: it must survive every rebuild of the graph without causing
   * one. `rfNodes` is rebuilt whenever `paths` changes identity — refetching the
   * finding after a triage action is enough — and re-seeding ReactFlow from the
   * computed layout would then throw the hand placement away.
   *
   * Keyed by `keyOf` (file:line:col:label), which is stable for the same hop
   * across rebuilds. Lives as long as the component: leaving the page resets,
   * which is the intended scope — the same as the enriched flow graph.
   */
  const draggedPos = useRef(new Map<string, { x: number; y: number }>());

  const { rfNodes, rfEdges } = useMemo(() => {
    // Merge paths into a node set + edge set.
    const nodeByKey = new Map<
      string,
      { node: TaintPathNode; isSource: boolean; isSink: boolean }
    >();
    const edgeByKey = new Map<string, { from: string; to: string; bridge?: TaintPathNode['bridge'] }>();
    const outAdj = new Map<string, string[]>();
    const indeg = new Map<string, number>();

    for (const p of paths) {
      p.forEach((n, i) => {
        const k = keyOf(n);
        const rec = nodeByKey.get(k) ?? { node: n, isSource: false, isSink: false };
        if (i === 0) rec.isSource = true;
        if (i === p.length - 1) rec.isSink = true;
        nodeByKey.set(k, rec);
        if (!indeg.has(k)) indeg.set(k, 0);
        if (i > 0) {
          const pk = keyOf(p[i - 1]!);
          const ek = `${pk}->${k}`;
          if (!edgeByKey.has(ek)) {
            edgeByKey.set(ek, { from: pk, to: k, bridge: n.bridge });
            (outAdj.get(pk) ?? outAdj.set(pk, []).get(pk)!).push(k);
            indeg.set(k, (indeg.get(k) ?? 0) + 1);
          }
        }
      });
    }

    // Longest-path depth layering (x), lanes within a depth (y).
    const depth = new Map<string, number>();
    const queue = [...nodeByKey.keys()].filter((k) => (indeg.get(k) ?? 0) === 0);
    for (const k of queue) depth.set(k, 0);
    const seen = new Set(queue);
    for (let i = 0; i < queue.length; i++) {
      const k = queue[i]!;
      const d = depth.get(k) ?? 0;
      for (const m of outAdj.get(k) ?? []) {
        depth.set(m, Math.max(depth.get(m) ?? 0, d + 1));
        if (!seen.has(m)) {
          seen.add(m);
          queue.push(m);
        }
      }
    }
    const lane = new Map<number, number>();
    const pos = new Map<string, { x: number; y: number }>();
    for (const k of nodeByKey.keys()) {
      const d = depth.get(k) ?? 0;
      const y = lane.get(d) ?? 0;
      lane.set(d, y + 1);
      pos.set(k, { x: d * 240, y: y * 92 });
    }

    const rfNodes: Node[] = [...nodeByKey.entries()].map(([k, rec]) => {
      const color = rec.isSink ? RED : rec.isSource ? TEAL : MID;
      const file = rec.node.file.split('/').pop() ?? rec.node.file;
      // Synthetic/modeled hops have no source file — don't invite a click that 404s.
      const openable = isOpenableNode(rec.node);
      return {
        id: k,
        // Hand placement wins over the layout, and outlives a rebuild.
        position: draggedPos.current.get(k) ?? pos.get(k) ?? { x: 0, y: 0 },
        data: {
          // The second line is the USE (`call`), so the first names the use's
          // line too when it differs from the declaration — `:9` over
          // `load(cfg)` from line 16 read as a wrong hop.
          label: `${file}:${rec.node.line >= 0 ? rec.node.line : '?'}${
            usedElsewhere(rec.node) ? ` → :${rec.node.callLine}` : ''
          }\n${rec.node.call ?? rec.node.label}`,
          file: rec.node.file,
          line: useLine(rec.node) ?? rec.node.line,
          openable,
        },
        sourcePosition: Position.Right,
        targetPosition: Position.Left,
        style: {
          border: `2px solid ${color}`,
          background: rec.isSink ? '#fdecec' : rec.isSource ? '#e9fbf8' : '#ffffff',
          borderRadius: 10,
          padding: 8,
          fontSize: 11,
          width: 188,
          whiteSpace: 'pre-line',
          // The label's second line is a CALL EXPRESSION, whitespace-collapsed and
          // elided to 52 chars by `renderCall` — and code routinely has no space to
          // break at (`axios.get(this.config.baseURL+path)`). `pre-line` wraps only
          // at whitespace, so such a token stayed on one line and, with ReactFlow's
          // centred node text, spilled out of BOTH sides of the box. `anywhere`
          // breaks a token only when it cannot fit on a line of its own, so labels
          // that already fit are unaffected.
          overflowWrap: 'anywhere',
          color: '#12151C',
          fontWeight: rec.isSink || rec.isSource ? 600 : 400,
          cursor: openable ? 'pointer' : 'default',
          opacity: openable ? 1 : 0.7,
        },
      };
    });

    const rfEdges: Edge[] = [...edgeByKey.entries()].map(([ek, e]) => ({
      id: ek,
      source: e.from,
      target: e.to,
      animated: true,
      ...(e.bridge ? { label: bridgeLabel(e.bridge) } : {}),
      style: { stroke: TEAL, strokeWidth: 2, ...(e.bridge ? { strokeDasharray: '5 4' } : {}) },
      labelStyle: { fontSize: 10, fill: MID },
      labelBgStyle: { fill: '#ffffff' },
    }));

    return { rfNodes, rfEdges };
  }, [paths]);

  // ReactFlow owns the live positions; `draggedPos` is what makes them outlive a
  // rebuild. The computed layout is only the starting point for a node the reader
  // has not moved.
  const [drawnNodes, setDrawnNodes, onNodesChange] = useNodesState(rfNodes);
  // Remember every position ReactFlow reports, including mid-drag, so an
  // interrupted drag sticks too.
  const handleNodesChange = useCallback(
    (changes: NodeChange[]) => {
      const removed = changes.filter((c) => c.type === 'remove').map((c) => c.id);
      if (removed.length > 0) setHidden((prev) => new Set([...prev, ...removed]));
      for (const c of changes) {
        if (c.type === 'position' && c.position) draggedPos.current.set(c.id, c.position);
      }
      onNodesChange(changes.filter((c) => c.type !== 'remove'));
    },
    [onNodesChange],
  );
  const [drawnEdgeEls, setDrawnEdges, onEdgesChangeRaw] = useEdgesState(rfEdges);
  // Elements the reader hid with Delete/Backspace — a pruning of the drawing
  // only, kept while the trace is on screen; a hidden node takes its edges.
  const [hidden, setHidden] = useState<Set<string>>(() => new Set());
  const onEdgesChange = useCallback(
    (changes: EdgeChange[]) => {
      const removed = changes.filter((c) => c.type === 'remove').map((c) => c.id);
      if (removed.length > 0) setHidden((prev) => new Set([...prev, ...removed]));
      onEdgesChangeRaw(changes.filter((c) => c.type !== 'remove'));
    },
    [onEdgesChangeRaw],
  );
  const shownNodes = useMemo(() => rfNodes.filter((n) => !hidden.has(n.id)), [rfNodes, hidden]);
  const shownEdges = useMemo(
    () => rfEdges.filter((e) => !hidden.has(e.id) && !hidden.has(e.source) && !hidden.has(e.target)),
    [rfEdges, hidden],
  );
  useEffect(() => setDrawnNodes(shownNodes), [shownNodes, setDrawnNodes]);
  useEffect(() => setDrawnEdges(shownEdges), [shownEdges, setDrawnEdges]);
  useEffect(() => setHidden(new Set()), [paths]);

  return (
    <div className="callgraph" style={{ height: 540, position: 'relative' }}>
      {hidden.size > 0 && (
        <div className="flow-hidden-chip">
          {hidden.size} hidden ·{' '}
          <button type="button" className="link-btn" onClick={() => setHidden(new Set())}>
            restore all
          </button>
        </div>
      )}
      <ReactFlow
        nodes={drawnNodes}
        edges={drawnEdgeEls}
        onNodesChange={handleNodesChange}
        onEdgesChange={onEdgesChange}
        fitView
        fitViewOptions={{ padding: 0.2, maxZoom: 1 }}
        minZoom={0.35}
        // Hand-placing nodes is how a branching DAG becomes readable: the lane
        // layout cannot know which of two crossing edges the reader is following.
        nodesDraggable
        // Delete or Backspace hides the selection (see handleNodesChange).
        deleteKeyCode={['Backspace', 'Delete']}
        onNodeClick={(_e, node) => {
          const data = node.data as { file: string; line?: number; openable?: boolean };
          if (!data.openable) return; // modeled hop — nothing to open
          onSelect(data.file, data.line && data.line >= 0 ? data.line : undefined);
        }}
      >
        <Background />
        <Controls showInteractive={false} />
      </ReactFlow>
    </div>
  );
}
