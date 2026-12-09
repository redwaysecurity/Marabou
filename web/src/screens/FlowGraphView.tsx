import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useLocation, useParams } from 'react-router-dom';
import { getFinding, getFindingFlow } from '../api';
import type {
  CallNodePayload,
  DefinitionNodePayload,
  DependencyNodePayload,
  FindingDetail,
  FindingFlowGraph,
  FlowEdge,
  FlowNode,
  ValueNodePayload,
  CodeSpan,
} from '../types';
import { EnrichedFlow } from '../components/EnrichedFlow';
import { EnrichmentCard } from '../components/EnrichmentCard';
import { CodeViewer } from '../components/CodeViewer';
import { FlowLegend } from '../components/FlowLegend';
import {
  ORIGIN_META,
  applyHidden,
  applyTraceSteps,
  dependencyHighlight,
  elementTitle,
  emptyLayerReason,
  focusTrace,
  importContinuations,
  focusSubgraph,
  techniqueLabel,
  techniquesInUse,
  type OriginFilter,
} from '../flow';

type AnyNode =
  | FlowNode<CallNodePayload>
  | FlowNode<ValueNodePayload>
  | FlowNode<DependencyNodePayload>
  | FlowNode<DefinitionNodePayload>;
type Layer = 'call' | 'value' | 'dependency' | 'definition';

const LAYER_TITLE: Record<Layer, string> = {
  call: 'Call graph',
  definition: 'Data flow',
  value: 'Raw value flow',
  dependency: 'Dependency graph',
};

const SIDE_WIDTH_KEY = 'marabou.flow.sideWidth';
const DEFAULT_SIDE_WIDTH = 620;
/** Never narrower than a readable card, never wider than three quarters of the window. */
const clampSideWidth = (w: number) => Math.max(320, Math.min(w, Math.round(window.innerWidth * 0.75)));

/**
 * The enriched flow graph for one finding.
 *
 * Two layers over the same question, switchable: the CALL graph (who calls whom)
 * and the VALUE flow (what flows into what). Marabou adds to both — synthetic
 * call edges for framework-mediated invocation, bridges for constructs Jelly's
 * native models do not propagate — and the point of this page is that those
 * additions are visible AS additions, each with the contract that justifies it.
 *
 * A page of its own rather than another card on the finding: a navigable graph
 * needs the room, and the document is the heaviest thing the schema stores, so
 * only a reader who asked for it should pay to load it.
 */
export function FlowGraphView() {
  const { id } = useParams<{ id: string }>();
  // Preserve `?triageId=` so the finding page keeps its triage/comment panel on return.
  const { search } = useLocation();
  const [flow, setFlow] = useState<FindingFlowGraph | null>(null);
  const [finding, setFinding] = useState<FindingDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [layer, setLayer] = useState<Layer>('call');
  const [filter, setFilter] = useState<OriginFilter>('all');
  // Opens on the SUBJECT (path + enrichments), not on the 2-hop context.
  const [focused, setFocused] = useState(true);
  const [techniqueFilter, setTechniqueFilter] = useState<Set<string>>(new Set());
  const [selected, setSelected] = useState<string | undefined>();
  const [openFile, setOpenFile] = useState<string | null>(null);
  const [focusLine, setFocusLine] = useState<number | undefined>();
  const [focusEndLine, setFocusEndLine] = useState<number | undefined>();
  const [focusSpan, setFocusSpan] = useState<CodeSpan | undefined>();
  // Elements the reader hid (Delete, or the Hide button): ids across every
  // layer, kept for this finding only. Presentation state — the analysis, the
  // path and the step numbers never change.
  const [hidden, setHidden] = useState<Set<string>>(() => new Set());

  useEffect(() => {
    if (!id) return;
    setError(null);
    Promise.all([getFindingFlow(id), getFinding(id)])
      .then(([f, d]) => {
        setFlow(f);
        setFinding(d);
        setHidden(new Set());
        // Open on the data flow when the analysis has one — it is what the page
        // exists to show — else on whichever layer has something to show.
        if (f.graph?.definition?.nodes.length) setLayer('definition');
        else if (!f.graph?.call?.nodes.length && f.graph?.value?.nodes.length) setLayer('value');
      })
      .catch((e: Error) => setError(e.message));
  }, [id]);

  const graph = flow?.graph ?? null;
  const active =
    layer === 'call'
      ? graph?.call
      : layer === 'dependency'
        ? graph?.dependency
        : layer === 'definition'
          ? graph?.definition
          : graph?.value;
  const allNodes: AnyNode[] = useMemo(() => (active?.nodes as AnyNode[]) ?? [], [active]);
  // The definition layer's step numbers are the displayed finding's (per trace,
  // selected by the server); projected onto the edges before anything reads `seq`.
  const allEdges: FlowEdge[] = useMemo(
    () =>
      layer === 'definition'
        ? applyTraceSteps(active?.edges ?? [], flow?.highlight.definition?.steps)
        : (active?.edges ?? []),
    [active, layer, flow],
  );
  // The finding's path, as `c:` ids — `evidence_node_ids` is a call-graph fact.
  const callPath = useMemo(() => new Set(flow?.highlight.nodeIds ?? []), [flow]);
  // ...projected onto the dependency layer through each edge's `via`.
  const depPath = useMemo(
    () => dependencyHighlight(graph?.dependency, callPath),
    [graph, callPath],
  );
  // ...and this finding's own steps through the definition layer, selected by
  // the server from the layer's traces.
  const defPath = useMemo(
    () => ({
      nodes: new Set(flow?.highlight.definition?.nodeIds ?? []),
      edges: new Set(flow?.highlight.definition?.edgeIds ?? []),
    }),
    [flow],
  );
  const highlight = useMemo(
    () =>
      layer === 'call'
        ? callPath
        : layer === 'dependency'
          ? depPath.nodes
          : layer === 'definition'
            ? defPath.nodes
            : new Set<string>(),
    [layer, callPath, depPath, defPath],
  );
  const continuations = useMemo(
    () => importContinuations(graph?.dependency, callPath),
    [graph, callPath],
  );
  const shown = useMemo(() => {
    if (!focused) return { nodes: allNodes, edges: allEdges };
    // The definition layer's subject is the TRACE; its history is the context the
    // toggle reveals. (Every edge there is Marabou's, so the generic focus rule
    // would keep all of it.)
    const f =
      layer === 'definition'
        ? focusTrace(allNodes, allEdges, defPath.nodes, defPath.edges)
        : focusSubgraph(allNodes, allEdges, highlight);
    return { nodes: f.nodes as AnyNode[], edges: f.edges };
  }, [allNodes, allEdges, highlight, focused, layer, defPath]);
  // The reader's hide set is applied LAST, on whatever focus and filters left.
  const { nodes, edges } = useMemo(() => applyHidden(shown.nodes, shown.edges, hidden), [shown, hidden]);
  const hiddenHere = useMemo(() => {
    const byId = new Map<string, AnyNode>(allNodes.map((n) => [n.id, n]));
    const out: { id: string; title: string }[] = [];
    for (const n of allNodes) if (hidden.has(n.id)) out.push({ id: n.id, title: elementTitle(n, byId) });
    for (const e of allEdges) if (hidden.has(e.id)) out.push({ id: e.id, title: elementTitle(e, byId) });
    return out;
  }, [allNodes, allEdges, hidden]);
  const hide = useCallback((ids: string[]) => {
    setHidden((prev) => new Set([...prev, ...ids]));
    setSelected((cur) => (cur && ids.includes(cur) ? undefined : cur));
  }, []);
  const restore = useCallback((id?: string) => {
    setHidden((prev) => {
      if (id === undefined) return new Set();
      const next = new Set(prev);
      next.delete(id);
      return next;
    });
  }, []);
  // Chips describe what is ON SCREEN, so they follow the focus.
  const techniques = useMemo(() => techniquesInUse(nodes, edges), [nodes, edges]);

  const selectedEl = useMemo(
    () => nodes.find((n) => n.id === selected) ?? edges.find((e) => e.id === selected),
    [nodes, edges, selected],
  );

  // Switching layers invalidates a selection made in the other one — unless the
  // switch was a continuation badge, which names what to select on arrival.
  const pendingSelect = useRef<string | undefined>(undefined);
  useEffect(() => {
    setSelected(pendingSelect.current);
    pendingSelect.current = undefined;
  }, [layer]);
  /**
   * Width of the full-screen code column. Wide enough by default to read a line
   * of source without wrapping; the reader can drag it either way, and the
   * choice is remembered per browser (never fatal if storage is unavailable).
   */
  const [sideWidth, setSideWidth] = useState(() => {
    try {
      const saved = Number(localStorage.getItem(SIDE_WIDTH_KEY));
      if (Number.isFinite(saved) && saved > 0) return clampSideWidth(saved);
    } catch {
      /* private window, blocked storage — the default is fine */
    }
    return DEFAULT_SIDE_WIDTH;
  });
  useEffect(() => {
    try {
      localStorage.setItem(SIDE_WIDTH_KEY, String(sideWidth));
    } catch {
      /* not worth failing a render over */
    }
  }, [sideWidth]);
  // Dragging the grip: the column ends where the pointer is, so the width is the
  // distance from the pointer to the right edge of the overlay (12px inset).
  const startSideResize = useCallback((down: React.PointerEvent) => {
    down.preventDefault();
    const onMove = (e: PointerEvent) => setSideWidth(clampSideWidth(window.innerWidth - e.clientX - 12));
    const onUp = () => {
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
    };
    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp);
  }, []);

  // Full screen: Escape exits, and the page behind stops scrolling while the
  // overlay covers it — undone on exit AND on unmount (same as the code panel).
  const [fullscreen, setFullscreen] = useState(false);
  useEffect(() => {
    if (!fullscreen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setFullscreen(false);
    };
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('keydown', onKey);
      document.body.style.overflow = prevOverflow;
    };
  }, [fullscreen]);

  // Stable, because the graph rebuilds whenever its callbacks change identity.
  const openSource = useCallback((file: string, line?: number, endLine?: number, span?: CodeSpan) => {
    setOpenFile(file);
    setFocusLine(line);
    setFocusEndLine(endLine);
    setFocusSpan(span);
  }, []);
  const followImport = useCallback((dependencyNodeId: string) => {
    pendingSelect.current = dependencyNodeId;
    setLayer('dependency');
  }, []);

  if (error) return <p className="error">{error}</p>;
  if (!flow || !finding) return <p className="muted">Loading…</p>;

  const marabouNodes = nodes.filter((n) => n.origin === 'marabou').length;
  const marabouEdges = edges.filter((e) => e.origin === 'marabou').length;

  return (
    <>
      <div className="crumbs">
        <Link to="/">Projects</Link> /{' '}
        <Link to={`/projects/${finding.projectId}`}>Project</Link> /{' '}
        <Link to={`/projects/${finding.projectId}/vulnerabilities`}>Vulnerabilities</Link> /{' '}
        <Link to={{ pathname: `/findings/${finding.id}`, search }}>{finding.advisoryId}</Link> / <strong>Flow graph</strong>
      </div>

      <div className="card">
        <div className="row spread">
          <div>
            <h2 style={{ margin: 0 }}>Enriched flow graph</h2>
            <p className="muted small" style={{ margin: '4px 0 0' }}>
              {finding.package} · {finding.advisoryId} — what Jelly observed, and what Marabou added
              on top of it.
            </p>
          </div>
          <Link className="btn-sm secondary" to={{ pathname: `/findings/${finding.id}`, search }}>
            ← Back to finding
          </Link>
        </div>
      </div>

      {!graph ? (
        <div className="card">
          <h3>No graph for this analysis</h3>
          <p className="small">
            This analysis produced no flow graph. That happens when the run short-circuited before
            building one — a dev-only package, or a package the static load-closure proof showed
            cannot load — or when the analysis predates this feature. Re-run the deep analysis to
            produce one.
          </p>
        </div>
      ) : (
        <>
          <div className="card">
            <div className="row spread" style={{ flexWrap: 'wrap', gap: 12 }}>
              <div className="row" style={{ gap: 4 }}>
                <button
                  className={layer === 'call' ? '' : 'secondary'}
                  onClick={() => setLayer('call')}
                >
                  Call graph{graph.call ? ` (${graph.call.nodes.length})` : ''}
                </button>
                <button
                  className={layer === 'definition' ? '' : 'secondary'}
                  onClick={() => setLayer('definition')}
                  title="Every definition the data passes through and the operation between each pair, in order"
                >
                  Data flow{graph.definition ? ` (${graph.definition.nodes.length})` : ''}
                </button>
                <button
                  className={layer === 'value' ? '' : 'secondary'}
                  onClick={() => setLayer('value')}
                  title="Jelly's solved value flow as it is: one variable per binding, edges unlabelled — for checking the engine"
                >
                  Raw value flow{graph.value ? ` (${graph.value.nodes.length})` : ''}
                </button>
                <button
                  className={layer === 'dependency' ? '' : 'secondary'}
                  onClick={() => setLayer('dependency')}
                  title="Which file imports which — kept out of the call graph, which shows calls only"
                >
                  Dependency graph{graph.dependency ? ` (${graph.dependency.nodes.length})` : ''}
                </button>
              </div>

              <div className="row" style={{ gap: 4 }}>
                <button
                  className={focused ? '' : 'secondary'}
                  onClick={() => setFocused(!focused)}
                  title={
                    layer === 'definition'
                      ? focused
                        ? 'Showing this finding’s trace: every definition the data passes through, in order. Click for the full history of every variable it touches.'
                        : 'Showing the full history of every variable the trace touches. Click to focus on the trace.'
                      : focused
                        ? 'Showing this finding’s path and everything Marabou added. Click for the full bounded neighbourhood.'
                        : 'Showing the full bounded neighbourhood. Click to focus on the path and the enrichments.'
                  }
                >
                  {layer === 'definition' ? (focused ? 'Trace' : 'Full history') : focused ? 'Path & enrichments' : 'Full neighbourhood'}
                </button>
                {(['all', 'jelly', 'marabou'] as const).map((f) => (
                  <button
                    key={f}
                    className={filter === f ? '' : 'secondary'}
                    onClick={() => setFilter(f)}
                    title={f === 'all' ? 'Everything' : ORIGIN_META[f].blurb}
                  >
                    {f === 'all' ? 'All' : ORIGIN_META[f].label}
                  </button>
                ))}
              </div>
            </div>

            <div className="row" style={{ gap: 16, marginTop: 10, flexWrap: 'wrap' }}>
              <span className="muted small">
                {marabouNodes + marabouEdges} enrichment{marabouNodes + marabouEdges === 1 ? '' : 's'} ·{' '}
                {nodes.length} of {allNodes.length} nodes shown · the legend is on the graph
              </span>
            </div>

            {techniques.length > 0 && (
              <div className="row" style={{ gap: 6, marginTop: 10, flexWrap: 'wrap' }}>
                {techniques.map((t) => {
                  const on = techniqueFilter.has(t.id);
                  return (
                    <button
                      key={t.id}
                      className={`tag ${on ? 'sel' : ''}`}
                      title={graph.techniques[t.id]?.guarantee ?? t.id}
                      onClick={() => {
                        const next = new Set(techniqueFilter);
                        if (on) next.delete(t.id);
                        else next.add(t.id);
                        setTechniqueFilter(next);
                      }}
                    >
                      {techniqueLabel(t.id, graph.techniques)} · {t.count}
                    </button>
                  );
                })}
                {techniqueFilter.size > 0 && (
                  <button className="ghost" onClick={() => setTechniqueFilter(new Set())}>
                    clear
                  </button>
                )}
              </div>
            )}

            {active?.budget.truncated && (
              <p className="flow-note small" style={{ marginBottom: 0, marginTop: 10 }}>
                Bounded view:{' '}
                {[
                  active.budget.omitted.capped > 0 &&
                    `${active.budget.omitted.capped} node(s) beyond the ${active.budget.nodeCap}-node budget`,
                  active.budget.omitted.cappedEdges > 0 &&
                    `${active.budget.omitted.cappedEdges} edge(s) beyond the ${active.budget.edgeCap}-edge budget`,
                  active.budget.omitted.unlocated > 0 &&
                    `${active.budget.omitted.unlocated} value(s) with no source location`,
                ]
                  .filter(Boolean)
                  .join(', ')}{' '}
                left out. Edges are dropped lowest-priority first, so this finding’s path and every
                Marabou enrichment are always kept.
              </p>
            )}

            {layer === 'call' && graph.call && graph.call.frameworkEdges.requested > 0 &&
              graph.call.frameworkEdges.resolved === 0 && (
                <p className="flow-note small" style={{ marginBottom: 0, marginTop: 10 }}>
                  {graph.call.frameworkEdges.requested} framework edge(s) were found in the source but
                  none resolved into the call graph — this is a bug signal, not an app without
                  frameworks.
                </p>
              )}

            {/* NOT an alarm: framework edges that resolved but sit away from this
                finding's call chain simply fall outside the bounded view. Said
                plainly, because "0 shown" next to "26 found" invites the wrong
                conclusion. */}
            {layer === 'call' && graph.call && graph.call.frameworkEdges.resolved > 0 &&
              graph.call.frameworkEdges.inView === 0 && (
                <p className="muted small" style={{ marginBottom: 0, marginTop: 10 }}>
                  {graph.call.frameworkEdges.resolved} framework invocation(s) resolved into this
                  analysis
                  {graph.call.frameworkEdges.edges !== graph.call.frameworkEdges.resolved
                    ? ` (${graph.call.frameworkEdges.edges} distinct edge${
                        graph.call.frameworkEdges.edges === 1 ? '' : 's'
                      } — several constructs can share one)`
                    : ''}
                  , but none is near this finding’s call sites, so none appears in the bounded view.
                </p>
              )}
          </div>

          <div className="two-col">
            <div>
              {nodes.length === 0 ? (
                <div className="card">
                  <h3>{layer === 'call' ? 'No call graph' : layer === 'dependency' ? 'No dependency graph' : 'No data flow'}</h3>
                  <p className="small">{emptyLayerReason(graph, layer)}</p>
                </div>
              ) : (
                <>
                {/* Backdrop first so it sits UNDER the panel; clicking it exits —
                    the same overlay the finding page's code panel uses. */}
                {fullscreen && (
                  <div className="overlay-backdrop" onClick={() => setFullscreen(false)} aria-hidden="true" />
                )}
                <div
                  className={`card${fullscreen ? ' maximized flow-fullscreen' : ''}`}
                  {...(fullscreen ? { role: 'dialog' as const, 'aria-modal': true, 'aria-label': 'Flow graph' } : {})}
                >
                  <div className="row spread" style={{ marginBottom: 8 }}>
                    <span className="muted small">
                      {LAYER_TITLE[layer]}
                      {' · '}
                      {nodes.length} nodes · select a node to resize it
                      {layer === 'definition' ? ' · edges are numbered in trace order' : ''}
                    </span>
                    <button
                      className="btn-sm secondary maximize-btn"
                      onClick={() => setFullscreen(!fullscreen)}
                      title={fullscreen ? 'Exit full screen (Esc)' : 'Show the graph full screen'}
                    >
                      {fullscreen ? '⤡ Exit full screen' : '⤢ Full screen'}
                    </button>
                  </div>
                  <FlowLegend layer={layer} />
                  {/* Hiding is the reader's own pruning of the drawing: Delete on a
                      selection, or the button; a chip says what is hidden and gives it
                      back. Nothing here touches the analysis. */}
                  {(selected || hiddenHere.length > 0) && (
                    <div className="flow-hidden-bar">
                      {selected && (
                        <button type="button" className="btn-sm secondary" onClick={() => hide([selected])} title="Hide the selected element from this drawing (Delete)">
                          Hide selected · Del
                        </button>
                      )}
                      {hiddenHere.length > 0 && (
                        <details className="flow-hidden-list">
                          <summary>
                            {hiddenHere.length} hidden ·{' '}
                            <button type="button" className="link-btn" onClick={(ev) => { ev.preventDefault(); restore(); }}>
                              restore all
                            </button>
                          </summary>
                          <ul>
                            {hiddenHere.map((h) => (
                              <li key={h.id}>
                                <span className="mono">{h.title}</span>{' '}
                                <button type="button" className="link-btn" onClick={() => restore(h.id)}>
                                  restore
                                </button>
                              </li>
                            ))}
                          </ul>
                        </details>
                      )}
                    </div>
                  )}
                  {/* One structure in both modes — only classes change — so the
                      graph is never remounted and keeps every hand placement. */}
                  <div
                    className="flow-fs-body"
                    style={fullscreen ? { gridTemplateColumns: `minmax(0, 1fr) 10px ${sideWidth}px` } : undefined}
                  >
                  <EnrichedFlow
                    fitKey={fullscreen}
                    nodes={nodes}
                    edges={edges}
                    highlight={highlight}
                    filter={filter}
                    techniqueFilter={techniqueFilter}
                    techniques={graph.techniques}
                    selected={selected}
                    onSelect={setSelected}
                    {...(layer === 'dependency' ? { pathEdges: depPath.edges } : {})}
                    {...(layer === 'definition' && defPath.edges.size > 0 ? { pathEdges: defPath.edges } : {})}
                    {...(layer === 'call' ? { continuations, onContinue: followImport } : {})}
                    onOpen={openSource}
                    onHide={hide}
                  />
                  {/* Full screen covers the page, so what a click opens has to be
                      inside it: the provenance and the code, beside the graph. */}
                  {fullscreen && (
                    // Drag to give the code more room (or the graph more room).
                    <div
                      className="flow-fs-grip"
                      role="separator"
                      aria-orientation="vertical"
                      aria-label="Resize the code column"
                      title="Drag to resize · double-click to reset"
                      onPointerDown={startSideResize}
                      onDoubleClick={() => setSideWidth(DEFAULT_SIDE_WIDTH)}
                    />
                  )}
                  {fullscreen && (
                    <div className="flow-fs-side stack">
                      <EnrichmentCard element={selectedEl} techniques={graph.techniques} />
                      {openFile && (
                        <div className="card">
                          <h3 className="mono small">{openFile}</h3>
                          <CodeViewer
                            projectId={finding.projectId}
                            file={openFile}
                            {...(focusLine != null ? { focusLine } : {})}
                            {...(focusEndLine != null ? { focusEndLine } : {})}
                            {...(focusSpan ? { focusSpan } : {})}
                          />
                        </div>
                      )}
                    </div>
                  )}
                  </div>
                </div>
                </>
              )}

              {!fullscreen && openFile && (
                <div className="card">
                  <h3 className="mono small">{openFile}</h3>
                  <CodeViewer
                    projectId={finding.projectId}
                    file={openFile}
                    {...(focusLine != null ? { focusLine } : {})}
                    {...(focusEndLine != null ? { focusEndLine } : {})}
                    {...(focusSpan ? { focusSpan } : {})}
                  />
                </div>
              )}
            </div>

            <div className="stack">
              {!fullscreen && <EnrichmentCard element={selectedEl} techniques={graph.techniques} />}

              <div className="card">
                <h3>This analysis</h3>
                <p className="small" style={{ margin: '0 0 4px' }}>
                  <span className="muted">Jelly</span> · {graph.stats.jellyNodes} nodes,{' '}
                  {graph.stats.jellyEdges} edges
                </p>
                <p className="small" style={{ margin: '0 0 4px' }}>
                  <span className="muted">Marabou</span> · {graph.stats.marabouNodes} nodes,{' '}
                  {graph.stats.marabouEdges} edges
                </p>
                {graph.idScope.backend && (
                  <p className="small" style={{ margin: '0 0 8px' }}>
                    <span className="muted">Value-flow engine</span> · {graph.idScope.backend}
                  </p>
                )}
                <p className="muted small" style={{ marginBottom: 0 }}>
                  Node ids are scoped to this analysis and are not comparable across runs.
                </p>
              </div>
            </div>
          </div>
        </>
      )}
    </>
  );
}
