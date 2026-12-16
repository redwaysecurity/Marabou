import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useLocation, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import {
  addComment,
  addSinkComment,
  deleteSinkComment,
  enqueueAnalysis,
  getActivity,
  getFinding,
  getProject,
  getSinkComments,
  getSinkTriage,
  listVulnerabilities,
  searchSource,
  setSinkTriage,
  setTriage,
  streamJob,
} from '../api';
import {
  sinkKeyOf,
  type ActivityItem,
  type FindingDetail as Finding,
  type JellyStats,
  type Project,
  type SearchMatch,
  type SinkComment,
  type CodeSpan,
  type SinkStatus,
  type TaintPathNode,
  type VexStatus,
} from '../types';
import { VERDICT_META } from '../verdict';
import { EXPOSURE_META } from '../exposure';
import { UNKNOWN_CAUSE_META, unknownBadge } from '../unknown';
import { TAINT_META, endpointMarks, hopSpan, taintedNamesInFile, useLine } from '../taint';
import { SINK_STATUS_META, SINK_STATUS_ORDER } from '../sink';
import { CONFIRMED_META, STORED_REVIEW_META, isConfirmedFinding, isReviewFinding, initialCodeLocation } from '../confirmed';
import { VEX_META, VEX_ORDER } from '../vex';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import { AdvisoryLink } from '../components/AdvisoryLink';
import { ProjectContext } from '../components/ProjectContext';
import { CodeViewer } from '../components/CodeViewer';
import { SinkTrace } from '../components/SinkTrace';
import { FileTree } from '../components/FileTree';
import { TaintFlow } from '../components/TaintFlow';

/**
 * A call-graph node's `file` is project-relative for app code, but
 * PACKAGE-relative for dependency code (a deep analysis descends into the
 * dependency, e.g. `ext/descriptor/index.js` inside `protobufjs`). Resolve dep
 * files under `node_modules/<package>/` so the source viewer can open them
 * instead of 404ing on a project-relative path that doesn't exist.
 */
function nodeSourcePath(n: { file: string; package?: string }): string {
  return n.package && n.package !== '<app>' ? `node_modules/${n.package}/${n.file}` : n.file;
}

type ApproxDropReason = NonNullable<JellyStats['approxDroppedReason']>;

/** Why approx was dropped. The fallback wording covers analyses recorded before
 *  the cause was captured, where "crashed or exceeded its budget" is all we know. */
function approxDropCause(kind: ApproxDropReason | undefined): string {
  switch (kind) {
    case 'timeout':
      return 'it exceeded its time budget';
    case 'heap-pressure':
      return 'it hit its time budget while sitting at its memory ceiling';
    case 'heap-cap':
      return 'it ran out of heap';
    case 'os-oom':
      return 'the host ran out of RAM and the OS out-of-memory killer took it';
    case 'native-abort':
      return 'it aborted in native code while force-executing library code';
    case 'silent-exit':
      return 'it exited cleanly without producing a call graph';
    default:
      return 'it crashed or exceeded its budget';
  }
}

/** The remedy, which differs per cause — and for a host OOM is the OPPOSITE of
 *  the obvious "give it more memory". Empty when the cause is unknown. */
function approxDropFix(kind: ApproxDropReason | undefined): string {
  switch (kind) {
    case 'timeout':
      return ' To keep approx, raise this project\'s approx timeout.';
    case 'heap-pressure':
      return ' It was thrashing GC, not merely slow — raise the heap cap or narrow the scope, not the timeout.';
    case 'heap-cap':
      return ' To keep approx, raise MARABOU_MAX_OLD_SPACE_MB or narrow the scope.';
    case 'os-oom':
      return ' Do NOT raise the heap cap — lower the server concurrency instead.';
    case 'native-abort':
      return ' Not a memory problem: approx hit a native assertion in the library code it ran.';
    case 'silent-exit':
      return ' Jelly stopped part-way without reporting why — most likely the approx interpreter child died.';
    default:
      return '';
  }
}

/** Screen: inspect one finding (code + evidence) and record a VEX triage. */
/** What each static proof of `not-reachable` established. */
const PROVED_BY_LABEL: Record<'static-load' | 'api-absence' | 'binding-absence', string> = {
  'static-load': 'static load closure — nothing the app runs can load the package',
  'api-absence': 'API absence — the vulnerable member is named nowhere it could be called from',
  'binding-absence': 'binding absence — no binding of the module is ever called or rendered',
};

export function FindingDetail() {
  const { id } = useParams<{ id: string }>();
  const [params] = useSearchParams();
  const triageId = params.get('triageId');
  // The triage id travels ONLY in the query string, so every link that leaves this
  // page and comes back must carry it — or the comment box comes back disabled.
  const { search } = useLocation();

  const [finding, setFinding] = useState<Finding | null>(null);
  const [project, setProject] = useState<Project | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [openFile, setOpenFile] = useState<string | null>(null);
  const [focusLine, setFocusLine] = useState<number | undefined>(undefined);
  const [highlight, setHighlight] = useState<string | undefined>(undefined);

  // Code panel blown up to fill the viewport. Reading a call site means reading
  // the function around it, and the in-page viewer is a 60vh box in the left
  // column of a two-column layout. The panel is not unmounted or re-parented
  // when it grows — the open file, its scroll position and the CodeMirror
  // instance all survive the toggle.
  const [maximized, setMaximized] = useState(false);

  // Which data-flow trace step is currently selected (`sinkIndex:nodeIndex`), so
  // the user can see where they are in the flow after clicking a step.
  const [selStep, setSelStep] = useState<string | null>(null);

  // Data-flow sinks: all collapsed on entry; click a sink header to expand it.
  const [expandedSinks, setExpandedSinks] = useState<Set<number>>(() => new Set());
  const toggleSink = (i: number) =>
    setExpandedSinks((prev) => {
      const next = new Set(prev);
      if (next.has(i)) next.delete(i);
      else next.add(i);
      return next;
    });

  // Per-sink marks (which sink is really vulnerable) + incremental comment
  // threads. Marking re-derives the advisory VEX; `triageRefresh` reloads it.
  const [sinkMarks, setSinkMarks] = useState<Map<string, SinkStatus>>(() => new Map());
  const [sinkComments, setSinkComments] = useState<Map<string, SinkComment[]>>(() => new Map());
  const [triageRefresh, setTriageRefresh] = useState(0);
  // Triage activity (status changes + comments), fetched ONCE here and shared with
  // the comments panel — avoids two identical getActivity round-trips per open.
  const [activity, setActivity] = useState<ActivityItem[]>([]);
  const reloadActivity = useCallback(() => {
    if (!triageId) return;
    getActivity(triageId).then(setActivity).catch(() => {});
  }, [triageId]);
  // Current advisory VEX — auto-derived from the sink marks; shown in the header.
  const [vexStatus, setVexStatus] = useState<VexStatus | null>(null);
  // "Deep data flow" re-run: streams job phases, then navigates to the fresh finding.
  const navigate = useNavigate();
  const [deepRun, setDeepRun] = useState<{ phase?: string } | null>(null);
  const [deepError, setDeepError] = useState<string | null>(null);
  const reloadMarks = useCallback(() => {
    if (!triageId) return;
    getSinkTriage(triageId)
      .then((rows) => setSinkMarks(new Map(rows.map((r) => [r.sinkKey, r.status]))))
      .catch(() => {});
  }, [triageId]);
  const reloadSinkComments = useCallback(() => {
    if (!triageId) return;
    getSinkComments(triageId)
      .then((rows) => {
        const byKey = new Map<string, SinkComment[]>();
        for (const c of rows) byKey.set(c.sinkKey, [...(byKey.get(c.sinkKey) ?? []), c]);
        setSinkComments(byKey);
      })
      .catch(() => {});
  }, [triageId]);
  useEffect(() => {
    reloadMarks();
    reloadSinkComments();
  }, [reloadMarks, reloadSinkComments]);
  // Reload activity whenever the sink marks change (triageRefresh).
  useEffect(() => {
    reloadActivity();
  }, [reloadActivity, triageRefresh]);
  // Derive the header VEX from the latest status event in the shared activity.
  useEffect(() => {
    if (!triageId) return;
    setVexStatus(activity.find((a) => a.kind === 'status')?.vexStatus ?? 'under_investigation');
  }, [activity, triageId]);
  const markSink = async (sinkKey: string, status: SinkStatus) => {
    if (!triageId) return;
    await setSinkTriage(triageId, sinkKey, status);
    reloadMarks();
    setTriageRefresh((n) => n + 1); // derived advisory VEX may have changed
  };
  // Direct VEX status override, for findings with no taint sink to derive from (the
  // per-sink marking below is the derivation path; this is the manual fallback).
  const setStatus = async (status: VexStatus) => {
    if (!triageId) return;
    await setTriage(triageId, status);
    setTriageRefresh((n) => n + 1); // reload the header badge + activity feed
  };
  const postSinkComment = async (sinkKey: string, body: string) => {
    if (!triageId) return;
    await addSinkComment(triageId, sinkKey, body);
    reloadSinkComments();
  };
  const removeSinkComment = async (commentId: string) => {
    if (!triageId) return;
    await deleteSinkComment(triageId, commentId);
    reloadSinkComments();
  };

  // Deep data flow: re-analyze THIS advisory with the taint pass descending into
  // the packages that hold the matched calls. The app-only pass cannot see a sink
  // inside a dependency, so such a finding stays not-confirmed no matter how often
  // the normal analysis is re-run — this is the only action that can decide it.
  // On completion the finding is superseded (findings are keyed by
  // project+package+advisory), so jump to the fresh row.
  async function runDeepTaint() {
    if (!finding || deepRun) return;
    setDeepRun({});
    setDeepError(null);
    const goToUpdated = async () => {
      try {
        const rows = await listVulnerabilities(finding.projectId);
        const row = rows.find(
          (r) => r.package === finding.package && r.advisoryId === finding.advisoryId,
        );
        if (row) navigate(`/findings/${row.findingId}?triageId=${row.triageId}`);
        else setDeepRun(null);
      } catch {
        setDeepRun(null);
      }
    };
    try {
      const res = await enqueueAnalysis(
        finding.projectId,
        finding.package,
        [finding.advisoryId],
        undefined,
        undefined,
        undefined,
        'auto',
      );
      if ('done' in res) return void goToUpdated();
      streamJob(res.jobId, (e) => {
        if (e.type === 'phase') setDeepRun({ phase: e.label });
        else if (e.type === 'error') {
          setDeepError(e.message);
          setDeepRun(null);
        } else if (e.type === 'done') void goToUpdated();
      });
    } catch (e) {
      setDeepError((e as Error).message);
      setDeepRun(null);
    }
  }

  // Source search
  const [query, setQuery] = useState('');
  const [results, setResults] = useState<SearchMatch[] | null>(null);
  const [searching, setSearching] = useState(false);
  const [searchError, setSearchError] = useState<string | null>(null);

  // Source + sink endpoints to highlight in the open file (the "caller + callee"
  // view). Empty unless the file actually contains one of them. Kept above the
  // early returns so the hook order stays stable.
  const taintMarks = useMemo(
    () =>
      openFile && finding?.taint?.status === 'reaches'
        ? endpointMarks(finding.taint, openFile, focusLine)
        : [],
    [openFile, finding, focusLine],
  );
  // Tainted variable names in the open file — drive the amber "used here" marks
  // (their call sites), which the taint graph itself can't locate.
  const taintedNames = useMemo(
    () =>
      openFile && finding?.taint?.status === 'reaches'
        ? taintedNamesInFile(finding.taint, openFile)
        : [],
    [openFile, finding],
  );
  // Every reached sink (multi-sink) — falls back to the single representative path.
  // Kept ABOVE the early returns so the hook order stays stable (Rules of Hooks) —
  // and memoized so `taintPaths` has a stable identity across unrelated re-renders
  // (typing in search), else TaintFlow's useMemo([paths]) re-lays-out the DAG.
  const taintSinks = useMemo(
    () =>
      finding?.taint?.status === 'reaches'
        ? finding.taint.sinks ??
          (finding.taint.path ? [{ label: '', file: '', line: -1, path: finding.taint.path }] : [])
        : [],
    [finding],
  );
  const taintPaths = useMemo(() => taintSinks.map((s) => s.path), [taintSinks]);

  /**
   * Which trace entry the code viewer is CURRENTLY showing.
   *
   * Click state alone is not enough, in both directions. On entry the viewer opens
   * at the vulnerable sink but nothing has been clicked, so no entry was marked
   * even though one was plainly on screen. And after opening a file from the tree,
   * the search, or another panel, the last-clicked step stayed marked while the
   * viewer showed something else entirely — a stale mark that actively misleads.
   *
   * So the mark is DERIVED from `openFile`/`focusLine`, with the click used only to
   * disambiguate: several hops can legitimately share one file:line (the taint path
   * revisits a location), and the one the reader actually clicked should win. When
   * the click no longer matches what is displayed it is ignored, not shown.
   */
  const shownStep = useMemo(() => {
    if (!openFile) return null;
    const matches: string[] = [];
    taintSinks.forEach((s, si) =>
      s.path.forEach((n, i) => {
        // A hop opens at its USE line (`callLine`) when one is recorded, so the
        // viewer's focus line matches either that or the declaration.
        if (
          n.file === openFile &&
          (focusLine === undefined || n.line === focusLine || n.callLine === focusLine)
        ) {
          matches.push(`${si}:${i}`);
        }
      }),
    );
    if (selStep && matches.includes(selStep)) return selStep;
    return matches[0] ?? null;
  }, [taintSinks, openFile, focusLine, selStep]);

  /** Sinks whose path contains the shown entry — so a COLLAPSED sink still says
   *  "the code you are looking at is in here" instead of hiding that fact. */
  const shownSink = shownStep === null ? -1 : Number(shownStep.split(':')[0]);

  /** The same derivation for the call-graph trace (entry → call site), which had
   *  no selection indication at all. Its displayed line is `callLine` (where the
   *  frame calls the next one), so match on that before the declaration line. */
  const shownEvidenceStep = useMemo(() => {
    const path = finding?.evidencePath;
    if (!openFile || !path) return -1;
    return path.findIndex((fn, i) => {
      const line = (i === path.length - 1 ? finding?.callSite?.line : fn.callLine) ?? fn.line;
      return nodeSourcePath(fn) === openFile && (focusLine === undefined || line === focusLine);
    });
  }, [finding, openFile, focusLine]);

  useEffect(() => {
    if (!id) return;
    getFinding(id)
      .then((f) => {
        setFinding(f);
        // Name the codebase under analysis (the finding carries only its id).
        getProject(f.projectId).then(setProject).catch(() => {});
        // Open the CONFIRMED vulnerable site — the tainted sink — not a
        // reachable-but-untainted decoy that may precede it in codeContext.
        const loc = initialCodeLocation(f);
        if (loc) {
          setOpenFile(loc.file);
          setFocusLine(loc.line);
        }
      })
      .catch((e) => setError((e as Error).message));
  }, [id]);

  // Escape closes the maximized panel, and the page behind it stops scrolling
  // while it is open — the overlay covers the viewport, so a stray wheel event
  // would otherwise scroll a page the user cannot see. Both are undone on exit
  // AND on unmount, so navigating away from a maximized panel can't leave the
  // body locked.
  useEffect(() => {
    if (!maximized) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMaximized(false);
    };
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('keydown', onKey);
      document.body.style.overflow = prevOverflow;
    };
  }, [maximized]);

  // Bumped on every navigation so the viewer blinks the target line even when
  // the file and line did not change (the same hop clicked again).
  const [pulse, setPulse] = useState(0);
  const [pulseSpan, setPulseSpan] = useState<CodeSpan | undefined>();

  function open(file: string, line?: number, hl?: string, span?: CodeSpan) {
    setOpenFile(file);
    setFocusLine(line);
    setHighlight(hl);
    setPulseSpan(span);
    if (line != null) setPulse((n) => n + 1);
  }

  /** Open a data-flow hop: at its USE line, blinking its own token there. */
  function openHop(key: string, n: TaintPathNode) {
    setSelStep(key);
    open(n.file, useLine(n), undefined, hopSpan(n));
  }

  async function runSearch() {
    if (!finding || query.trim().length < 2) return;
    setSearching(true);
    setSearchError(null);
    try {
      const res = await searchSource(finding.projectId, query.trim());
      setResults(res.matches);
      // Jump straight to the first hit; the list stays for picking others.
      const first = res.matches[0];
      if (first) open(first.file, first.line, query.trim());
    } catch (e) {
      setSearchError((e as Error).message);
      setResults(null);
    } finally {
      setSearching(false);
    }
  }

  if (error) return <p className="error">{error}</p>;
  if (!finding) return <p className="muted">Loading…</p>;

  // Beautified (de-minified) snippets, now shown IN the main viewer. The one
  // matching the open location renders in the panel; the rest are clickable.
  const beautifiedSnippets = finding.codeContext?.filter((s) => s.beautified) ?? [];
  const beautifiedOpen =
    beautifiedSnippets.find((s) => s.file === openFile && s.focusLine === focusLine) ?? null;

  // A finding with a markable sink gets the per-sink triage UI (which DERIVES the VEX
  // status). Without one — verdict but no reaching taint, or a package-level detection
  // — there's nothing to derive from, so the analyst sets the status directly.
  const hasMarkableSink =
    finding.taint?.status === 'reaches' && taintSinks.some((s) => !!s.file);

  // How deep the data-flow pass behind THIS finding looked. Legacy findings
  // (analyzed before the scope was recorded) have no meta — treat them as
  // app-only, the depth every analysis ran at back then.
  const taintScope = finding.taintMeta?.scope ?? 'app-only';
  // Offer the deep re-run only where it can change the answer: the vulnerable call
  // ships (reachable / used-in-app), user input was NOT shown to reach it, the
  // finding is a real call sink (not a package-presence match) — and the deep pass
  // hasn't already run. A dependency-internal sink is exactly this shape, and the
  // app-only pass cannot decide it no matter how many times it re-runs.
  const canDeepTaint =
    !isConfirmedFinding(finding) &&
    !finding.informational &&
    (finding.verdict === 'reachable' || finding.verdict === 'used-in-app') &&
    finding.taint?.status !== 'reaches' &&
    taintScope === 'app-only';

  // The verdict reason bakes the raw apiPattern list inline, e.g.
  // "Vulnerable API (call <pkg>.a, call <pkg>.b) is used …". Lift that list out
  // and render the patterns as chips, leaving clean prose. Only strip when the
  // exact inline list is present (so an edited spec never mangles the prose).
  const apiPatterns = finding.apiPatterns ?? [];
  const inlineList = apiPatterns.length ? `(${apiPatterns.join(', ')})` : '';
  const reasonCleaned =
    inlineList && finding.reason.includes(inlineList)
      ? finding.reason.replace(inlineList, '').replace(/\s+([.,])/g, '$1').replace(/\s{2,}/g, ' ').trim()
      : finding.reason;
  const showPatternChips = reasonCleaned !== finding.reason && apiPatterns.length > 0;

  return (
    <div>
      <ProjectContext project={project} />
      <div className="crumbs">
        <Link to="/">Projects</Link> /{' '}
        <Link to={`/projects/${finding.projectId}`}>{project?.name ?? 'Project'}</Link> /{' '}
        <Link to={`/projects/${finding.projectId}/vulnerabilities`}>Vulnerabilities</Link> /{' '}
        <strong>{finding.advisoryId}</strong>
      </div>

      <div className="card">
        <div className="row spread">
          <div>
            <h2 style={{ margin: 0 }}>
              {finding.package} <AdvisoryLink id={finding.aliases[0] ?? finding.advisoryId} />
            </h2>
            {finding.vulnerableSymbol && <div className="muted">{finding.vulnerableSymbol}</div>}
          </div>
          <div className="row" style={{ gap: 6, alignItems: 'center' }}>
            {/* Always offered. Whether a flow graph EXISTS is a property of the
                analysis, not of this finding's verdict or evidence path — gating
                it on either (as it first was) hides it on exactly the confirmed
                findings the default list opens on. The page itself explains the
                case where the analysis produced none. */}
            <Link className="btn-sm secondary" to={{ pathname: `/findings/${finding.id}/flow`, search }}>
              Flow graph →
            </Link>
            {/* Offered unconditionally, like the flow graph and for the same
                reason: whether a log EXISTS belongs to the analysis, and the
                page itself explains the cases where there is none. */}
            <Link className="btn-sm secondary" to={`/analyses/${finding.analysisId}/log`}>
              Scan log →
            </Link>
            {finding.jellyStats?.approx && (
              <span
                className="tag"
                style={{ borderColor: 'var(--accent)', color: 'var(--accent-ink)' }}
                title="Analyzed with Jelly approximate interpretation (--approx) — resolves dynamic requires for higher recall."
              >
                Approx
              </span>
            )}
            {finding.jellyStats?.approxDropped && (
              // Explicit, never inferred from a missing "Approx" tag: that would
              // read the same as "approx was not requested". The fallback is sound
              // (approx only ADDS call-graph edges) but recall on dynamic code is
              // lower, so the analyst has to be able to see it happened.
              <span
                className="tag"
                style={{ borderColor: 'var(--warn)', color: 'var(--warn)' }}
                title={
                  `Approximate interpretation (--approx) was requested but could not run — ` +
                  `${approxDropCause(finding.jellyStats.approxDroppedReason)}, and the analysis ` +
                  'fell back to a plain static run. Sound (approx only adds call-graph edges, so ' +
                  'no path is hidden), but recall on dynamic require/dispatch is lower than a ' +
                  `successful approx run.${approxDropFix(finding.jellyStats.approxDroppedReason)}`
                }
              >
                Approx failed
              </span>
            )}
            {isConfirmedFinding(finding) ? (
              <span
                className="badge"
                style={{ background: CONFIRMED_META.color }}
                title={CONFIRMED_META.title}
              >
                Exploitable
              </span>
            ) : (
              (() => {
                // Show the unknown CAUSE ("Pattern unmatched") instead of the bare
                // word — the reason is what an analyst can act on.
                const ub =
                  finding.verdict === 'unknown'
                    ? unknownBadge(finding.unknownReason?.cause)
                    : null;
                return (
                  <span
                    className="badge"
                    style={{ background: VERDICT_META[finding.verdict].color }}
                    title={ub?.title ?? undefined}
                  >
                    {ub?.label ?? VERDICT_META[finding.verdict].label}
                  </span>
                );
              })()
            )}
            {vexStatus && (
              <span
                className="badge"
                style={{ background: VEX_META[vexStatus].color }}
                title={
                  hasMarkableSink
                    ? 'Triage status — auto-derived from the per-sink marks below'
                    : 'Triage status — set manually (no taint sink to derive from)'
                }
              >
                {VEX_META[vexStatus].label}
              </span>
            )}
          </div>
        </div>
        <p className="reason-text">{reasonCleaned}</p>
        {finding.provedBy && (
          <p className="muted small" title="A static proof, not the absence of a traced path">
            Proved by: <strong>{PROVED_BY_LABEL[finding.provedBy]}</strong>
          </p>
        )}
        {finding.verdict === 'unknown' && finding.unknownReason && (
          <div className="unknown-cause">
            <div className="unknown-cause-head">
              <span className="unknown-cause-chip">
                {UNKNOWN_CAUSE_META[finding.unknownReason.cause].title}
              </span>
              <span className="unknown-cause-why">why this is unknown</span>
            </div>
            <p className="unknown-cause-blurb">
              {UNKNOWN_CAUSE_META[finding.unknownReason.cause].blurb}
            </p>
            <p className="unknown-cause-next">
              <strong>Next step:</strong> {finding.unknownReason.nextStep}
            </p>
          </div>
        )}
        {finding.exposure && (
          <div className="script-contexts">
            <div className="unknown-cause-head">
              <span className="unknown-cause-chip" style={{ background: EXPOSURE_META[finding.exposure.outcome].color, color: '#fff' }}>
                {EXPOSURE_META[finding.exposure.outcome].label}
              </span>
              <span className="unknown-cause-why">is the feature this advisory needs enabled here? — does not change the verdict</span>
            </div>
            <p className="unknown-cause-blurb">{finding.exposure.reason}</p>
            <ul className="small" style={{ margin: '4px 0 0', paddingLeft: 18 }}>
              {finding.exposure.features.map((ft) => (
                <li key={ft.id}>
                  <code>{ft.id}</code>: {ft.outcome}
                  {ft.evidence[0] && (
                    <span className="muted">
                      {' '}— {ft.evidence[0].note}
                      {ft.evidence[0].file ? ` (${ft.evidence[0].file}${ft.evidence[0].line ? `:${ft.evidence[0].line}` : ''})` : ''}
                    </span>
                  )}
                </li>
              ))}
            </ul>
            {finding.exposure.hostConditions && finding.exposure.hostConditions.length > 0 && (
              <p className="muted small" style={{ margin: '6px 0 0' }}>
                Depends on the deployment (not readable from the project): {finding.exposure.hostConditions.join(', ')}.
              </p>
            )}
          </div>
        )}
        {finding.contexts && finding.contexts.length > 0 && (
          <div className="script-contexts">
            <div className="unknown-cause-head">
              <span className="unknown-cause-chip">npm scripts</span>
              <span className="unknown-cause-why">
                separate from the app runtime — the verdict above covers only what the deployed app runs
              </span>
            </div>
            <table className="script-contexts-table">
              <tbody>
                {finding.contexts.map((c) => (
                  <tr key={`${c.context} ${c.command}`}>
                    <td className="mono">{c.context.replace(/^script:/, '')}</td>
                    <td>
                      <span
                        className="badge"
                        style={{ background: VERDICT_META[c.verdict].color }}
                        title={c.provedBy ? `proved by ${c.provedBy}` : (c.unknownReason?.nextStep ?? undefined)}
                      >
                        {VERDICT_META[c.verdict].label}
                      </span>
                    </td>
                    <td className="small">
                      <code>{c.command}</code> — {c.reason}
                      {c.taint?.trust?.map((t) => (
                        <div key={t} className="muted">Trust: {t}.</div>
                      ))}
                      {c.evidencePath && c.evidencePath.length > 0 && (
                        <div className="muted mono">
                          path: {c.evidencePath.map((s) => `${s.file}${s.line ? `:${s.line}` : ''}`).join(' → ')}
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {showPatternChips && (
          <div className="api-patterns">
            <span className="api-patterns-label">
              Vulnerable API pattern{apiPatterns.length > 1 ? 's' : ''}
            </span>
            <ul className="api-pattern-list">
              {apiPatterns.map((p) => {
                const m = /^(\w+)\s+(.*)$/.exec(p.trim());
                const kind = m ? m[1] : '';
                const path = (m ? m[2]! : p).replace(/[<>]/g, '');
                return (
                  <li key={p} className="api-pattern">
                    {kind && <span className="api-kind">{kind}</span>}
                    <code>{path}</code>
                  </li>
                );
              })}
            </ul>
          </div>
        )}
        {finding.description && (
          <details className="advisory-desc">
            <summary>About this vulnerability</summary>
            {/* Rendered from advisory markdown. react-markdown builds React
             *  elements and does NOT pass raw HTML through by default, so
             *  untrusted advisory text can't inject markup (no XSS surface). */}
            <div className="advisory-desc-body markdown">
              {/* remark-gfm adds GitHub-flavored markdown: tables, strikethrough,
               *  task lists and autolinks — advisory prose relies on tables. */}
              <ReactMarkdown remarkPlugins={[remarkGfm]}>{finding.description}</ReactMarkdown>
            </div>
          </details>
        )}
        {finding.verdict === 'unknown' && (
          <p className="muted small">
            Reachability couldn’t be determined: the analysis is deliberately scope-bounded, so
            “no path found” is never reported as safe. Review this finding manually.
          </p>
        )}
      </div>

      <div className="two-col">
        <div className="stack">
          {/* Backdrop first so it sits UNDER the panel; clicking it exits, which is
              the gesture people try before looking for the button. */}
          {maximized && (
            <div className="overlay-backdrop" onClick={() => setMaximized(false)} aria-hidden="true" />
          )}
          <div
            className={`card code-card${maximized ? ' maximized' : ''}`}
            {...(maximized ? { role: 'dialog' as const, 'aria-modal': true, 'aria-label': 'Code viewer' } : {})}
          >
          <div className="row spread" style={{ marginBottom: 10 }}>
            <h3 style={{ margin: 0 }}>Code</h3>
            <div className="row" style={{ gap: 8 }}>
            <div className="code-search">
              <input
                type="text"
                placeholder="Search source…"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && runSearch()}
              />
              <button className="btn-sm secondary" disabled={query.trim().length < 2 || searching} onClick={runSearch}>
                {searching ? 'Searching…' : 'Search'}
              </button>
            </div>
            <button
              className="btn-sm secondary maximize-btn"
              onClick={() => setMaximized((v) => !v)}
              aria-pressed={maximized}
              title={maximized ? 'Restore the code panel (Esc)' : 'Fill the window with the code panel'}
            >
              <span aria-hidden="true">{maximized ? '⤡' : '⤢'}</span>
              {maximized ? 'Minimize' : 'Maximize'}
            </button>
            </div>
          </div>

          {searchError && <p className="error small">{searchError}</p>}
          {results && (
            <div className="search-results">
              {results.length === 0 ? (
                <p className="muted small" style={{ margin: 0 }}>No matches for "{query}".</p>
              ) : (
                <>
                  <div className="muted small" style={{ marginBottom: 4 }}>
                    {results.length} match{results.length === 1 ? '' : 'es'} — pick a file to view
                  </div>
                  <ul className="hit-list">
                    {results.map((m, i) => (
                      <li key={i}>
                        <button
                          className={`hit ${openFile === m.file && focusLine === m.line ? 'sel' : ''}`}
                          onClick={() => open(m.file, m.line, query.trim())}
                        >
                          <span className="mono hit-loc">{m.file}:{m.line}</span>
                          <span className="mono hit-preview">{m.preview}</span>
                        </button>
                      </li>
                    ))}
                  </ul>
                </>
              )}
            </div>
          )}

          <div className={`code-nav${maximized && taintSinks.length > 0 ? ' with-flow' : ''}`}>
            {maximized && taintSinks.length > 0 ? (
              // Maximized, the panel exists to READ the code, and the data flow is
              // how the reader moves through it — so the flow takes the tree's
              // place beside the editor, every sink expanded, each hop a jump to
              // its line. A finding with no sink keeps the file tree: there is
              // no flow to follow, only files to browse.
              <div className="tree-pane flow-pane" aria-label="Data flow">
                <div className="flow-pane-head">
                  <strong>Data flow</strong>
                  <span className="muted small"> · user input → vulnerable sink</span>
                </div>
                {taintSinks.map((sink, si) => {
                  const sinkFile = sink.file || sink.path[sink.path.length - 1]?.file || '';
                  const sinkLine = sink.file ? sink.line : (sink.path[sink.path.length - 1]?.line ?? -1);
                  return (
                    <div key={si} className={`flow-sink${shownSink === si ? ' showing' : ''}`}>
                      <div className="flow-sink-head">
                        <strong>Sink {si + 1}</strong>
                        {sink.label ? <span className="sink-callee"> {sink.label}</span> : null}
                        {sinkFile ? (
                          <span className="muted"> · {sinkFile.split('/').pop()}:{sinkLine >= 0 ? sinkLine : '?'}</span>
                        ) : null}
                      </div>
                      <SinkTrace
                        path={sink.path}
                        sinkIndex={si}
                        shownStep={shownStep}
                        onOpen={openHop}
                      />
                    </div>
                  );
                })}
              </div>
            ) : (
              <div className="tree-pane">
                <FileTree projectId={finding.projectId} selected={openFile} onOpen={(f) => open(f)} />
              </div>
            )}
            <div className="viewer-pane">
              {beautifiedSnippets.length > 0 && (
                <div className="bs-picker small">
                  <span className="muted">Minified call site{beautifiedSnippets.length > 1 ? 's' : ''} (de-minified):</span>
                  {beautifiedSnippets.map((s, i) => (
                    <button
                      key={`bs-${i}`}
                      className={`bs-chip mono ${beautifiedOpen === s ? 'sel' : ''}`}
                      onClick={() => open(s.file, s.focusLine)}
                      title={s.file}
                    >
                      {s.file.split('/').pop()}:{s.focusLine}
                    </button>
                  ))}
                </div>
              )}
              {!beautifiedOpen && (taintMarks.length > 0 || taintedNames.length > 0) && (
                <div className="viewer-legend small muted">
                  <span className="lg-dot" style={{ background: '#13B5A6' }} /> source (user input received)
                  {taintedNames.length > 0 && (
                    <>
                      <span className="lg-dot" style={{ background: '#B0831F', marginLeft: 12 }} /> used here (passed to a call)
                    </>
                  )}
                  <span className="lg-dot" style={{ background: '#E5484D', marginLeft: 12 }} /> sink (submitted to vulnerable call)
                </div>
              )}
              <CodeViewer
                projectId={finding.projectId}
                file={openFile}
                focusLine={focusLine}
                marks={taintMarks}
                taintedNames={taintedNames}
                highlight={highlight}
                beautified={beautifiedOpen}
                fill={maximized}
                pulse={pulse}
                pulseSpan={pulseSpan}
                {...(pulseSpan ? { focusSpan: pulseSpan } : {})}
              />
            </div>
          </div>
          </div>

          {taintPaths.length > 0 && (
            <div className="card taint-graph">
              <h3>Taint path · user input → vulnerable sink{taintPaths.length > 1 ? 's' : ''}</h3>
              <p className="muted small">
                Teal = user-input source · red = vulnerable sink · dashed edge = modeled hop
                (builtin op / react state).
                {taintPaths.length > 1 ? ' Branches show every sink the input reaches.' : ''} Click a
                node to open its code.
              </p>
              <TaintFlow paths={taintPaths} onSelect={(f, line) => open(f, line)} />
            </div>
          )}
        </div>

        <div className="stack">
          <div className="card">
          {/* A package-level finding is matched by the IMPORT of the vulnerable package,
              not by a call into it. Its "path" is the importing module itself — a single
              node that reads as an empty trace. Show the match site and say why there is
              nothing to follow, instead of rendering a one-step "entry → call site". */}
          {!isConfirmedFinding(finding) && finding.informational && (
            <div style={{ marginTop: 16 }}>
              <h4>Match site · package-level</h4>
              {finding.evidencePath && finding.evidencePath.length > 0 && (
                <div className="trace">
                  {finding.evidencePath.slice(0, 1).map((fn, i) => (
                    <button
                      key={i}
                      className="trace-step"
                      onClick={() => open(nodeSourcePath(fn), fn.line >= 0 ? fn.line : undefined)}
                    >
                      <span className="trace-node" data-role="target" />
                      <span className="trace-loc">
                        {fn.file}:{fn.line >= 0 ? fn.line : '?'}
                      </span>
                      <span className="trace-pkg">{fn.package}</span>
                    </button>
                  ))}
                </div>
              )}
              <p className="muted small" style={{ margin: '8px 0 0' }}>
                This spec matches the <b>presence</b> of <code>{finding.package}</code> (its
                import), not a call into it — so there is no call site, no path to trace and no
                data flow. Reachable here means the app loads the vulnerable package. Assess it
                from the package version and the advisory.
              </p>
            </div>
          )}

          {!isConfirmedFinding(finding) &&
            !finding.informational &&
            finding.evidencePath &&
            finding.evidencePath.length > 0 && (
            <div style={{ marginTop: 16 }}>
              <h4>{finding.evidencePath.length === 1 ? 'Call site' : 'Trace · entry → call site'}</h4>
              <div className="trace">
                {finding.evidencePath.map((fn, i) => {
                  const isLast = i === finding.evidencePath!.length - 1;
                  const role = i === 0 ? 'entry' : isLast ? 'target' : 'mid';
                  // A step's own `line` is the ENCLOSING FUNCTION's declaration —
                  // line 1 for module-level code, i.e. the file's license header,
                  // not the call. Send the reader to the CALL instead: `callLine`
                  // for a frame that calls the next one, `callSite` for the
                  // terminal frame (which has no next call). Fall back to `line`
                  // only when neither could be resolved.
                  const line =
                    (isLast ? finding.callSite?.line : fn.callLine) ?? fn.line;
                  return (
                    <button
                      key={i}
                      className={`trace-step ${shownEvidenceStep === i ? 'sel' : ''}`}
                      aria-current={shownEvidenceStep === i ? 'true' : undefined}
                      onClick={() => open(nodeSourcePath(fn), line >= 0 ? line : undefined)}
                      title={
                        fn.callSites && fn.callSites > 1
                          ? `${fn.callSites} call sites here reach the next step; showing the first. The trace proves the edge exists, not which site carried it.`
                          : undefined
                      }
                    >
                      <span
                        className="trace-node"
                        data-role={finding.evidencePath!.length === 1 ? 'target' : role}
                      />
                      <span className="trace-loc">
                        {fn.file}:{line >= 0 ? line : '?'}
                        {fn.callSites && fn.callSites > 1 && (
                          <span className="muted"> +{fn.callSites - 1}</span>
                        )}
                      </span>
                      <span className="trace-pkg">{fn.package}</span>
                    </button>
                  );
                })}
              </div>
              {finding.evidencePath.length === 1 && (
                <p className="muted small" style={{ margin: '8px 0 0' }}>
                  The vulnerable API is called here, but no path from an entry point could be
                  traced — the framework invokes this code (e.g. an event handler or render), which
                  static analysis cannot follow. There is no caller chain to show.
                </p>
              )}
            </div>
          )}

          {finding.taint && (
            <div style={{ marginTop: 16 }}>
              <h4 className="row" style={{ gap: 8, alignItems: 'center' }}>
                Data flow · user input → sink argument
                <span
                  className="tag"
                  style={{
                    borderColor: TAINT_META[finding.taint.status].color,
                    color: TAINT_META[finding.taint.status].color,
                  }}
                  title={TAINT_META[finding.taint.status].title}
                >
                  {TAINT_META[finding.taint.status].label}
                </span>
                  {taintScope === 'app-only' && (
                    // Deep ("auto") is the DEFAULT, so a "deep taint" badge would
                    // appear on nearly every finding and carry no information. The
                    // exception worth flagging is the opposite: this pass looked only
                    // at app source, so a vulnerable call INSIDE a dependency was
                    // never in scope and a `no-path` here is not evidence of safety.
                    <span
                      className="tag"
                      style={{ borderColor: 'var(--warn)', color: 'var(--warn)' }}
                      title="This data flow was traced through the APP SOURCE ONLY — dependency code was not analyzed, so a vulnerable call inside a dependency could not have been found. Re-run without the 'Fast data flow' option to trace through dependencies."
                    >
                      app-only taint
                    </span>
                  )}
              </h4>
              {isReviewFinding(finding) && (
                <div className="small" style={{ marginBottom: 6, color: STORED_REVIEW_META.color }} title={STORED_REVIEW_META.title}>
                  <strong>{STORED_REVIEW_META.label}</strong> — reached only from localStorage / sessionStorage; not counted as confirmed.
                </div>
              )}
              {(finding.taint.reviewSinks?.length ?? 0) > 0 && (
                <div className="small" style={{ marginBottom: 6, color: STORED_REVIEW_META.color }} title={STORED_REVIEW_META.title}>
                  <strong>{STORED_REVIEW_META.label}</strong> — {finding.taint.reviewSinks!.length} further sink{finding.taint.reviewSinks!.length === 1 ? '' : 's'} only
                  stored data reaches ({(finding.taint.reviewSources ?? []).join('; ')}):{' '}
                  {finding.taint.reviewSinks!.map((s) => `${s.label || 'call'} @ ${s.file}:${s.line}`).join(', ')}. Not counted as confirmed.
                </div>
              )}
              {finding.taint.status === 'reaches' && taintSinks.length > 0 ? (
                <>
                  {/* No flat "Source: a; b; c; …" line here: on a real app it is every
                    * source the pass saw, repeated per site, and it pushed the sink cards —
                    * what the reader triages — off the screen. Each sink's own flow starts
                    * at ITS source. */}
                  {taintSinks.map((sink, si) => {
                    const expanded = expandedSinks.has(si);
                    const sinkFile = sink.file || sink.path[sink.path.length - 1]?.file || '';
                    const sinkLine = sink.file
                      ? sink.line
                      : (sink.path[sink.path.length - 1]?.line ?? -1);
                    const markable = !!sink.file; // real sink (not the single-path fallback)
                    const key = markable ? sinkKeyOf(sink) : '';
                    const status: SinkStatus = sinkMarks.get(key) ?? 'undetermined';
                    return (
                      <div key={si} className={`sink-item${shownSink === si ? ' showing' : ''}`}>
                        <button
                          className="sink-head"
                          aria-expanded={expanded}
                          onClick={() => toggleSink(si)}
                        >
                          <span className="chev">{expanded ? '▾' : '▸'}</span>
                          <span className="sink-title">
                            <strong>Sink {si + 1}</strong>
                            {shownSink === si && (
                              <span className="showing-tag" title="The code viewer is showing a step of this flow">
                                showing
                              </span>
                            )}
                            {/* The callee, not just the location: two vulnerable calls can sit
                              * on ONE line (`formData.append(key, convertValue(value))` is two
                              * distinct sinks at toFormData.js:175). They carry separate triage
                              * marks that `deriveVex` counts separately, so a header showing
                              * only file:line makes them read as one sink listed twice. */}
                            {sink.label ? <span className="sink-callee"> {sink.label}</span> : null}
                            {sinkFile ? (
                              <span className="muted"> · {sinkFile}:{sinkLine >= 0 ? sinkLine : '?'}</span>
                            ) : null}
                          </span>
                          {(sink.runtime === 'server' || sink.runtime === 'client') && (
                            <span className={`runtime-chip ${sink.runtime}`} title={`Runs on the ${sink.runtime}`}>
                              {sink.runtime}
                            </span>
                          )}
                          {markable && status !== 'undetermined' && (
                            <span
                              className="tag"
                              style={{
                                borderColor: SINK_STATUS_META[status].color,
                                color: SINK_STATUS_META[status].color,
                              }}
                            >
                              {SINK_STATUS_META[status].short}
                            </span>
                          )}
                          <span className="muted small">{sink.path.length} hops</span>
                        </button>
                        {expanded && (
                          <div className="sink-body">
                            {markable && (
                              <div className="sink-triage">
                                <span className="muted small">This sink is:</span>
                                <div className="row" style={{ gap: 6 }}>
                                  {SINK_STATUS_ORDER.map((s) => (
                                    <button
                                      key={s}
                                      className={`btn-sm sink-mark ${status === s ? 'on' : ''}`}
                                      onClick={() => markSink(key, s)}
                                      style={
                                        status === s
                                          ? { background: SINK_STATUS_META[s].color, borderColor: SINK_STATUS_META[s].color, color: '#fff' }
                                          : { borderColor: SINK_STATUS_META[s].color, color: SINK_STATUS_META[s].color }
                                      }
                                    >
                                      {SINK_STATUS_META[s].short}
                                    </button>
                                  ))}
                                </div>
                                <SinkComments
                                  comments={sinkComments.get(key) ?? []}
                                  onAdd={(body) => postSinkComment(key, body)}
                                  onRemove={removeSinkComment}
                                />
                              </div>
                            )}
                            <SinkTrace
                              path={sink.path}
                              sinkIndex={si}
                              shownStep={shownStep}
                              onOpen={openHop}
                            />
                          </div>
                        )}
                      </div>
                    );
                  })}
                  {taintSinks.length > 1 && (
                    <p className="muted small" style={{ margin: '4px 0 0' }}>
                      Multiple sinks reached — some paths may be guarded/sanitized (e.g. a size or
                      scheme check). Marabou has no sanitizer model, so review each.
                    </p>
                  )}
                </>
              ) : (
                <p className="muted small" style={{ margin: 0 }}>
                  {finding.taint.reason}
                  {taintScope !== 'app-only' && ' The flow was traced through dependency code.'}
                </p>
              )}
              {canDeepTaint && (
                <div style={{ marginTop: 10 }}>
                  <button
                    className="soft"
                    disabled={!!deepRun}
                    onClick={runDeepTaint}
                    title="Re-run the data-flow pass descending into the packages that contain the vulnerable call, so user input flowing THROUGH a dependency is traced. Considerably slower and much more memory-hungry than the app-only pass."
                  >
                    {deepRun
                      ? deepRun.phase
                        ? `Tracing… ${deepRun.phase}`
                        : 'Tracing…'
                      : 'Trace data flow through dependencies'}
                  </button>
                  <p className="muted small" style={{ margin: '6px 0 0' }}>
                    This pass looked at the app source only, so it cannot see a vulnerable call
                    that sits <b>inside</b> a dependency. Tracing through dependencies can confirm
                    (or rule out) that case — it is slower and uses much more memory.
                  </p>
                </div>
              )}
              {deepError && <p className="error small" style={{ marginTop: 8 }}>{deepError}</p>}
            </div>
          )}
          {!finding.taint && !(finding.evidencePath && finding.evidencePath.length > 0) && (
            <p className="muted small" style={{ margin: 0 }}>
              No data-flow trace for this finding — it isn’t reached from user input, so there’s
              nothing to inspect here.
            </p>
          )}
          </div>

          {triageId && !hasMarkableSink && (
            <div className="analyst-verdict">
              <h4 style={{ margin: '0 0 4px' }}>Analyst verdict</h4>
              <p className="muted small" style={{ margin: '0 0 8px' }}>
                No taint sink to auto-derive from. Set the triage status yourself after reviewing.
              </p>
              <div className="row" style={{ gap: 6, flexWrap: 'wrap' }}>
                {VEX_ORDER.map((s) => (
                  <button
                    key={s}
                    className={`btn-sm sink-mark ${vexStatus === s ? 'on' : ''}`}
                    onClick={() => setStatus(s)}
                    style={
                      vexStatus === s
                        ? { background: VEX_META[s].color, borderColor: VEX_META[s].color, color: '#fff' }
                        : { borderColor: VEX_META[s].color, color: VEX_META[s].color }
                    }
                    title={VEX_META[s].label}
                  >
                    {VEX_META[s].label}
                  </button>
                ))}
              </div>
            </div>
          )}

          <TriagePanel triageId={triageId} activity={activity} onReload={reloadActivity} />
        </div>
      </div>
    </div>
  );
}

/** Per-sink incremental comment thread: add many, remove each. */
function SinkComments({
  comments,
  onAdd,
  onRemove,
}: {
  comments: SinkComment[];
  onAdd: (body: string) => Promise<void> | void;
  onRemove: (commentId: string) => Promise<void> | void;
}) {
  const [draft, setDraft] = useState('');
  const [busy, setBusy] = useState(false);

  async function add() {
    const body = draft.trim();
    if (!body) return;
    setBusy(true);
    try {
      await onAdd(body);
      setDraft('');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="sink-note-box">
      {comments.length > 0 && (
        <ul className="sink-comments">
          {comments.map((c) => (
            <li key={c.id}>
              <span className="comment-body">{c.body}</span>
              <div className="row" style={{ gap: 8, alignItems: 'center' }}>
                <span className="muted small">{new Date(c.createdAt).toLocaleString()}</span>
                <button
                  className="link-btn"
                  title="Remove comment"
                  onClick={() => onRemove(c.id)}
                >
                  ✕
                </button>
              </div>
            </li>
          ))}
        </ul>
      )}
      <textarea
        className="sink-note"
        placeholder="Add a comment (e.g. guarded by a size/scheme check)…"
        value={draft}
        onChange={(e) => setDraft(e.target.value)}
      />
      <div className="row" style={{ gap: 6 }}>
        <button className="btn-sm" disabled={busy || !draft.trim()} onClick={add}>
          {busy ? '…' : 'Add comment'}
        </button>
      </div>
    </div>
  );
}

function TriagePanel({
  triageId,
  activity,
  onReload,
}: {
  triageId: string | null;
  activity: ActivityItem[];
  onReload: () => void;
}) {
  const [comment, setComment] = useState('');
  const [posting, setPosting] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  // Only comments — the VEX status is auto-derived and shown in the header.
  const comments = activity.filter((a) => a.kind === 'comment');

  async function post() {
    if (!triageId || !comment.trim()) return;
    setPosting(true);
    setErr(null);
    try {
      await addComment(triageId, comment.trim());
      setComment('');
      onReload();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setPosting(false);
    }
  }

  return (
    <div className="card triage">
      <h3>Comments</h3>
      {!triageId && <p className="muted small">Open from the vulnerabilities list to comment.</p>}
      <div className="comment-box">
        <textarea
          placeholder="Add a comment (e.g. why this is a false positive)…"
          value={comment}
          onChange={(e) => setComment(e.target.value)}
          disabled={!triageId}
        />
        <button className="btn-sm" disabled={!triageId || !comment.trim() || posting} onClick={post}>
          {posting ? 'Posting…' : 'Add comment'}
        </button>
      </div>
      {err && <p className="error">{err}</p>}

      {comments.length > 0 && (
        <ul className="timeline">
          {comments.map((a, i) => (
            <li key={i} className={a.kind}>
              <span className="comment-body">{a.body}</span>
              <div className="muted small">{new Date(a.createdAt).toLocaleString()}</div>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
