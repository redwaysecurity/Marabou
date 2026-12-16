import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react';
import { Link, useParams } from 'react-router-dom';
import {
  cancelAnalysis,
  enqueueAnalysis,
  getOverview,
  getProject,
  getScanTrend,
  listScans,
  previewScanDeletion,
  deleteScan,
  runScan,
  setAppPackages,
  setRuntimeScripts,
  setServedDirs,
  setDeployment,
  setApproxTimeout,
  setApproxModuleTimeout,
  setMaxIndirections, setMaxScopePackages,
  streamJob,
} from '../api';
import type { Overview, Project, Scan, ScanTrendPoint } from '../types';
import { SEVERITY_META, bySeverityDesc } from '../severity';
import { ChipListEditor } from '../components/ChipListEditor';
import { SpecGapCard } from '../components/SpecGapCard';
import { UnresolvedCard } from '../components/UnresolvedCard';
import { SpecMultiSelect } from '../components/SpecMultiSelect';
import { AdvisoryLink } from '../components/AdvisoryLink';
import { Elapsed } from '../components/Elapsed';
import { ScanTrend, ScanTrendTable } from '../components/ScanTrend';

/** Server floor for the approx budget (`marabou.sh`/route reject less). */
const APPROX_TIMEOUT_MIN = 5;
/** `DEFAULT_APPROX_TIMEOUT_SEC` on the server. */
const APPROX_TIMEOUT_DEFAULT = 300;
/** Jelly's own `DEFAULT_APPROX_MODULE_TIMEOUT_SEC` (applies when unset). */
const APPROX_MODULE_TIMEOUT_DEFAULT = 120;
/** `DEFAULT_MAX_INDIRECTIONS` on the server. */
const MAX_INDIRECTIONS_DEFAULT = 3;
/** `DEFAULT_MAX_SCOPE_PACKAGES` on the server. */
const MAX_SCOPE_PACKAGES_DEFAULT = 6;

interface Run {
  status: 'queued' | 'running' | 'done' | 'error';
  phase?: string;
  /** Ordered phase labels seen so far (drives the progress modal's step list). */
  phases?: string[];
  error?: string;
  /** Server job id — lets the Cancel button abort this specific analysis. */
  jobId?: string;
  /** Epoch ms when the run was enqueued — drives the elapsed-time display. */
  startedAt?: number;
}

/** Server sentinel for a user-cancelled analysis (vs a real failure). */
const CANCELLED_MESSAGE = 'Analysis cancelled.';
const wasCancelled = (r?: Run): boolean => r?.status === 'error' && r.error === CANCELLED_MESSAGE;

/** A scan option label: local date + short git commit (with a dirty marker). */
function scanLabel(s: Scan): string {
  const when = new Date(s.createdAt).toLocaleString();
  const git = s.gitCommit ? ` · ${s.gitCommit.slice(0, 7)}${s.gitDirty ? '*' : ''}` : '';
  return `${when}${git}`;
}

/** Project page: read persisted state (no auto re-scan), scan on demand, and run
 * per-package reachability. Results persist — re-entering shows them, no rework. */
export function ProjectView() {
  const { id } = useParams<{ id: string }>();
  const [project, setProject] = useState<Project | null>(null);
  const [overview, setOverview] = useState<Overview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [scanning, setScanning] = useState(false);
  const [runs, setRuns] = useState<Record<string, Run>>({});
  // Per-package spec choice: advisoryId to run, or '' for "all applicable".
  // Per-package chosen advisoryIds. Empty/absent = Automatic Detection.
  const [specChoice, setSpecChoice] = useState<Record<string, string[]>>({});
  // Treat network responses (fetch/axios) as user-input sources for taint (default on).
  const [networkSources, setNetworkSources] = useState(true);
  // Wall-clock budget (seconds) for the Jelly --approx pass before falling back
  // to a fast, sound no-approx run (approx force-execution is slow on big apps).
  // Mirrors the PROJECT's saved budget (null = the server's default, 300s — the
  // same DEFAULT_APPROX_TIMEOUT_SEC the CLI uses). Held per project rather than
  // per run because it is a property of the app: a large closure needs approx to
  // run longer every time, and a value that resets on reload gets retyped or
  // silently lost.
  const [approxTimeout, setApproxTimeoutValue] = useState(APPROX_TIMEOUT_DEFAULT);
  /** What is in the BOX while editing — kept verbatim, clamped only on commit. */
  const [approxDraft, setApproxDraft] = useState(String(APPROX_TIMEOUT_DEFAULT));
  const [approxSaving, setApproxSaving] = useState(false);
  // The per-MODULE watchdog inside that pass. Separate control because it answers
  // a different failure: the budget above is only checked BETWEEN files, so one
  // file whose force-executed code spins forever is never reached by it — the
  // interpreter stays alive and just stops answering. 0 is a real value here
  // (watchdog off), so nothing in this control may test it for truthiness.
  const [approxModuleDraft, setApproxModuleDraft] = useState(String(APPROX_MODULE_TIMEOUT_DEFAULT));
  const [approxModuleSaving, setApproxModuleSaving] = useState(false);
  // Same shape as the approx budget, and for the same reason: it is a property of
  // the app (a big closure needs the bound every time), so it is persisted rather
  // than re-entered per run. 0 is a real value here — unbounded — so nothing in
  // this control may test it for truthiness.
  const [maxIndirDraft, setMaxIndirDraft] = useState(String(MAX_INDIRECTIONS_DEFAULT));
  const [maxIndirSaving, setMaxIndirSaving] = useState(false);
  const [maxScopeDraft, setMaxScopeDraft] = useState(String(MAX_SCOPE_PACKAGES_DEFAULT));
  const [maxScopeSaving, setMaxScopeSaving] = useState(false);
  // Deep ('auto') data flow is now the DEFAULT, so this control opts DOWN to the
  // fast app-only pass rather than up. Left as an escape hatch: app-only is much
  // cheaper (it is the only scope the in-house backend can serve) and is the right
  // choice when the analysis is too slow and dep-internal sinks are not a concern.
  // Historic note: descend into the packages that hold the matched vulnerable
  // calls, so a sink INSIDE a dependency can be confirmed. App-only taint
  // structurally cannot decide those. Much heavier — off by default.
  const [appOnlyTaint, setAppOnlyTaint] = useState(false);
  // "Run scan" batch progress: { done, total } while the sequential per-package
  // deep analysis of a scan run is active.
  const [batch, setBatch] = useState<{ done: number; total: number } | null>(null);
  /**
   * Hide dev-only packages from the table. OFF by default: a dev dependency can
   * still be a real finding (a build step that processes untrusted input), so
   * hiding them is a deliberate act of the reader, never the default view.
   */
  const [hideDev, setHideDev] = useState(false);
  // Epoch ms when the deep-analysis MODAL session began — spans every package in a
  // batch (the per-package Elapsed resets each package), so it reads as the TOTAL.
  const [sessionStart, setSessionStart] = useState<number | null>(null);
  // Scan history + the selected scan for the historical view (null = latest/live).
  const [scans, setScans] = useState<Scan[]>([]);
  // The scan history WITH each scan's finding counts — the history chart. Kept
  // separate from `scans` because it is a heavier read (every finding of the
  // project) that only the chart needs, and because holding the previous points
  // while a refetch is in flight is what stops the chart flashing on re-scan.
  const [trend, setTrend] = useState<ScanTrendPoint[]>([]);
  const [trendError, setTrendError] = useState<string | null>(null);
  // The chart's table-view twin. Owned HERE, not by the chart, because the chart
  // sits in the narrow stats slot while the table needs the card's full width —
  // so the two render in different places and only share this flag.
  const [trendTable, setTrendTable] = useState(false);
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);
  const disposers = useRef<Array<() => void>>([]);
  // Set true when the user cancels during a batch "Run scan" — stops the loop
  // from queuing the remaining packages.
  const batchCancelled = useRef(false);
  // True while the "Run scan" batch is walking its package list. The history
  // chart is refreshed when a SINGLE analysis finishes, but not once per package
  // of a batch: that read spans every finding of the project, and the batch
  // already refreshes once when it is done.
  const inBatch = useRef(false);

  const refreshScans = useCallback(() => {
    if (!id) return;
    listScans(id).then(setScans).catch(() => {});
    // Best-effort and independent: the chart is a summary, and losing it must
    // never take the scan selector — or the page — down with it. But it is NOT
    // silent. Swallowing the error made a broken endpoint look exactly like
    // "not enough scans yet" — both render nothing — which is the failure this
    // codebase treats as the worst kind: absence reading as a clean result.
    getScanTrend(id)
      .then((t) => {
        setTrend(t);
        setTrendError(null);
      })
      .catch((e: Error) => setTrendError(e.message));
  }, [id]);

  // Which scan the selector is pointing at — "" means Latest, i.e. the newest row.
  const targetScan = selectedScanId ? scans.find((s) => s.id === selectedScanId) : scans[0];
  const [deletingScan, setDeletingScan] = useState(false);

  /**
   * Delete the scan currently selected. The blast radius is fetched FIRST and
   * named in the confirmation: a scan carries the deep analyses run against it,
   * and approving a deletion whose cost is unstated is how people lose work.
   * Triage is not at risk and the prompt says so, because that is the thing a
   * user would most reasonably fear losing.
   */
  async function removeScan() {
    if (!id || !targetScan || deletingScan) return;
    setError(null);
    setDeletingScan(true);
    try {
      const { analyses, findings } = await previewScanDeletion(id, targetScan.id);
      const cost =
        analyses === 0
          ? 'It has no deep analyses attached.'
          : `This also deletes ${analyses} deep ${analyses === 1 ? 'analysis' : 'analyses'} ` +
            `and ${findings} ${findings === 1 ? 'finding' : 'findings'} recorded against it.`;
      const ok = window.confirm(
        `Delete the scan from ${scanLabel(targetScan)}?\n\n${cost}\n` +
          'Your triage (statuses, comments, sink marks) is kept.\n\nThis cannot be undone.',
      );
      if (!ok) return;
      await deleteScan(id, targetScan.id);
      setSelectedScanId(null); // the selected scan may be the one just removed
      refreshScans();
      const ov = await getOverview(id);
      setOverview(ov);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setDeletingScan(false);
    }
  }

  useEffect(() => {
    if (!id) return;
    getProject(id)
      .then((p) => {
        setProject(p);
        if (typeof p.approxTimeoutSec === 'number') {
          setApproxTimeoutValue(p.approxTimeoutSec);
          setApproxDraft(String(p.approxTimeoutSec));
        }
        // `typeof === 'number'` and NOT a truthiness test: 0 is unbounded, and
        // `if (p.maxIndirections)` would silently show the default instead.
        if (typeof p.maxIndirections === 'number') setMaxIndirDraft(String(p.maxIndirections));
        if (typeof p.maxScopePackages === 'number') setMaxScopeDraft(String(p.maxScopePackages));
        // Same rule, same reason: here 0 means the watchdog is off.
        if (typeof p.approxModuleTimeoutSec === 'number')
          setApproxModuleDraft(String(p.approxModuleTimeoutSec));
      })
      .catch((e) => setError(e.message));
    refreshScans();
    return () => disposers.current.forEach((d) => d());
  }, [id, refreshScans]);

  // (Re)load the overview for the selected scan (null = the latest/live scan).
  useEffect(() => {
    if (!id) return;
    getOverview(id, selectedScanId ?? undefined)
      .then(setOverview)
      .catch((e) => setError((e as Error).message));
  }, [id, selectedScanId]);

  // A scan RUN = fresh inventory + deep-analyze of every analyzable package,
  // producing a complete dated snapshot. The analyses attach to the new scan.
  async function scan() {
    if (!id || anyRunning || batch) return;
    setScanning(true);
    setError(null);
    batchCancelled.current = false;
    try {
      const { scanId } = await runScan(id);
      setSelectedScanId(null); // return to the live/latest view
      refreshScans();
      const ov = await getOverview(id);
      setOverview(ov);
      setScanning(false);
      const pkgs = ov.candidates.filter((c) => c.analyzable).map((c) => c.package);
      if (pkgs.length === 0) return;
      setBatch({ done: 0, total: pkgs.length });
      inBatch.current = true;
      try {
        for (let i = 0; i < pkgs.length; i++) {
          if (batchCancelled.current) break; // user cancelled → stop queuing the rest
          await runAnalysis(pkgs[i]!, scanId);
          setBatch({ done: i + 1, total: pkgs.length });
        }
      } finally {
        // In a `finally` so a cancel or a throw mid-batch cannot leave the flag
        // set — a stuck flag would silently stop the chart refreshing forever.
        inBatch.current = false;
      }
      setBatch(null);
      setOverview(await getOverview(id));
      refreshScans();
    } catch (e) {
      setError((e as Error).message);
      setScanning(false);
      setBatch(null);
    }
  }


  /**
   * The per-project `--approx` budget field.
   *
   * A plain JSX helper rather than a nested component ON PURPOSE: a component
   * declared inside the render body is a NEW type every render, so React
   * remounts it on each keystroke and the input loses focus. This just returns
   * markup.
   *
   * Rendered in TWO places — in the analysis card once a scan exists, and in the
   * "not scanned yet" state — because "Run scan" deep-analyses every applicable
   * package immediately after the inventory, so the budget is already in use on
   * the FIRST scan. Offering it only afterwards meant the one run most likely to
   * need a raised budget (a large app, nothing cached, every package analysed)
   * was also the only run that could not have one.
   */
  function approxTimeoutField() {
    return (
          <label
            className="muted small"
            style={{ display: 'flex', alignItems: 'center', gap: 6, marginTop: 8 }}
            title="Wall-clock budget for Jelly's --approx pass. Approx force-executes library code and can run for a long time on a large app; past this, the analysis falls back to a fast, sound no-approx run. Raise it to give approx more time on big apps; lower it to fail fast."
          >
            Approx timeout (seconds):
            <input
              type="number"
              min={5}
              step={5}
              value={approxDraft}
              disabled={analysisOpen || scanning || approxSaving}
              // The draft is kept VERBATIM while typing. Clamping here — on a
              // CONTROLLED input — rewrites the field mid-keystroke: typing
              // "1200" ran 1 -> max(5,1) = 5, so the box showed "5", the next
              // digit made it "52", and the value could never begin with a
              // digit below the minimum. A project was left holding 5 seconds
              // when 1200 was intended. The clamp belongs at commit time.
              onChange={(e) => setApproxDraft(e.target.value)}
              // Saved on blur, not on every keystroke: typing "900" would
              // otherwise PATCH three times, the first two with 9 and 90.
              onBlur={async () => {
                const parsed = parseInt(approxDraft, 10);
                const value = Number.isFinite(parsed)
                  ? Math.max(APPROX_TIMEOUT_MIN, parsed)
                  : APPROX_TIMEOUT_DEFAULT;
                // Reflect what was actually committed, so a clamped entry is
                // visible rather than silently different from the box.
                setApproxDraft(String(value));
                setApproxTimeoutValue(value);
                if (!id || project?.approxTimeoutSec === value) return;
                setApproxSaving(true);
                try {
                  setProject(await setApproxTimeout(id, value));
                } catch (e) {
                  setError((e as Error).message);
                } finally {
                  setApproxSaving(false);
                }
              }}
              style={{ width: 72 }}
            />
            {approxSaving && <span className="muted small">saving…</span>}
          </label>
    );
  }

  /**
   * The per-project per-MODULE approx watchdog (`--approx-module-timeout`).
   *
   * Same shape and the same two-render-site rule as the budget above. It is a
   * SEPARATE setting because the budget cannot express it: the phase budget is
   * checked between interpretation requests, so it bounds the pass but never a
   * single file, and a file that spins forever is exactly what leaves the whole
   * analysis hanging with the interpreter alive and unresponsive.
   */
  function approxModuleTimeoutField() {
    return (
          <label
            className="muted small"
            style={{ display: 'flex', alignItems: 'center', gap: 6, marginTop: 8 }}
            title="Watchdog for ONE module (a single file) inside the approx pass. The approx timeout bounds the whole pass but is only checked between files, so a file whose code spins forever is never reached by it. Lower this to abandon slow files faster; abandoning one only lowers recall on dynamic code, never causes a false 'safe'. 0 disables the watchdog."
          >
            Approx per-module timeout (seconds):
            <input
              type="number"
              min={0}
              step={5}
              value={approxModuleDraft}
              disabled={analysisOpen || scanning || approxModuleSaving}
              // Draft kept VERBATIM while typing; committed on blur — same two
              // reasons as the fields above (clamping a controlled input rewrites
              // it mid-keystroke, and saving per keystroke PATCHes each prefix).
              onChange={(e) => setApproxModuleDraft(e.target.value)}
              onBlur={async () => {
                const parsed = parseInt(approxModuleDraft, 10);
                // `>= 0`, never truthiness: 0 turns the watchdog OFF, and a `||`
                // here would silently restore the default instead.
                const value =
                  Number.isFinite(parsed) && parsed >= 0 ? parsed : APPROX_MODULE_TIMEOUT_DEFAULT;
                setApproxModuleDraft(String(value));
                if (!id || project?.approxModuleTimeoutSec === value) return;
                setApproxModuleSaving(true);
                try {
                  setProject(await setApproxModuleTimeout(id, value));
                } catch (e) {
                  setError((e as Error).message);
                } finally {
                  setApproxModuleSaving(false);
                }
              }}
              style={{ width: 72 }}
            />
            {approxModuleDraft === '0' && <span className="muted small">watchdog off</span>}
            {approxModuleSaving && <span className="muted small">saving…</span>}
          </label>
    );
  }

  /**
   * The per-project points-to fixpoint bound (`--max-indirections`).
   *
   * Same shape and the same two-render-site rule as the approx budget above — see
   * that comment for why a plain JSX helper and not a nested component.
   *
   * Why it exists: on a large app closure the fixpoint is what exhausts Jelly's
   * heap. Measured on a micro-frontend with a 2772-file closure — unbounded it
   * died at the cap (raising the cap only moved the peak), bounded at 3 it
   * completed, and on the reference app the bounded run is finding-for-finding
   * identical. Bounding only REMOVES call-graph edges, so it can downgrade a
   * verdict but never manufacture a false "safe".
   */
  function maxIndirectionsField() {
    return (
          <label
            className="muted small"
            style={{ display: 'flex', alignItems: 'center', gap: 6, marginTop: 8 }}
            title="Bound on Jelly's points-to fixpoint. The fixpoint is what exhausts memory on a large app, so lowering this is what lets a big micro-frontend produce a result at all. Lower = less memory and less recall (a path may go undetected, never a false 'safe'). 0 = unbounded."
          >
            Max indirections:
            <input
              type="number"
              min={0}
              step={1}
              value={maxIndirDraft}
              disabled={analysisOpen || scanning || maxIndirSaving}
              // Draft kept VERBATIM while typing; committed on blur. Same reasons
              // as the approx budget: clamping a controlled input mid-keystroke
              // rewrites the field, and saving per keystroke PATCHes each prefix.
              onChange={(e) => setMaxIndirDraft(e.target.value)}
              onBlur={async () => {
                const parsed = parseInt(maxIndirDraft, 10);
                // `>= 0`, never truthiness: 0 is the unbounded setting, and a
                // `||` here would turn "unbounded" into "the default".
                const value =
                  Number.isFinite(parsed) && parsed >= 0 ? parsed : MAX_INDIRECTIONS_DEFAULT;
                setMaxIndirDraft(String(value));
                if (!id || project?.maxIndirections === value) return;
                setMaxIndirSaving(true);
                try {
                  setProject(await setMaxIndirections(id, value));
                } catch (e) {
                  setError((e as Error).message);
                } finally {
                  setMaxIndirSaving(false);
                }
              }}
              style={{ width: 72 }}
            />
            {maxIndirDraft === '0' && <span className="muted small">unbounded</span>}
            {maxIndirSaving && <span className="muted small">saving…</span>}
          </label>
    );
  }

  function maxScopePackagesField() {
    return (
          <label
            className="muted small"
            style={{ display: 'flex', alignItems: 'center', gap: 6, marginTop: 8 }}
            title="Cap on a package's analysis scope: its production dependency path plus every package that depends on it. A hoisted utility (lodash under a charting library) can drag a whole family into one analysis and exhaust the heap. A capped package is a REDUCED analysis — a 'no path' reads unknown, never not-reachable. 0 = no cap."
          >
            Max scope packages:
            <input
              type="number"
              min={0}
              step={1}
              value={maxScopeDraft}
              disabled={analysisOpen || scanning || maxScopeSaving}
              onChange={(e) => setMaxScopeDraft(e.target.value)}
              onBlur={async () => {
                const parsed = parseInt(maxScopeDraft, 10);
                // `>= 0`, never truthiness: 0 is "no cap".
                const value = Number.isFinite(parsed) && parsed >= 0 ? parsed : MAX_SCOPE_PACKAGES_DEFAULT;
                setMaxScopeDraft(String(value));
                if (!id || project?.maxScopePackages === value) return;
                setMaxScopeSaving(true);
                try {
                  setProject(await setMaxScopePackages(id, value));
                } catch (e) {
                  setError((e as Error).message);
                } finally {
                  setMaxScopeSaving(false);
                }
              }}
              style={{ width: 72 }}
            />
            {maxScopeDraft === '0' && <span className="muted small">no cap</span>}
            {maxScopeSaving && <span className="muted small">saving…</span>}
          </label>
    );
  }

  const candidates = overview?.candidates ?? [];
  const devCount = candidates.filter((c) => c.scope === 'dev').length;
  const shownCandidates = hideDev ? candidates.filter((c) => c.scope !== 'dev') : candidates;
  const analyzed = new Set(overview?.analyzedPackages ?? []);
  // Spec-less BUILT-IN checks surface as sentinel "packages" (<dom>/<webview>/
  // <linking>). They are real confirmed findings but not npm packages, so they get
  // a friendly label and no analyze/spec affordance (the check is always-on).
  const BUILTIN_LABELS: Record<string, string> = {
    '<dom>': 'Built-in · DOM XSS',
    '<webview>': 'Built-in · WebView injection',
    '<linking>': 'Built-in · untrusted URL open',
  };
  const isBuiltin = (pkg: string) => pkg in BUILTIN_LABELS;
  // Only one deep analysis at a time: while any run is queued/running, every
  // other package's "Deep analyze" button is disabled (dimmed).
  const anyRunning = Object.values(runs).some((r) => r.status === 'running' || r.status === 'queued');
  // Historical view: a past scan is selected (not the newest) → read-only, no
  // scanning/analysis (that would attach to the current code, not the old scan).
  const latestScanId = scans[0]?.id ?? null;
  const viewingHistorical = selectedScanId !== null && selectedScanId !== latestScanId;

  // Per-package triage: only that package's vulnerabilities (keeps the selected scan).
  const triageUrlFor = (pkg: string) =>
    `/projects/${id}/vulnerabilities?package=${encodeURIComponent(pkg)}${selectedScanId ? `&scanId=${selectedScanId}` : ''}`;

  // Run ONE package's deep analysis; resolves when it finishes (done or error),
  // so a batch can await it and run the next package sequentially.
  function runAnalysis(pkg: string, scanId?: string): Promise<void> {
    return new Promise<void>((resolve) => {
      if (!id) return resolve();
      const chosen = specChoice[pkg] ?? [];
      const advisoryIds = chosen.length > 0 ? chosen : undefined;
      setRuns((m) => ({ ...m, [pkg]: { status: 'queued', phases: [], startedAt: Date.now() } }));
      const refresh = () => {
        getOverview(id, selectedScanId ?? undefined).then(setOverview).catch(() => {});
        // A finished analysis changes the latest scan's confirmed count, so the
        // chart is stale until this runs. Skipped inside a batch (see `inBatch`).
        if (!inBatch.current) getScanTrend(id).then(setTrend).catch(() => {});
      };
      enqueueAnalysis(id, pkg, advisoryIds, networkSources, scanId, approxTimeout, appOnlyTaint ? 'app-only' : undefined)
        .then((res) => {
          if ('done' in res) {
            // Dev-only short-circuit: no Jelly run, result already persisted.
            setRuns((m) => ({ ...m, [pkg]: { status: 'done' } }));
            refresh();
            return resolve();
          }
          const { jobId } = res;
          // Retain the jobId so a Cancel button can abort THIS analysis.
          setRuns((m) => ({ ...m, [pkg]: { ...(m[pkg] ?? { status: 'queued' as const }), jobId } }));
          const dispose = streamJob(jobId, (e) => {
            if (e.type === 'phase')
              setRuns((m) => {
                const cur = m[pkg] ?? { status: 'running' as const };
                const prev = cur.phases ?? [];
                // Append each new phase (skip a repeated label) → the modal's step list.
                const phases = prev[prev.length - 1] === e.label ? prev : [...prev, e.label];
                return { ...m, [pkg]: { ...cur, status: 'running', phase: e.label, phases } };
              });
            else if (e.type === 'result') setRuns((m) => ({ ...m, [pkg]: { ...(m[pkg] ?? {}), status: 'done' } }));
            else if (e.type === 'error') {
              setRuns((m) => ({ ...m, [pkg]: { ...(m[pkg] ?? {}), status: 'error', error: e.message } }));
              refresh();
              resolve();
            } else if (e.type === 'done') {
              refresh();
              resolve();
            }
          });
          disposers.current.push(dispose);
        })
        .catch((err) => {
          setRuns((m) => ({ ...m, [pkg]: { status: 'error', error: (err as Error).message } }));
          resolve();
        });
    });
  }

  function analyzeOne(pkg: string) {
    if (!id || anyRunning || batch) return;
    void runAnalysis(pkg);
  }

  // Cancel a package's running/queued deep analysis. The server kills the whole
  // worker tree (fork + Jelly + approx) — nothing is left running — and the SSE
  // flips this run to a cancelled state. Also stops a batch from continuing.
  function cancelRun(pkg: string) {
    const run = runs[pkg];
    batchCancelled.current = true;
    if (!run?.jobId) return;
    void cancelAnalysis(run.jobId).catch(() => {});
  }

  // The package currently being analyzed (only one runs at a time) → the modal.
  const activePkg = Object.keys(runs).find(
    (p) => runs[p]?.status === 'running' || runs[p]?.status === 'queued',
  );
  const activeRun = activePkg ? runs[activePkg] : undefined;
  const analysisOpen = anyRunning || batch !== null;
  // Start the total-time clock when the modal opens; clear it when it closes.
  useEffect(() => {
    if (analysisOpen) setSessionStart((prev) => prev ?? Date.now());
    else setSessionStart(null);
  }, [analysisOpen]);

  return (
    <div>
      <div className="crumbs">
        <Link to="/">Projects</Link> / <strong>{project?.name ?? id}</strong>
      </div>

      {error && <p className="error">{error}</p>}

      {/* Scan summary / empty scan state */}
      <div className="card">
        {overview?.scan ? (
          <>
            <div className="scan-head">
              <p className="eyebrow" style={{ margin: 0 }}>Dependency scan</p>
              {/* Scan history selector: "Latest" or a past dated scan (as-of view). */}
              <div className="row" style={{ gap: 8 }}>
              {scans.length > 0 && (
                <select
                  className="spec-select"
                  value={selectedScanId ?? ''}
                  onChange={(e) => setSelectedScanId(e.target.value || null)}
                  title="View the project as of a past scan"
                >
                  <option value="">Latest — {scanLabel(scans[0]!)}</option>
                  {scans.slice(1).map((s) => (
                    <option key={s.id} value={s.id}>{scanLabel(s)}</option>
                  ))}
                </select>
              )}
              {/* Deletes whichever scan the selector points at — "Latest" included.
                  Sits next to it so the target is unambiguous. */}
              {scans.length > 0 && targetScan && (
                <button
                  className="btn-sm ghost"
                  disabled={deletingScan || scanning || anyRunning}
                  onClick={removeScan}
                  title={`Delete the scan from ${scanLabel(targetScan)} and the deep analyses recorded against it. Triage is kept.`}
                >
                  {deletingScan ? 'Deleting…' : 'Delete scan'}
                </button>
              )}
              </div>
            </div>

            <div className="scan-stats">
              <div className="metric">
                <b>{overview.scan.dependencyCount}</b>
                <span className="muted small">dependencies</span>
              </div>
              <div className="metric">
                <b className={overview.scan.vulnerableCount ? 'hot' : 'ok'}>{overview.scan.vulnerableCount}</b>
                <span className="muted small">with advisories</span>
              </div>
              {/* Between the metrics and the scan metadata: the metrics are
                  this scan's state, the chart is how it got there, and the
                  metadata says which commit it was. Renders nothing until there
                  are two scans to compare. */}
              <ScanTrend
                points={trend}
                error={trendError}
                showTable={trendTable}
                onToggleTable={() => setTrendTable((v) => !v)}
              />

              <div className="scan-meta">
                <div className="scan-meta-row">
                  <span className="muted small">lockfile</span>
                  <span className="pill">{overview.scan.lockfileType}</span>
                </div>
                {overview.scan.gitCommit && (
                  <div
                    className="scan-meta-row"
                    title={`${overview.scan.gitBranch ?? 'detached'} @ ${overview.scan.gitCommit}`}
                  >
                    <span className="muted small">commit</span>
                    <span className="pill mono">
                      {overview.scan.gitCommit.slice(0, 7)}{overview.scan.gitDirty ? '*' : ''}
                    </span>
                  </div>
                )}
                <div className="muted small">
                  {viewingHistorical ? 'Historical · ' : 'Scanned '}
                  {new Date(overview.scan.createdAt).toLocaleString()}
                </div>
              </div>
            </div>

            {trendTable && <ScanTrendTable points={trend} />}

            <div className="scan-actions">
              <div className="scan-actions-group">
                <Link
                  className="btn soft"
                  to={`/projects/${id}/vulnerabilities${selectedScanId ? `?scanId=${selectedScanId}` : ''}`}
                >
                  View triage
                </Link>
                {scans.length >= 2 && (
                  <Link
                    className="btn soft"
                    to={`/projects/${id}/diff`}
                    title="Compare two scans — new / resolved / changed vulnerabilities"
                  >
                    Compare scans
                  </Link>
                )}
                <button
                  className="soft"
                  onClick={() => {
                    window.location.href = `/api/projects/${id}/scan.csv`;
                  }}
                  title="Download all CVEs found in this scan as a CSV"
                >
                  Export CSV
                </button>
              </div>
              <button
                className="accent"
                disabled={scanning || analysisOpen || viewingHistorical}
                onClick={scan}
                title="Run a fresh dependency scan and deep-analyze every applicable package"
              >
                {scanning ? 'Scanning…' : 'Run scan'}
              </button>
            </div>

            {viewingHistorical && (
              <p className="muted small" style={{ margin: '14px 0 0' }}>
                Analysis is disabled while viewing a past scan. Switch to “Latest” to run a new scan.
              </p>
            )}
          </>
        ) : (
          <div className="row spread">
            <div>
              <p className="eyebrow" style={{ margin: 0 }}>Not scanned yet</p>
              <p style={{ margin: '4px 0 0' }} className="muted">
                Scan the lockfile against OSV and deep-analyze every applicable package. Nothing runs automatically.
              </p>
              {/* Offered BEFORE the first scan, not only after it: "Run scan"
                  deep-analyses every applicable package straight after the
                  inventory, so this budget is already in force on that run. */}
              <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', columnGap: 20, rowGap: 4 }}>
                {approxTimeoutField()}
                {approxModuleTimeoutField()}
                {maxIndirectionsField()}
                {maxScopePackagesField()}
              </div>
            </div>
            <button className="accent" disabled={scanning || !overview} onClick={scan}>
              {scanning ? 'Scanning…' : 'Run scan'}
            </button>
          </div>
        )}
      </div>

      {project && <ApplicationScope project={project} disabled={anyRunning || scanning} onSaved={setProject} />}

      {/* Spec coverage — advisories no spec can answer. Placed ABOVE the analysis
          controls: an uncovered advisory never reaches the table below, so the
          table alone cannot tell you it exists. */}
      {/* ABOVE the spec gap on purpose: a package that never entered the
          inventory is a hole one stage earlier than an advisory with no spec. */}
      {overview?.scan && (
        <UnresolvedCard
          descriptors={overview.unresolvedDescriptors ?? []}
          lockfileType={overview.scan.lockfileType}
        />
      )}
      {overview?.scan && overview.specCoverage && id && (
        <SpecGapCard projectId={id} coverage={overview.specCoverage} />
      )}

      {/* Candidate packages */}
      {overview?.scan && (
        <div className="card">
          <div style={{ marginBottom: 12 }}>
            <div className="row spread" style={{ alignItems: 'flex-start', gap: 12 }}>
              <div style={{ minWidth: 0 }}>
                <p className="eyebrow" style={{ margin: 0 }}>Deep reachability analysis</p>
                <h2 style={{ margin: '2px 0 0' }}>Vulnerable packages</h2>
              </div>
              {/* Offered only when there is something to hide — a control that
                  can never change anything is worse than no control. */}
              {devCount > 0 && (
                <button
                  className="btn-sm secondary"
                  style={{ flexShrink: 0 }}
                  aria-pressed={hideDev}
                  onClick={() => setHideDev((v) => !v)}
                  title="Dev-only packages never reach the runtime bundle, so they resolve instantly to not-reachable and can crowd out the ones that ship. Hiding them is a VIEW filter only — nothing is excluded from the analysis."
                >
                  {hideDev ? `Show ${devCount} dev` : `Hide ${devCount} dev`}
                </button>
              )}
            </div>
            <p className="muted small" style={{ margin: '4px 0 0' }}>
              Analyze each library on its own — Marabou descends into that package and its runtime
              dependency path (one at a time, to avoid the OOM of analyzing the whole tree). Dev-only
              packages resolve instantly (never in the runtime bundle).
            </p>
            {/* The four analysis knobs on ONE row: they are read together before a
                run, and stacking them pushed the package table below the fold.
                `wrap` so a narrow window degrades to two rows instead of
                overflowing; `alignItems: center` keeps the checkboxes aligned
                with the number inputs, which are taller. */}
            <div
              style={{
                display: 'flex',
                flexWrap: 'wrap',
                alignItems: 'center',
                columnGap: 20,
                rowGap: 4,
              }}
            >
              <label
                className="muted small"
                style={{ display: 'inline-flex', alignItems: 'center', gap: 6, marginTop: 8, cursor: anyRunning ? 'default' : 'pointer' }}
                title="Treat network responses (fetch().json(), axios .data) as user-input sources. ON by default, matching the CLI — it matches the CVEs fed by downloaded data (parsers, tar, form-data). Unticking narrows the confirmed cut to locally-originated input."
              >
                <input
                  type="checkbox"
                  checked={networkSources}
                  disabled={anyRunning}
                  onChange={(e) => setNetworkSources(e.target.checked)}
                />
                Treat network responses as user input (taint sources)
              </label>
              <label
                className="muted small"
                style={{ display: 'inline-flex', alignItems: 'center', gap: 6, marginTop: 8, cursor: anyRunning ? 'default' : 'pointer' }}
                title="By default the data flow is traced THROUGH dependency code (scope: auto), which is what lets a vulnerable call INSIDE a dependency be confirmed. Tick this to restrict it to your app source instead: much faster and lighter (it is the only scope the fast in-house backend can serve), but it can never confirm a dependency-internal sink."
              >
                <input
                  type="checkbox"
                  checked={appOnlyTaint}
                  disabled={anyRunning}
                  onChange={(e) => setAppOnlyTaint(e.target.checked)}
                />
                Fast data flow (app source only) — cannot confirm sinks inside dependencies
              </label>
              {approxTimeoutField()}
              {approxModuleTimeoutField()}
              {maxIndirectionsField()}
                {maxScopePackagesField()}
            </div>
          </div>

          {candidates.length === 0 ? (
            <p className="muted">No vulnerable packages flagged by OSV in this project.</p>
          ) : shownCandidates.length === 0 ? (
            // Never a blank table: say WHY it is empty and how to undo it.
            <p className="muted">
              All {devCount} vulnerable package{devCount === 1 ? ' is' : 's are'} dev-only and are
              hidden. Use “Show {devCount} dev” to bring them back.
            </p>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Package</th>
                  <th>Advisories</th>
                  <th>Installed</th>
                  <th>Spec</th>
                  <th title="Findings by verdict from the latest deep analysis: exploitable (user input reaches a reachable vulnerable call), reachable (reachable/used-in-app, not taint-confirmed), and unknown (undetermined).">Findings</th>
                  <th style={{ textAlign: 'right' }}>Analysis</th>
                </tr>
              </thead>
              <tbody>
                {shownCandidates.map((c) => {
                  const run = runs[c.package];
                  const busy = run?.status === 'running' || run?.status === 'queued';
                  const isAnalyzed = analyzed.has(c.package);
                  // `reachableCount` already includes the confirmed ones (confirmed =
                  // reachable + taint reaches), so subtract to get the reachable-but-
                  // not-yet-confirmed bucket and count each finding exactly once.
                  const reachableOnly = Math.max(0, c.reachableCount - c.confirmedCount);
                  const hasFindings = c.confirmedCount > 0 || reachableOnly > 0 || c.unknownCount > 0;
                  return (
                    <tr key={c.package}>
                      <td>
                        {isBuiltin(c.package) ? (
                          <span title="Built-in, spec-less check (always on) — not an npm package.">
                            {BUILTIN_LABELS[c.package]}
                            <span className="tag" style={{ marginLeft: 6, borderColor: '#8A93A6', color: '#8A93A6' }}>built-in</span>
                          </span>
                        ) : (
                          <>
                            {c.package}
                            {c.scope === 'dev' && (
                              <span className="tag" style={{ marginLeft: 6, borderColor: '#6E7686', color: '#6E7686' }} title="Dev-only dependency — not in the runtime bundle.">dev</span>
                            )}
                          </>
                        )}
                      </td>
                      <td>
                        {[...c.advisories].sort(bySeverityDesc).map((a) => (
                          <AdvisoryLink
                            className="pill sev-pill"
                            key={a.advisoryId}
                            id={a.aliases[0] ?? a.advisoryId}
                            style={{ background: SEVERITY_META[a.severity].color }}
                            title={`${SEVERITY_META[a.severity].label} severity — open advisory in a new tab`}
                          />
                        ))}
                      </td>
                      <td className="mono small">{c.installedVersions.join(', ') || '—'}</td>
                      <td>
                        {isBuiltin(c.package) ? (
                          <span className="muted small" title="Always-on built-in check — no spec to choose.">built-in</span>
                        ) : c.specs.length >= 1 ? (
                          <SpecMultiSelect
                            specs={c.specs}
                            selected={specChoice[c.package] ?? []}
                            disabled={busy || anyRunning || batch !== null}
                            onChange={(ids) =>
                              setSpecChoice((m) => ({ ...m, [c.package]: ids }))
                            }
                          />
                        ) : (
                          <span
                            className="muted small"
                            title="No spec is associated with this package — deep analyze is disabled. Upload a spec (project or the global Spec library) to enable it."
                          >
                            no spec
                          </span>
                        )}
                      </td>
                      <td>
                        {isAnalyzed ? (
                          hasFindings ? (
                            <div className="pill-stack">
                              {c.confirmedCount > 0 && (
                                <Link
                                  to={triageUrlFor(c.package)}
                                  className="confirmed-pill"
                                  title={`${c.confirmedCount} exploitable finding(s) in ${c.package} — user input reaches a reachable vulnerable call in shipped app code`}
                                >
                                  {c.confirmedCount} exploitable
                                </Link>
                              )}
                              {reachableOnly > 0 && (
                                <Link
                                  to={triageUrlFor(c.package)}
                                  className="reachable-pill"
                                  title={`${reachableOnly} reachable finding(s) in ${c.package} — the vulnerable call is reachable/used in app code, but user input isn't confirmed to reach it`}
                                >
                                  {reachableOnly} reachable
                                </Link>
                              )}
                              {c.unknownCount > 0 && (
                                <Link
                                  to={triageUrlFor(c.package)}
                                  className="unknown-pill"
                                  title={`${c.unknownCount} undetermined finding(s) in ${c.package} — reachability couldn't be decided (review, or resolve in full mode)`}
                                >
                                  {c.unknownCount} unknown
                                </Link>
                              )}
                            </div>
                          ) : (
                            <span className="muted small" title="Analyzed — no exploitable, reachable, or unknown findings (not reachable)">
                              not reachable
                            </span>
                          )
                        ) : (
                          <span className="muted small" title="Not analyzed yet">—</span>
                        )}
                      </td>
                      <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                        {busy ? (
                          <span className="row" style={{ gap: 6, justifyContent: 'flex-end', alignItems: 'center' }}>
                            <span className="muted small">analyzing…</span>
                            <Elapsed since={run?.startedAt} running />
                            <button
                              className="btn-sm ghost cancel-btn"
                              onClick={() => cancelRun(c.package)}
                              title="Stop this analysis (kills the whole worker — nothing left running)"
                            >
                              Cancel
                            </button>
                          </span>
                        ) : run?.status === 'error' ? (
                          <span className="muted small" title={run.error}>
                            {wasCancelled(run) ? 'cancelled · ' : 'failed · '}
                          </span>
                        ) : isAnalyzed ? (
                          <>
                            <Link className="btn-sm soft" to={triageUrlFor(c.package)}>
                              Show
                            </Link>{' '}
                          </>
                        ) : null}
                        {!busy && !isBuiltin(c.package) && (
                          <button
                            className="btn-sm soft"
                            disabled={!c.analyzable || anyRunning || batch !== null || viewingHistorical}
                            onClick={() => analyzeOne(c.package)}
                            title={
                              !c.analyzable
                                ? 'No spec associated with this package — upload one (project or the global Spec library) to enable deep analyze'
                                : anyRunning
                                  ? 'Another deep analysis is running — wait for it to finish'
                                  : c.scope === 'dev'
                                    ? 'Dev-only — resolves instantly'
                                    : 'Descend into this package and its runtime path'
                            }
                          >
                            {isAnalyzed || run?.status === 'error' ? 'Re-analyze' : 'Deep analyze'}
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      )}

      {analysisOpen && (
        <div className="analysis-overlay" role="dialog" aria-modal="true" aria-label="Deep analysis in progress">
          <div className="analysis-modal">
            <div className="am-head">
              <span className="am-brand">
                <img className="am-logo" src="/marabou-mark.png" alt="" aria-hidden="true" />
                <span className="eyebrow">Deep analysis</span>
              </span>
              <span className="row" style={{ gap: 10, alignItems: 'center' }}>
                {batch && (
                  <span className="am-count">
                    Package {Math.min(batch.done + 1, batch.total)} of {batch.total}
                  </span>
                )}
                {/* Per-package time (only meaningful in a batch); resets each package. */}
                {batch && (
                  <Elapsed
                    since={activeRun?.startedAt}
                    running={activeRun?.status === 'running' || activeRun?.status === 'queued'}
                  />
                )}
                {/* Total time for the whole run — spans every package in the batch. */}
                <span className="am-total" title="Total time for this deep-analysis run (all packages)">
                  <span className="am-total-label">Total</span>
                  <Elapsed since={sessionStart ?? undefined} running={analysisOpen} />
                </span>
                {activePkg && (
                  <button
                    className="btn-sm ghost cancel-btn"
                    onClick={() => cancelRun(activePkg)}
                    title="Stop this analysis (kills the whole worker — nothing left running)"
                  >
                    Cancel
                  </button>
                )}
              </span>
            </div>
            <div className="am-pkg">{activePkg ?? 'Preparing…'}</div>
            <div className={`am-track${batch ? '' : ' indeterminate'}`}>
              <div
                className="am-fill"
                style={batch ? { width: `${Math.round((batch.done / batch.total) * 100)}%` } : undefined}
              />
            </div>
            <ul className="am-phases">
              {(activeRun?.phases ?? []).map((label, i, arr) => (
                <li key={`${label}-${i}`} className={i === arr.length - 1 ? 'current' : 'done'}>
                  <span className="am-dot" />
                  {label}
                </li>
              ))}
              {!activeRun?.phases?.length && (
                <li className="current">
                  <span className="am-dot" />
                  Starting analysis…
                </li>
              )}
            </ul>
          </div>
        </div>
      )}
    </div>
  );
}

/** One PATCH per change, with the error shown beside the field — the save rule every scope setting shares. */
function useSave(project: Project, onSaved: (p: Project) => void) {
  const [saving, setSaving] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const save = async (call: () => Promise<Project>) => {
    setSaving(true);
    setErr(null);
    setSaved(false);
    try {
      onSaved(await call());
      setSaved(true);
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setSaving(false);
    }
  };
  return { saving, err, saved, save, projectId: project.id };
}

/** The frame of one scope setting: title, a one-line summary, the control, and the long explanation behind "Learn more". */
function ScopeCard({ title, summary, more, children }: { title: string; summary: ReactNode; more?: ReactNode; children: ReactNode }) {
  return (
    <div className="card scope-card">
      <h3 className="scope-title">{title}</h3>
      <p className="scope-summary muted small">{summary}</p>
      {children}
      {more && (
        <details className="scope-more">
          <summary>Learn more</summary>
          <div className="muted small">{more}</div>
        </details>
      )}
    </div>
  );
}

/**
 * The project's "Application scope" settings, as one section: the three lists
 * side by side and the single-value options grouped in one card. Every control
 * saves on its own, as before; nothing here changes what is sent.
 */
function ApplicationScope({ project, disabled, onSaved }: { project: Project; disabled: boolean; onSaved: (p: Project) => void }) {
  return (
    <section className="app-scope" aria-labelledby="app-scope-title">
      <div className="app-scope-head">
        <p className="eyebrow" id="app-scope-title" style={{ margin: 0 }}>Application scope</p>
        {disabled && <span className="muted small">Locked while an analysis is running.</span>}
      </div>
      <div className="app-scope-grid">
        <AppPackagesCard project={project} disabled={disabled} onSaved={onSaved} />
        <ServedDirsCard project={project} disabled={disabled} onSaved={onSaved} />
        <RuntimeScriptsCard project={project} disabled={disabled} onSaved={onSaved} />
        <ScopeOptionsCard project={project} disabled={disabled} onSaved={onSaved} />
      </div>
    </section>
  );
}

type ScopeCardProps = { project: Project; disabled: boolean; onSaved: (p: Project) => void };

/**
 * Directories a backend serves beyond the build output (a Go/Java/PHP server
 * that also serves `public/vendor`). The scan cannot see them from the
 * JavaScript project, so they are declared here; the load closure follows them.
 */
function ServedDirsCard({ project, disabled, onSaved }: ScopeCardProps) {
  const { saving, err, save } = useSave(project, onSaved);
  return (
    <ScopeCard
      title="Served directories"
      summary={<>Directories a backend serves <b>beyond the build output</b>.</>}
      more={
        <>
          A server in another language that also serves <code>public/vendor</code>. Their files are followed like
          copied files: a package they import, or name by a <code>node_modules/…</code> path, counts as loaded and
          is never reported not-reachable. Leave empty when the page is served only its build output.
        </>
      }
    >
      <ChipListEditor
        label="Served directories"
        values={project.servedDirs ?? []}
        onChange={(next) => save(() => setServedDirs(project.id, next))}
        placeholder="public/vendor"
        emptyText="None — only the build output is served."
        help="Project-relative; space or comma separated."
        disabled={disabled}
        saving={saving}
      />
      {err && <p className="error scope-error">{err}</p>}
    </ScopeCard>
  );
}

/** package.json scripts that run in production: their entry files are app-runtime entries. */
function RuntimeScriptsCard({ project, disabled, onSaved }: ScopeCardProps) {
  const { saving, err, save } = useSave(project, onSaved);
  return (
    <ScopeCard
      title="Runtime scripts"
      summary={<><code>package.json</code> scripts that run <b>in production</b>.</>}
      more={
        <>
          A custom server started with <code>npm run serve</code>. Their entry files are analysed as part of the
          app runtime. Every other script is reported separately, as an <b>npm-script context</b> on each finding,
          and never changes the app-runtime verdict. Leave empty when production runs only the app's own entry.
        </>
      }
    >
      <ChipListEditor
        label="Runtime scripts"
        values={project.runtimeScripts ?? []}
        onChange={(next) => save(() => setRuntimeScripts(project.id, next))}
        placeholder="serve"
        emptyText="None — production runs only the app's own entry."
        help="Script names; space or comma separated."
        disabled={disabled}
        saving={saving}
      />
      {err && <p className="error scope-error">{err}</p>}
    </ScopeCard>
  );
}

/**
 * Packages that ARE the application — a micro-frontend whose pages only wrap private
 * packages (`@acme/*`). The app module closure stops at the dependency boundary by
 * design, and it also feeds the taint pass, so for such an app the analysis sees only
 * the shell: no user-input sources, no sinks, every finding `unknown`. Naming those
 * packages here makes the closure descend into them.
 *
 * Deliberately NOT the same thing as the per-package analysis scope (which is
 * derived from the vulnerable package's dependency path).
 *
 * Saves on every add/remove, and commits on Enter, Add AND blur (in
 * `ChipListEditor`): a scope typed and left in the box used to reach no scan —
 * the run came back byte-identical to the one before it.
 */
function AppPackagesCard({ project, disabled, onSaved }: ScopeCardProps) {
  const { saving, err, saved, save } = useSave(project, onSaved);
  return (
    <ScopeCard
      title="App packages"
      summary={<>Private packages that are part of <b>this app</b>, not third-party dependencies.</>}
      more={
        <>
          <p style={{ margin: '0 0 6px' }}>
            A micro-frontend whose pages only wrap <code>@scope/*</code> packages. The analysis descends into them,
            so their code is analysed and <b>their user input becomes visible to the data-flow pass</b>. Without
            this, such an app is just a shell: no sources, no sinks, everything <code>unknown</code>. Leave empty
            for a normal app — it makes the analysis considerably slower.
          </p>
          <p style={{ margin: 0 }}>
            Use an exact name (<code>@acme/ui</code>) or a whole scope (<code>@acme/*</code>). A bare <code>*</code>{' '}
            is rejected — that would treat every dependency as your code.
          </p>
        </>
      }
    >
      <ChipListEditor
        label="App packages"
        values={project.appPackages ?? []}
        onChange={(next) => save(() => setAppPackages(project.id, next))}
        placeholder="@acme/*"
        emptyText="None — the app's own code only."
        help={<>An exact name or a whole scope (<code>@acme/*</code>); space or comma separated.</>}
        disabled={disabled}
        saving={saving}
      />
      {err && <p className="error scope-error">{err}</p>}
      {saved && !err && (
        <p className="muted small scope-saved" role="status">
          Saved. Takes effect on the <b>next</b> analysis — re-run the scan to apply it.
        </p>
      )}
    </ScopeCard>
  );
}

/** The single-value scope settings, grouped: deployment, host OS, npm-script analysis, the stored tier. */
function ScopeOptionsCard({ project, disabled, onSaved }: ScopeCardProps) {
  const { saving, err, save } = useSave(project, onSaved);
  const off = disabled || saving;
  return (
    <ScopeCard
      title="Analysis options"
      summary="Where the app runs, and two optional passes."
      more={
        <ul className="scope-more-list">
          <li>
            <b>Deployment.</b> Advisories that only affect self-hosted deployments read not-exposed only when this
            is set to managed. Never inferred.
          </li>
          <li>
            <b>Production host OS.</b> Used by the exposure checks of advisories that depend on the operating system.
          </li>
          <li>
            <b>Analyse npm scripts.</b> Off by default. When on, each npm script that loads a vulnerable package
            gets its own analysis pass (slower): reachable / data flow from argv, env, file reads and stdin.
          </li>
          <li>
            <b>Stored data as a source.</b> On by default. localStorage / sessionStorage reads count as a
            lower-trust source, consulted only for a vulnerable call no direct source reaches. Such a finding is
            review level: labelled, filterable, never confirmed. Applies to the next analysis.
          </li>
        </ul>
      }
    >
      <div className="scope-options">
        <label className="scope-option">
          <span>Deployment</span>
          <select
            value={project.deployment ?? 'self-hosted'}
            disabled={off}
            title="Advisories that only affect self-hosted deployments read not-exposed only when this is set to managed. Never inferred."
            onChange={(e) => save(() => setDeployment(project.id, { deployment: e.target.value === 'managed' ? 'managed' : null }))}
          >
            <option value="self-hosted">self-hosted (default)</option>
            <option value="managed">managed hosting</option>
          </select>
        </label>
        <label className="scope-option">
          <span>Production host OS</span>
          <select
            value={project.hostOs ?? ''}
            disabled={off}
            onChange={(e) => save(() => setDeployment(project.id, { hostOs: (e.target.value || null) as 'windows' | 'linux' | 'macos' | null }))}
          >
            <option value="">not declared</option>
            <option value="linux">Linux</option>
            <option value="windows">Windows</option>
            <option value="macos">macOS</option>
          </select>
        </label>
        <label className="scope-option check" title="Off by default. When on, each npm script that loads a vulnerable package gets its own analysis pass (slower): reachable / data flow from argv, env, file reads and stdin.">
          <input
            type="checkbox"
            checked={project.scriptAnalysis === 'analyze'}
            disabled={off}
            onChange={(e) => save(() => setDeployment(project.id, { scriptAnalysis: e.target.checked ? 'analyze' : null }))}
          />
          <span>Analyse npm scripts</span>
        </label>
        <label className="scope-option check" title="On by default. localStorage / sessionStorage reads count as a lower-trust source, consulted only for a vulnerable call no direct source reaches. Such a finding is review level: labelled, filterable, never confirmed. Applies to the next analysis.">
          <input
            type="checkbox"
            checked={project.storageSources !== false}
            disabled={off}
            onChange={(e) => save(() => setDeployment(project.id, { storageSources: e.target.checked }))}
          />
          <span>Stored data as a source (review level)</span>
        </label>
      </div>
      {err && <p className="error scope-error">{err}</p>}
    </ScopeCard>
  );
}
