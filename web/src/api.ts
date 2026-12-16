import type {
  AnalysisLog,
  ActivityItem,
  FindingDetail,
  FindingFlowGraph,
  InventoryReport,
  JobEvent,
  Overview,
  Project,
  ProjectSpecRow,
  ProjectWithCounts,
  Scan,
  ScanTrendPoint,
  WorkspaceTrendPoint,
  ScanDiff,
  SearchResult,
  SinkComment,
  SinkStatus,
  SinkTriage,
  VexStatus,
  VulnerabilityRow,
  VulnerableFunctionSpec,
  AnalysisContexts,
} from './types';

async function req<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  const text = await res.text();
  const data = text ? JSON.parse(text) : undefined;
  if (!res.ok) {
    const msg = data?.error ?? `Request failed (${res.status})`;
    throw new Error(data?.hint ? `${msg} — ${data.hint}` : msg);
  }
  return data as T;
}

function postJson<T>(url: string, body: unknown): Promise<T> {
  return req<T>(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

// --- projects ---
export const listProjects = () => req<ProjectWithCounts[]>('/api/projects');
/** The whole workspace's vulnerability history — every project's latest scan
 *  summed at each scan event, oldest first (the chart on the projects page). */
export const getWorkspaceTrend = () => req<WorkspaceTrendPoint[]>('/api/workspace/trend');
export const getProject = (id: string) => req<Project>(`/api/projects/${id}`);
export const createProject = (path: string, name?: string) =>
  postJson<Project>('/api/projects', { path, ...(name ? { name } : {}) });
export const deleteProject = (id: string) =>
  req<void>(`/api/projects/${id}`, { method: 'DELETE' });
export interface BulkDeleteResult {
  deleted: Array<{ id: string; name: string; analyses: number; findings: number }>;
  notFound: string[];
  cancelledJobs: number;
  logsDeleted: number;
}
/** Delete several projects in one action (all or none in the database). */
export const deleteProjects = (ids: string[]) => postJson<BulkDeleteResult>('/api/projects/delete', { ids });
/** Persist this project's approx budget; `null` restores the server default. */
export const setApproxTimeout = (id: string, approxTimeoutSec: number | null) =>
  req<Project>(`/api/projects/${id}`, {
    method: 'PATCH',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ approxTimeoutSec }),
  });

/**
 * Persist this project's per-module approx watchdog; `null` restores Jelly's
 * default (120s), `0` turns the watchdog off. Takes effect on the NEXT analysis.
 */
export const setApproxModuleTimeout = (id: string, approxModuleTimeoutSec: number | null) =>
  req<Project>(`/api/projects/${id}`, {
    method: 'PATCH',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ approxModuleTimeoutSec }),
  });

/**
 * Persist this project's points-to fixpoint bound; `null` restores the server
 * default, `0` means unbounded. Takes effect on the NEXT analysis.
 */
export const setMaxIndirections = (id: string, maxIndirections: number | null) =>
  req<Project>(`/api/projects/${id}`, {
    method: 'PATCH',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ maxIndirections }),
  });

export const setMaxScopePackages = (id: string, maxScopePackages: number | null) =>
  req<Project>(`/api/projects/${id}`, {
    method: 'PATCH',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ maxScopePackages }),
  });

/** Deployment kind / host OS for the exposure checks (null = default). Next analysis. */
export const setDeployment = (id: string, patch: { deployment?: 'self-hosted' | 'managed' | null; hostOs?: 'windows' | 'linux' | 'macos' | null; scriptAnalysis?: 'analyze' | null; storageSources?: boolean }) =>
  req<Project>(`/api/projects/${id}`, {
    method: 'PATCH',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(patch),
  });

/** Directories a backend serves beyond the build output: followed by the load closure. Next analysis. */
export const setServedDirs = (id: string, servedDirs: string[]) =>
  req<Project>(`/api/projects/${id}`, {
    method: 'PATCH',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ servedDirs }),
  });

/** package.json scripts that run in production: analysed as app runtime. Next analysis. */
export const setRuntimeScripts = (id: string, runtimeScripts: string[]) =>
  req<Project>(`/api/projects/${id}`, {
    method: 'PATCH',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ runtimeScripts }),
  });

/** Packages that ARE the app (a micro-frontend's private packages). Next analysis. */
export const setAppPackages = (id: string, appPackages: string[]) =>
  req<Project>(`/api/projects/${id}`, {
    method: 'PATCH',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ appPackages }),
  });

// --- overview (read-only) + scan (runs OSV) + scan history ---
/** Project overview; pass `scanId` for the historical "as of that scan" view. */
export const getOverview = (projectId: string, scanId?: string) =>
  req<Overview>(
    `/api/projects/${projectId}/overview${scanId ? `?scanId=${encodeURIComponent(scanId)}` : ''}`,
  );
/** Run a fresh dependency scan (OSV), persist it as a new scan session, and
 * return the report plus the new `scanId`. This is the explicit "Scan" action —
 * nothing scans automatically on page load. */
export const runScan = (projectId: string) =>
  postJson<InventoryReport & { scanId: string }>('/api/inventory', { projectId });
/** The project's scan history, newest first. */
export const listScans = (projectId: string) =>
  req<Scan[]>(`/api/projects/${projectId}/scans`);
/** The scan history with each scan's finding counts joined on, OLDEST first —
 *  the history chart on the project page. Separate from `listScans` because it
 *  reads every finding of the project: the scan selector must not pay for it. */
export const getScanTrend = (projectId: string) =>
  req<ScanTrendPoint[]>(`/api/projects/${projectId}/scan-trend`);
/** What deleting a scan would remove — asked BEFORE confirming, so the dialog can
 *  state the cost instead of the user approving an unstated blast radius. */
export const previewScanDeletion = (projectId: string, scanId: string) =>
  req<{ analyses: number; findings: number }>(
    `/api/projects/${projectId}/scans/${encodeURIComponent(scanId)}/deletion`,
  );
/** Delete one scan, with the analyses and findings recorded against it. Human
 *  triage survives — it is keyed on (project, package, advisory), not on a scan. */
export const deleteScan = (projectId: string, scanId: string) =>
  req<{ deleted: true; analyses: number; findings: number }>(
    `/api/projects/${projectId}/scans/${encodeURIComponent(scanId)}`,
    { method: 'DELETE' },
  );
/** Diff two scans: added / removed / changed vulnerabilities. */
export const getScanDiff = (projectId: string, base: string, head: string) =>
  req<ScanDiff>(
    `/api/projects/${projectId}/scan-diff?base=${encodeURIComponent(base)}&head=${encodeURIComponent(head)}`,
  );

// --- analysis ---
export type AnalyzeResponse =
  | { jobId: string; analysisId: string; package: string }
  | { analysisId: string; done: true; package: string };

export const enqueueAnalysis = (
  projectId: string,
  pkg: string,
  advisoryIds?: string[],
  networkSources?: boolean,
  scanId?: string,
  approxTimeoutSec?: number,
  /** Deep data flow: descend into the packages holding the matched calls, so a
   *  dependency-internal sink can be confirmed. Much heavier — opt-in per run. */
  taintScope?: 'auto' | 'app-only' | 'include-packages',
) =>
  postJson<AnalyzeResponse>('/api/analyze', {
    projectId,
    package: pkg,
    ...(advisoryIds && advisoryIds.length > 0 ? { advisoryIds } : {}),
    ...(networkSources === undefined ? {} : { networkSources }),
    ...(scanId ? { scanId } : {}),
    ...(typeof approxTimeoutSec === 'number' && approxTimeoutSec > 0 ? { approxTimeoutSec } : {}),
    ...(taintScope ? { taintScope } : {}),
  });

/** Cancel a running/queued deep analysis — kills the whole worker tree server-side. */
export const cancelAnalysis = (jobId: string) =>
  postJson<{ cancelled: true }>(`/api/analyze/${jobId}/cancel`, {});

// --- findings / triage ---
/** Vulnerabilities; pass `scanId` for the historical "as of that scan" view. */
export const listVulnerabilities = (projectId: string, scanId?: string) =>
  req<VulnerabilityRow[]>(
    `/api/projects/${projectId}/vulnerabilities${scanId ? `?scanId=${encodeURIComponent(scanId)}` : ''}`,
  );
export const getFinding = (id: string) => req<FindingDetail>(`/api/findings/${id}`);
export const setTriage = (triageId: string, vexStatus: VexStatus) =>
  req<void>(`/api/vulnerabilities/${triageId}/status`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ vexStatus }),
  });
export const addComment = (triageId: string, body: string) =>
  req<void>(`/api/vulnerabilities/${triageId}/comments`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ body }),
  });
export const getActivity = (triageId: string) =>
  req<ActivityItem[]>(`/api/vulnerabilities/${triageId}/activity`);

// --- per-sink triage + comment threads ---
export const getSinkTriage = (triageId: string) =>
  req<SinkTriage[]>(`/api/vulnerabilities/${triageId}/sinks`);
export const setSinkTriage = (triageId: string, sinkKey: string, status: SinkStatus) =>
  req<void>(`/api/vulnerabilities/${triageId}/sinks`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ sinkKey, status }),
  });
export const getSinkComments = (triageId: string) =>
  req<SinkComment[]>(`/api/vulnerabilities/${triageId}/sink-comments`);
export const addSinkComment = (triageId: string, sinkKey: string, body: string) =>
  req<SinkComment>(`/api/vulnerabilities/${triageId}/sink-comments`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ sinkKey, body }),
  });
export const deleteSinkComment = (triageId: string, commentId: string) =>
  req<void>(`/api/vulnerabilities/${triageId}/sink-comments/${commentId}`, { method: 'DELETE' });

// --- source ---
export interface TreeEntry {
  name: string;
  path: string;
  type: 'file' | 'dir';
}
export const fetchTree = (projectId: string, dir = '') =>
  req<{ dir: string; entries: TreeEntry[] }>(
    `/api/projects/${projectId}/tree?dir=${encodeURIComponent(dir)}`,
  );
/**
 * Read a source file. `beautify` de-minifies the WHOLE file server-side when it
 * is a minified bundle — the finding's own beautified snippet is only a keyhole
 * onto it, and the viewer needs the rest to be navigable.
 */
export const fetchFile = (projectId: string, path: string, beautify = false) =>
  req<{ path: string; language: string; content: string; beautified?: boolean }>(
    `/api/projects/${projectId}/file?path=${encodeURIComponent(path)}${beautify ? '&beautify=1' : ''}`,
  );
export const searchSource = (projectId: string, q: string) =>
  req<SearchResult>(`/api/projects/${projectId}/search?q=${encodeURIComponent(q)}`);

// --- per-project specs ---
export const listSpecs = (projectId: string) =>
  req<ProjectSpecRow[]>(`/api/projects/${projectId}/specs`);
export const generateSpecs = (projectId: string) =>
  postJson<{ generated: number }>(`/api/projects/${projectId}/specs/generate`, {});
export const uploadSpecs = (projectId: string, content: string) =>
  postJson<{ imported: number }>(`/api/projects/${projectId}/specs/upload`, { content });
export const updateSpec = (projectId: string, specId: string, spec: VulnerableFunctionSpec) =>
  req<void>(`/api/projects/${projectId}/specs/${specId}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ spec }),
  });
export const deleteSpec = (projectId: string, specId: string) =>
  req<void>(`/api/projects/${projectId}/specs/${specId}`, { method: 'DELETE' });
export const deleteAllSpecs = (projectId: string) =>
  req<{ deleted: number }>(`/api/projects/${projectId}/specs`, { method: 'DELETE' });

// --- global specs (the shared "internal repository", available to all projects) ---
export const listGlobalSpecs = () => req<ProjectSpecRow[]>('/api/specs');
export const uploadGlobalSpecs = (content: string) =>
  postJson<{ imported: number }>('/api/specs/upload', { content });
export const updateGlobalSpec = (specId: string, spec: VulnerableFunctionSpec) =>
  req<void>(`/api/specs/${specId}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ spec }),
  });
export const setGlobalSpecEnabled = (specId: string, enabled: boolean) =>
  req<void>(`/api/specs/${specId}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ enabled }),
  });
export const deleteGlobalSpec = (specId: string) =>
  req<void>(`/api/specs/${specId}`, { method: 'DELETE' });
export const deleteAllGlobalSpecs = () =>
  req<{ deleted: number }>('/api/specs', { method: 'DELETE' });

/** The enriched flow graph for a finding's analysis, plus its own highlight. */
export const getFindingFlow = (findingId: string) =>
  req<FindingFlowGraph>(`/api/findings/${findingId}/flow`);

/** The npm-script contexts an analysis saw, with per-context verdict counts. */
export const getAnalysisContexts = (analysisId: string) =>
  req<AnalysisContexts>(`/api/analyses/${analysisId}/contexts`);

/** The deduplicated debug log of one package analysis. */
export const getAnalysisLog = (analysisId: string) =>
  req<AnalysisLog>(`/api/analyses/${analysisId}/log`);

/**
 * The raw log, rendered as text. Fetched only when the reader switches to the
 * raw view — it is the whole file, and the point of the default view is that it
 * usually does not need to be.
 */
export const getAnalysisLogRaw = async (analysisId: string): Promise<string> => {
  const res = await fetch(`/api/analyses/${analysisId}/log?format=raw`);
  if (!res.ok) throw new Error(`Could not load the raw log (HTTP ${res.status}).`);
  return res.text();
};

export const analysisLogDownloadUrl = (analysisId: string) =>
  `/api/analyses/${analysisId}/log?format=raw`;

/** Subscribe to a job's SSE stream; returns a disposer. */
export function streamJob(jobId: string, onEvent: (e: JobEvent) => void): () => void {
  const es = new EventSource(`/api/analyze/${jobId}/events`);
  const names: JobEvent['type'][] = ['phase', 'progress', 'result', 'error', 'done'];
  for (const name of names) {
    es.addEventListener(name, (ev) => {
      const data = JSON.parse((ev as MessageEvent).data) as JobEvent;
      onEvent(data);
      if (data.type === 'done') es.close();
    });
  }
  es.onerror = () => es.close();
  return () => es.close();
}
