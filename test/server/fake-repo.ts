import { randomUUID } from 'node:crypto';
import { analysisContextRows } from '../../src/server/script-contexts.js';
import type { InventoryReport } from '../../src/core/index.js';
import type { ReachabilityReport } from '../../src/reachability/index.js';
import type { VulnerableFunctionSpec } from '../../src/reachability/index.js';
import type {
  ActivityItem,
  DeletedProject,
  DiffFinding,
  FindingDetail,
  FindingFlowGraph,
  Project,
  ProjectSpecRow,
  ProjectWithCounts,
  Repo,
  ScanDiff,
  ScanMeta,
  ScanTrendPoint,
  SpecSource,
  TriageEvent,
  VexStatus,
  VulnerabilityRow,
} from '../../src/server/repo.js';
import type { CodeVersion } from '../../src/server/code-version.js';
import { buildWorkspaceTrend, type WorkspaceTrendPoint } from '../../src/server/workspace-trend.js';
import { buildScanDiff, foldLastAnalysis, isConfirmedFinding, isStoredReviewFinding, mergeEffectiveSpecs } from '../../src/server/repo.js';
import {
  deriveVex,
  sinksOfTaint,
  type SinkComment,
  type SinkMark,
  type SinkStatus,
} from '../../src/server/sink-triage.js';

interface StoredFinding {
  id: string;
  analysisId: string;
  projectId: string;
  scanId: string | null;
  package: string;
  advisoryId: string;
  verdict: string;
  reason: string;
  aliases: string[];
  versionRange: string | null;
  vulnerableSymbol: string | null;
  targets: unknown;
  evidencePath: unknown;
  codeContext: unknown;
  taint: unknown;
  unknownReason: { cause: string; nextStep: string } | null;
  provedBy: FindingDetail['provedBy'];
  contexts: FindingDetail['contexts'];
  exposure: FindingDetail['exposure'];
  createdAt: number;
}

interface StoredScan {
  id: string;
  projectId: string;
  createdAt: number;
  inventory: InventoryReport;
  gitCommit: string | null;
  gitBranch: string | null;
  gitDirty: boolean | null;
  lockfileHash: string | null;
}

const scanMetaOf = (s: StoredScan): ScanMeta => ({
  id: s.id,
  createdAt: new Date(s.createdAt).toISOString(),
  lockfileType: s.inventory.lockfileType,
  dependencyCount: s.inventory.dependencyCount,
  vulnerableCount: s.inventory.vulnerableCount,
  gitCommit: s.gitCommit,
  gitBranch: s.gitBranch,
  gitDirty: s.gitDirty,
  lockfileHash: s.lockfileHash,
});

/** In-memory Repo for tests — no Postgres. Mirrors DrizzleRepo semantics. */
export class FakeRepo implements Repo {
  private projects = new Map<string, Project>();
  private scans: StoredScan[] = [];
  private analyses = new Map<string, { id: string; projectId: string; scanId: string | null; package: string; callGraph: unknown; flowGraph: unknown; jellyStats: unknown; taintMeta: unknown }>();
  private findings: StoredFinding[] = [];
  private triage = new Map<string, { id: string; projectId: string; package: string; advisoryId: string; vexStatus: VexStatus; note: string | null; updatedAt: number }>();
  private events = new Map<string, TriageEvent[]>();

  private triageKey(projectId: string, pkg: string, advisoryId: string): string {
    return `${projectId}|${pkg}|${advisoryId}`;
  }

  async upsertProject(name: string, rootPath: string): Promise<Project> {
    for (const p of this.projects.values()) {
      if (p.rootPath === rootPath) {
        const updated = { ...p, name };
        this.projects.set(p.id, updated);
        return updated;
      }
    }
    const project: Project = {
      id: randomUUID(),
      name,
      rootPath,
      appPackages: [],
      approxTimeoutSec: null,
      approxModuleTimeoutSec: null,
      maxIndirections: null,
      maxScopePackages: null,
      runtimeScripts: [],
      servedDirs: [],
      deployment: null,
      hostOs: null,
      scriptAnalysis: null,
      storageSources: true,
      createdAt: new Date().toISOString(),
    };
    this.projects.set(project.id, project);
    return project;
  }

  async getProject(id: string): Promise<Project | undefined> {
    return this.projects.get(id);
  }

  async setApproxTimeoutSec(projectId: string, seconds: number | null): Promise<void> {
    const p = this.projects.get(projectId);
    if (p) this.projects.set(projectId, { ...p, approxTimeoutSec: seconds });
  }

  async setApproxModuleTimeoutSec(projectId: string, seconds: number | null): Promise<void> {
    const p = this.projects.get(projectId);
    if (p) this.projects.set(projectId, { ...p, approxModuleTimeoutSec: seconds });
  }

  async setMaxIndirections(projectId: string, maxIndirections: number | null): Promise<void> {
    const p = this.projects.get(projectId);
    if (p) this.projects.set(projectId, { ...p, maxIndirections });
  }

  async setMaxScopePackages(projectId: string, maxScopePackages: number | null): Promise<void> {
    const p = this.projects.get(projectId);
    if (p) this.projects.set(projectId, { ...p, maxScopePackages });
  }

  async setDeployment(projectId: string, deployment: 'self-hosted' | 'managed' | null): Promise<void> {
    const p = this.projects.get(projectId);
    if (p) this.projects.set(projectId, { ...p, deployment });
  }

  async setStorageSources(projectId: string, on: boolean): Promise<void> {
    const p = this.projects.get(projectId);
    if (p) this.projects.set(projectId, { ...p, storageSources: on });
  }

  async setScriptAnalysis(projectId: string, mode: 'analyze' | null): Promise<void> {
    const p = this.projects.get(projectId);
    if (p) this.projects.set(projectId, { ...p, scriptAnalysis: mode });
  }

  async setHostOs(projectId: string, hostOs: 'windows' | 'linux' | 'macos' | null): Promise<void> {
    const p = this.projects.get(projectId);
    if (p) this.projects.set(projectId, { ...p, hostOs });
  }

  async setServedDirs(projectId: string, servedDirs: string[]): Promise<void> {
    const p = this.projects.get(projectId);
    if (p) this.projects.set(projectId, { ...p, servedDirs });
  }

  async setRuntimeScripts(projectId: string, runtimeScripts: string[]): Promise<void> {
    const p = this.projects.get(projectId);
    if (p) this.projects.set(projectId, { ...p, runtimeScripts });
  }

  async setAppPackages(projectId: string, appPackages: string[]): Promise<void> {
    const p = this.projects.get(projectId);
    if (p) this.projects.set(projectId, { ...p, appPackages });
  }

  async deleteProjects(ids: readonly string[]): Promise<DeletedProject[]> {
    const out: DeletedProject[] = [];
    for (const id of new Set(ids)) {
      const p = this.projects.get(id);
      if (!p) continue;
      const mine = [...this.analyses.values()].filter((a) => a.projectId === id);
      out.push({
        id,
        name: p.name,
        rootPath: p.rootPath,
        analyses: mine.length,
        findings: this.findings.filter((f) => f.projectId === id).length,
        logNames: mine.map((a) => (a as any).logPath).filter((n): n is string => Boolean(n)),
      });
      await this.deleteProject(id);
    }
    return out;
  }

  async deleteProject(id: string): Promise<void> {
    this.projects.delete(id);
    this.scans = this.scans.filter((s) => s.projectId !== id);
    this.projectSpecs.delete(id);
    this.findings = this.findings.filter((f) => f.projectId !== id);
    for (const [aid, a] of this.analyses) if (a.projectId === id) this.analyses.delete(aid);
    for (const [key, t] of this.triage) {
      if (t.projectId === id) {
        this.events.delete(t.id);
        this.triage.delete(key);
      }
    }
  }

  async listProjects(): Promise<ProjectWithCounts[]> {
    // Latest finding per (project, package, advisory) for the confirmed count.
    const latest = new Map<string, StoredFinding>();
    for (const f of [...this.findings].sort((a, b) => b.createdAt - a.createdAt)) {
      const key = `${f.projectId} ${f.package} ${f.advisoryId}`;
      if (!latest.has(key)) latest.set(key, f);
    }
    return [...this.projects.values()].map((p) => {
      const statusCounts: Record<VexStatus, number> = {
        under_investigation: 0,
        affected: 0,
        not_affected: 0,
        fixed: 0,
      };
      const verdictCounts = { exploitable: 0, reachable: 0, unknown: 0, notReachable: 0 };
      for (const t of this.triage.values()) {
        if (t.projectId !== p.id) continue;
        statusCounts[t.vexStatus]++;
        const f = latest.get(`${p.id} ${t.package} ${t.advisoryId}`);
        if (!f) continue;
        if (isConfirmedFinding(f.verdict, f.taint)) verdictCounts.exploitable++;
        else if (f.verdict === 'reachable' || f.verdict === 'used-in-app') verdictCounts.reachable++;
        else if (f.verdict === 'unknown') verdictCounts.unknown++;
        else if (f.verdict === 'not-reachable') verdictCounts.notReachable++;
      }
      const scanned = this.scans
        .filter((s) => s.projectId === p.id)
        .sort((a, b) => b.createdAt - a.createdAt)[0];
      return {
        ...p,
        statusCounts,
        confirmedCount: verdictCounts.exploitable,
        verdictCounts,
        lastScannedAt: scanned ? new Date(scanned.createdAt).toISOString() : null,
        lastAnalysis: foldLastAnalysis(
          [...this.analyses.values()]
            .filter((a) => a.projectId === p.id)
            .map((a) => ({ status: (a as any).status ?? 'running', newest: new Date((a as any).createdAt ?? 0).toISOString() })),
        ),
      };
    });
  }

  private scansOf(projectId: string): StoredScan[] {
    return this.scans.filter((s) => s.projectId === projectId).sort((a, b) => b.createdAt - a.createdAt);
  }

  async saveScan(
    projectId: string,
    inventory: InventoryReport,
    codeVersion?: CodeVersion,
  ): Promise<string> {
    const scan: StoredScan = {
      id: randomUUID(),
      projectId,
      createdAt: Date.now() + this.scans.length,
      inventory,
      gitCommit: codeVersion?.gitCommit ?? null,
      gitBranch: codeVersion?.gitBranch ?? null,
      gitDirty: codeVersion?.gitDirty ?? null,
      lockfileHash: codeVersion?.lockfileHash ?? null,
    };
    this.scans.push(scan);
    return scan.id;
  }

  async getLatestScan(projectId: string): Promise<InventoryReport | undefined> {
    return this.scansOf(projectId)[0]?.inventory;
  }

  async getLatestScanMeta(projectId: string): Promise<ScanMeta | undefined> {
    const s = this.scansOf(projectId)[0];
    return s ? scanMetaOf(s) : undefined;
  }

  async listScans(projectId: string): Promise<ScanMeta[]> {
    return this.scansOf(projectId).map(scanMetaOf);
  }

  async scanTrend(projectId: string): Promise<ScanTrendPoint[]> {
    // Newest-first, so the first finding seen per key is the latest — the same
    // rule `diffScans` uses below, and the one `DrizzleRepo.scanTrend` mirrors.
    const byCreatedDesc = [...this.findings].sort((a, b) => b.createdAt - a.createdAt);
    return this.scansOf(projectId)
      .slice()
      .reverse() // oldest first — plot order
      .map((s) => {
        const latest = new Map<string, StoredFinding>();
        for (const f of byCreatedDesc) {
          if (f.projectId !== projectId || f.scanId !== s.id) continue;
          const key = `${f.package} ${f.advisoryId}`;
          if (!latest.has(key)) latest.set(key, f);
        }
        let confirmedCount = 0;
        let reachableCount = 0;
        let unknownCount = 0;
        let notReachableCount = 0;
        for (const f of latest.values()) {
          if (isConfirmedFinding(f.verdict, f.taint)) confirmedCount++;
          if (f.verdict === 'reachable' || f.verdict === 'used-in-app') reachableCount++;
          else if (f.verdict === 'unknown') unknownCount++;
          else if (f.verdict === 'not-reachable') notReachableCount++;
        }
        return {
          ...scanMetaOf(s),
          analyzed: latest.size > 0,
          confirmedCount,
          reachableCount,
          unknownCount,
          notReachableCount,
        };
      });
  }

  async workspaceTrend(): Promise<WorkspaceTrendPoint[]> {
    const tagged = [];
    for (const p of this.projects.values()) {
      for (const point of await this.scanTrend(p.id)) tagged.push({ ...point, projectId: p.id, projectName: p.name });
    }
    return buildWorkspaceTrend(tagged);
  }

  async getScan(scanId: string): Promise<{ meta: ScanMeta; inventory: InventoryReport } | undefined> {
    const s = this.scans.find((x) => x.id === scanId);
    return s ? { meta: scanMetaOf(s), inventory: s.inventory } : undefined;
  }

  private deletionCounts(projectId: string, scanId: string): { analyses: number; findings: number } {
    return {
      analyses: [...this.analyses.values()].filter(
        (a) => a.projectId === projectId && a.scanId === scanId,
      ).length,
      findings: this.findings.filter((f) => f.projectId === projectId && f.scanId === scanId).length,
    };
  }

  async previewScanDeletion(
    projectId: string,
    scanId: string,
  ): Promise<{ analyses: number; findings: number } | undefined> {
    const s = this.scans.find((x) => x.id === scanId && x.projectId === projectId);
    return s ? this.deletionCounts(projectId, scanId) : undefined;
  }

  async deleteScan(
    projectId: string,
    scanId: string,
  ): Promise<{ analyses: number; findings: number; logNames: string[] } | undefined> {
    const s = this.scans.find((x) => x.id === scanId && x.projectId === projectId);
    if (!s) return undefined;
    const removed = this.deletionCounts(projectId, scanId);
    this.findings = this.findings.filter((f) => !(f.projectId === projectId && f.scanId === scanId));
    const logNames: string[] = [];
    for (const [id, a] of this.analyses) {
      if (a.projectId === projectId && a.scanId === scanId) {
        if (a.logPath) logNames.push(a.logPath as string);
        this.analyses.delete(id);
      }
    }
    this.scans = this.scans.filter((x) => x.id !== scanId);
    return { ...removed, logNames };
  }

  async getAnalysisContexts(analysisId: string) {
    const a = this.analyses.get(analysisId) as { projectId: string; package: string; contexts?: unknown } | undefined;
    if (!a) return undefined;
    return {
      analysisId,
      projectId: a.projectId,
      package: a.package,
      contexts: analysisContextRows(a.contexts, this.findings.filter((f) => f.analysisId === analysisId).map((f) => f.contexts)),
    };
  }

  async getAnalysisLogRef(analysisId: string) {
    const a = this.analyses.get(analysisId);
    if (!a) return undefined;
    return {
      analysisId,
      projectId: a.projectId as string,
      package: a.package as string,
      status: (a.status as string) ?? 'done',
      logPath: (a.logPath as string | null) ?? null,
    };
  }

  async diffScans(
    projectId: string,
    baseScanId: string,
    headScanId: string,
  ): Promise<ScanDiff | undefined> {
    const baseScan = this.scans.find((s) => s.id === baseScanId);
    const headScan = this.scans.find((s) => s.id === headScanId);
    if (!baseScan || !headScan) return undefined;
    const latestFor = (scanId: string): Map<string, DiffFinding> => {
      const m = new Map<string, DiffFinding>();
      for (const f of this.findings
        .filter((x) => x.projectId === projectId && x.scanId === scanId)
        .sort((a, b) => b.createdAt - a.createdAt)) {
        const key = `${f.package} ${f.advisoryId}`;
        if (!m.has(key)) m.set(key, f);
      }
      return m;
    };
    return buildScanDiff(
      scanMetaOf(baseScan),
      scanMetaOf(headScan),
      latestFor(baseScanId),
      latestFor(headScanId),
    );
  }

  async createAnalysis(
    projectId: string,
    pkg: string,
    scanId?: string,
    logPath?: string,
  ): Promise<string> {
    const id = randomUUID();
    this.analyses.set(id, {
      id,
      projectId,
      scanId: scanId ?? this.scansOf(projectId)[0]?.id ?? null,
      package: pkg,
      status: 'running',
      createdAt: Date.now(),
      logPath: logPath ?? null,
      callGraph: null,
      flowGraph: null,
      jellyStats: null,
      taintMeta: null,
    });
    return id;
  }

  async completeAnalysis(analysisId: string, report: ReachabilityReport): Promise<void> {
    const a = this.analyses.get(analysisId);
    if (!a) return;
    (a as any).status = 'done';
    a.callGraph = (report as { callGraph?: unknown }).callGraph ?? null;
    a.flowGraph = (report as { flowGraph?: unknown }).flowGraph ?? null;
    a.jellyStats = report.jelly;
    a.taintMeta = (report as { taint?: unknown }).taint ?? null;
    (a as { contexts?: unknown }).contexts = (report as { contexts?: unknown }).contexts ?? null;
    for (const f of report.findings) {
      this.findings.push({
        id: randomUUID(),
        analysisId,
        projectId: a.projectId,
        scanId: a.scanId,
        package: f.package,
        advisoryId: f.advisoryId,
        verdict: f.verdict,
        reason: f.reason,
        aliases: f.aliases,
        versionRange: f.versionRange ?? null,
        vulnerableSymbol: f.vulnerableSymbol ?? null,
        targets: f.targets ?? null,
        evidencePath: f.evidencePath ?? null,
        codeContext: f.codeContext ?? null,
        taint: (f as { taint?: unknown }).taint ?? null,
        unknownReason:
          (f as { unknownReason?: { cause: string; nextStep: string } }).unknownReason ?? null,
        provedBy: ((f as { provedBy?: string }).provedBy as FindingDetail['provedBy']) ?? null,
        contexts: ((f as { contexts?: unknown }).contexts as FindingDetail['contexts']) ?? null,
        exposure: ((f as { exposure?: unknown }).exposure as FindingDetail['exposure']) ?? null,
        createdAt: Date.now() + this.findings.length,
      });
      const key = this.triageKey(a.projectId, f.package, f.advisoryId);
      if (!this.triage.has(key)) {
        this.triage.set(key, {
          id: randomUUID(),
          projectId: a.projectId,
          package: f.package,
          advisoryId: f.advisoryId,
          vexStatus: 'under_investigation',
          note: null,
          updatedAt: Date.now(),
        });
      }
    }
  }

  async failAnalysis(analysisId?: string): Promise<void> {
    const a = analysisId ? this.analyses.get(analysisId) : undefined;
    if (a) (a as any).status = 'error';
  }

  async listVulnerabilities(
    projectId: string,
    opts?: { scanId?: string },
  ): Promise<VulnerabilityRow[]> {
    const projectFindings = this.findings.filter((f) => f.projectId === projectId);
    // First/last seen across the whole project history (independent of scanId).
    const span = new Map<string, { first: number; last: number }>();
    for (const f of projectFindings) {
      const key = `${f.package} ${f.advisoryId}`;
      const s = span.get(key);
      if (!s) span.set(key, { first: f.createdAt, last: f.createdAt });
      else {
        s.first = Math.min(s.first, f.createdAt);
        s.last = Math.max(s.last, f.createdAt);
      }
    }
    // Latest finding per (package, advisory), scoped to a scan when requested.
    const scoped = opts?.scanId
      ? projectFindings.filter((f) => f.scanId === opts.scanId)
      : projectFindings;
    const latest = new Map<string, StoredFinding>();
    for (const f of [...scoped].sort((a, b) => b.createdAt - a.createdAt)) {
      const key = `${f.package} ${f.advisoryId}`;
      if (!latest.has(key)) latest.set(key, f);
    }
    const out: VulnerabilityRow[] = [];
    for (const t of this.triage.values()) {
      if (t.projectId !== projectId) continue;
      const key = `${t.package} ${t.advisoryId}`;
      const f = latest.get(key);
      if (!f) continue;
      const analyzedAt = new Date(f.createdAt).toISOString();
      const s = span.get(key);
      out.push({
        triageId: t.id,
        findingId: f.id,
        package: t.package,
        advisoryId: t.advisoryId,
        aliases: f.aliases,
        verdict: f.verdict,
        reason: f.reason,
        vexStatus: t.vexStatus,
        versionRange: f.versionRange,
        vulnerableSymbol: f.vulnerableSymbol,
        updatedAt: new Date(t.updatedAt).toISOString(),
        analyzedAt,
        firstSeenAt: s ? new Date(s.first).toISOString() : analyzedAt,
        lastSeenAt: s ? new Date(s.last).toISOString() : analyzedAt,
        taintStatus:
          (f.taint as { status?: 'reaches' | 'no-path' | 'unknown' } | null)?.status ?? null,
        confirmed: isConfirmedFinding(f.verdict, f.taint),
        review: isStoredReviewFinding(f.verdict, f.taint),
        reviewSinks: ((f.taint as { reviewSinks?: unknown[] } | null)?.reviewSinks ?? []).length,
        unknownCause: (f.unknownReason?.cause as VulnerabilityRow['unknownCause']) ?? null,
        scriptExposure: (f.contexts ?? []).filter((c) => c.verdict !== 'not-reachable').map((c) => c.context),
        exposure: f.exposure?.outcome ?? null,
      } as VulnerabilityRow);
    }
    out.sort((a, b) => b.analyzedAt.localeCompare(a.analyzedAt));
    return out;
  }

  async getFindingFlowGraph(findingId: string): Promise<FindingFlowGraph | undefined> {
    const f = this.findings.find((x) => x.id === findingId);
    if (!f) return undefined;
    const a = this.analyses.get(f.analysisId);
    return {
      graph: (a?.flowGraph as FindingFlowGraph['graph']) ?? null,
      highlight: { nodeIds: (f.evidenceNodeIds ?? []).map((i: number) => `c:${i}`) },
    };
  }

  async getFinding(findingId: string): Promise<FindingDetail | undefined> {
    const f = this.findings.find((x) => x.id === findingId);
    if (!f) return undefined;
    const a = this.analyses.get(f.analysisId);
    return {
      id: f.id,
      analysisId: f.analysisId,
      projectId: f.projectId,
      package: f.package,
      advisoryId: f.advisoryId,
      verdict: f.verdict,
      reason: f.reason,
      aliases: f.aliases,
      versionRange: f.versionRange,
      vulnerableSymbol: f.vulnerableSymbol,
      description: null,
      apiPatterns: null,
      targets: f.targets,
      evidencePath: f.evidencePath,
      codeContext: f.codeContext,
      evidenceNodeIds: null,
      taint: f.taint,
      unknownReason: (f.unknownReason as FindingDetail['unknownReason']) ?? null,
      provedBy: f.provedBy ?? null,
      contexts: f.contexts ?? null,
      exposure: f.exposure ?? null,
      callGraph: a?.callGraph ?? null,
      jellyStats: a?.jellyStats ?? null,
      taintMeta: a?.taintMeta ?? null,
    };
  }

  async setTriage(triageId: string, vexStatus: VexStatus, note: string | null): Promise<void> {
    for (const t of this.triage.values()) {
      if (t.id === triageId) {
        t.vexStatus = vexStatus;
        t.note = note;
        t.updatedAt = Date.now();
        const list = this.events.get(triageId) ?? [];
        list.unshift({ vexStatus, note, createdAt: new Date().toISOString() });
        this.events.set(triageId, list);
        return;
      }
    }
  }

  async getTriageHistory(triageId: string): Promise<TriageEvent[]> {
    return this.events.get(triageId) ?? [];
  }

  private comments = new Map<string, ActivityItem[]>();

  async addComment(triageId: string, body: string): Promise<void> {
    const list = this.comments.get(triageId) ?? [];
    list.unshift({ kind: 'comment', body, createdAt: new Date().toISOString() });
    this.comments.set(triageId, list);
  }

  async getActivity(triageId: string): Promise<ActivityItem[]> {
    const events = (this.events.get(triageId) ?? []).map((e) => ({
      kind: 'status' as const,
      vexStatus: e.vexStatus,
      body: e.note,
      createdAt: e.createdAt,
    }));
    const comments = this.comments.get(triageId) ?? [];
    return [...events, ...comments].sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  private sinkMarks = new Map<string, Map<string, SinkStatus>>();
  private sinkCommentsList: (SinkComment & { triageId: string })[] = [];

  async getSinkTriage(triageId: string): Promise<SinkMark[]> {
    const m = this.sinkMarks.get(triageId);
    if (!m) return [];
    return [...m].map(([sinkKey, status]) => ({ sinkKey, status }));
  }

  async setSinkTriage(triageId: string, sinkKey: string, status: SinkStatus): Promise<void> {
    const m = this.sinkMarks.get(triageId) ?? new Map();
    m.set(sinkKey, status);
    this.sinkMarks.set(triageId, m);
    // Recompute the advisory VEX from the marks (only when the finding has sinks).
    const t = [...this.triage.values()].find((x) => x.id === triageId);
    if (!t) return;
    const latest = [...this.findings]
      .filter((f) => f.projectId === t.projectId && f.package === t.package && f.advisoryId === t.advisoryId)
      .sort((a, b) => b.createdAt - a.createdAt)[0];
    const sinks = sinksOfTaint(latest?.taint);
    if (sinks.length === 0) return;
    const vex = deriveVex(sinks, new Map(m));
    if (vex !== t.vexStatus) await this.setTriage(triageId, vex, `derived: ${sinkKey} → ${status}`);
  }

  async getSinkComments(triageId: string): Promise<SinkComment[]> {
    return this.sinkCommentsList
      .filter((c) => c.triageId === triageId)
      .map(({ id, sinkKey, body, createdAt }) => ({ id, sinkKey, body, createdAt }))
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  async addSinkComment(triageId: string, sinkKey: string, body: string): Promise<SinkComment> {
    const c = { id: randomUUID(), sinkKey, body, createdAt: new Date(Date.now() + this.sinkCommentsList.length).toISOString() };
    this.sinkCommentsList.push({ ...c, triageId });
    return c;
  }

  async deleteSinkComment(commentId: string): Promise<void> {
    this.sinkCommentsList = this.sinkCommentsList.filter((c) => c.id !== commentId);
  }

  private projectSpecs = new Map<string, ProjectSpecRow[]>();

  async listSpecs(projectId: string): Promise<ProjectSpecRow[]> {
    return this.projectSpecs.get(projectId) ?? [];
  }

  async getProjectSpecs(projectId: string): Promise<VulnerableFunctionSpec[]> {
    return (this.projectSpecs.get(projectId) ?? []).map((r) => r.spec);
  }

  async upsertSpecs(projectId: string, specs: VulnerableFunctionSpec[], source: SpecSource): Promise<number> {
    const list = this.projectSpecs.get(projectId) ?? [];
    for (const spec of specs) {
      const existing = list.find((r) => r.advisoryId === spec.advisoryId && r.package === spec.package);
      if (existing) Object.assign(existing, { spec, source, updatedAt: new Date().toISOString() });
      else
        list.push({
          id: randomUUID(),
          advisoryId: spec.advisoryId,
          package: spec.package,
          source,
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
          spec,
        });
    }
    this.projectSpecs.set(projectId, list);
    return specs.length;
  }

  async updateSpec(projectId: string, specId: string, spec: VulnerableFunctionSpec): Promise<void> {
    const r = (this.projectSpecs.get(projectId) ?? []).find((x) => x.id === specId);
    if (r) Object.assign(r, { spec, advisoryId: spec.advisoryId, package: spec.package, source: 'edited', updatedAt: new Date().toISOString() });
  }

  async deleteSpec(projectId: string, specId: string): Promise<void> {
    this.projectSpecs.set(projectId, (this.projectSpecs.get(projectId) ?? []).filter((x) => x.id !== specId));
  }

  async deleteAllSpecs(projectId: string): Promise<number> {
    const n = (this.projectSpecs.get(projectId) ?? []).length;
    this.projectSpecs.set(projectId, []);
    return n;
  }

  private globalSpecsList: ProjectSpecRow[] = [];

  async listGlobalSpecs(): Promise<ProjectSpecRow[]> {
    return this.globalSpecsList;
  }

  async getGlobalSpecs(): Promise<VulnerableFunctionSpec[]> {
    return this.globalSpecsList.filter((r) => r.enabled !== false).map((r) => r.spec);
  }

  async upsertGlobalSpecs(specs: VulnerableFunctionSpec[], source: SpecSource): Promise<number> {
    for (const spec of specs) {
      const existing = this.globalSpecsList.find(
        (r) => r.advisoryId === spec.advisoryId && r.package === spec.package,
      );
      if (existing) Object.assign(existing, { spec, source, updatedAt: new Date().toISOString() });
      else
        this.globalSpecsList.push({
          id: randomUUID(),
          advisoryId: spec.advisoryId,
          package: spec.package,
          source,
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
          spec,
          enabled: true,
        });
    }
    return specs.length;
  }

  async updateGlobalSpec(specId: string, spec: VulnerableFunctionSpec): Promise<void> {
    const r = this.globalSpecsList.find((x) => x.id === specId);
    if (r) Object.assign(r, { spec, advisoryId: spec.advisoryId, package: spec.package, source: 'edited', updatedAt: new Date().toISOString() });
  }

  async setGlobalSpecEnabled(specId: string, enabled: boolean): Promise<boolean> {
    const r = this.globalSpecsList.find((x) => x.id === specId);
    if (!r) return false;
    r.enabled = enabled;
    return true;
  }

  async deleteGlobalSpec(specId: string): Promise<void> {
    this.globalSpecsList = this.globalSpecsList.filter((x) => x.id !== specId);
  }

  async deleteAllGlobalSpecs(): Promise<number> {
    const n = this.globalSpecsList.length;
    this.globalSpecsList = [];
    return n;
  }

  async getEffectiveSpecs(projectId: string): Promise<VulnerableFunctionSpec[]> {
    return mergeEffectiveSpecs(await this.getGlobalSpecs(), await this.getProjectSpecs(projectId));
  }
}
