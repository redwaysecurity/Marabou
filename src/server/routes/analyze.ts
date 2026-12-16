import { appendBuiltinFindings, runBuiltinChecks, type BuiltinCheckResult } from '../../reachability/builtin-checks.js';
import { createHash } from 'node:crypto';
import type { FastifyInstance, FastifyReply } from 'fastify';
import { runInventory } from '../../inventory/index.js';
import {
  collectInstalledVersions,
  detectEntryPoints,
  DEFAULT_APPROX_TIMEOUT_SEC,
  effectiveMaxIndirections,
  effectiveMaxScopePackages,
} from '../../reachability/index.js';
import { computeLoadClosure, type LoadClosure } from '../../reachability/analysis/load-closure.js';
import {
  analyzeScriptContexts,
  attachScriptContexts,
  detectScriptContexts,
  type ScriptAnalysis,
} from '../../reachability/scripts/contexts.js';
import { resolveAppModuleClosure } from '../../reachability/entrypoints/resolve.js';
import { resolvePlatform } from '../../reachability/platform.js';
import type { ReachabilityReport } from '../../reachability/index.js';
import { attachExposure, type NextFacts } from '../../reachability/analysis/next-exposure.js';
import { applyPhaseB, runScriptPhaseB } from '../../reachability/scripts/phase-b.js';
import type { VulnerableFunctionSpec } from '../../reachability/spec/schema.js';
import { captureCodeVersion } from '../code-version.js';
import {
  analysisScope,
  configNamedPackages,
  devOnlyReport,
  packageScope,
  resolveSpecsForPackage,
  staticLoadNotReachableReport,
} from '../candidates.js';
import {
  buildReverseDependencyEdges,
  type ReverseDepEdges,
} from '../../reachability/dep-graph.js';
import type { JobEvent } from '../job-queue.js';
import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { ACTOR, HOW, openScanLog } from '../../util/scan-log.js';
import { ensureScanLogDir } from '../scan-logs.js';
import type { ServerContext } from '../index.js';
import { requireProjectRoot, sendError } from './util.js';
import { MIN_APPROX_TIMEOUT_SEC } from './projects.js';

/** Write one SSE event frame (`event:` + `data:`) to the raw response. */
function writeSse(reply: FastifyReply, event: JobEvent): void {
  reply.raw.write(`event: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`);
}

/**
 * Resolve the points-to fixpoint bound for one analysis into the engine option.
 *
 * Precedence mirrors the approx budget: this request > the project's saved value >
 * the built-in default. Two things make it more than a `??` chain:
 *
 *  - **0 means UNBOUNDED**, and the engine spells that as the option being ABSENT
 *    (`maxIndirections === undefined` is what `runReachability` reads as "no
 *    bound"). So 0 is a legitimate stored value that must be translated away here
 *    rather than passed through — passing `0` would bound the fixpoint at zero
 *    rounds and return an empty graph.
 *  - Because 0 is meaningful, every test is `>= 0` / `!= null`, never truthiness.
 *    A `||` anywhere in this chain silently turns "unbounded" into "the default".
 *
 * Returns a spreadable object so the caller stays a single expression.
 */
export function maxIndirectionsOption(
  fromRequest: number | undefined,
  fromProject: number | null,
): { maxIndirections?: number } {
  const chosen = effectiveMaxIndirections(fromRequest, fromProject);
  return chosen === undefined ? {} : { maxIndirections: chosen };
}

/**
 * Resolve the per-MODULE approx watchdog for one analysis into the engine option.
 *
 * Same precedence as the two settings above — request > project > default — but
 * the DEFAULT is expressed differently, and the difference matters:
 *
 *  - Jelly's own default (120s) is what applies when the option is ABSENT, so
 *    "unset" is modelled by returning `{}` rather than by naming a number. Passing
 *    `DEFAULT_APPROX_MODULE_TIMEOUT_SEC` explicitly would work today and silently
 *    pin the value the day the fork changes it.
 *  - **0 must be PASSED**, not translated away — it is how the watchdog is turned
 *    OFF. This is the exact opposite of `maxIndirections`, where 0 means
 *    "unbounded" and is spelled by omitting the option. Two settings, both with a
 *    meaningful 0, mapping to opposite argv shapes: hence the `>= 0` tests and no
 *    truthiness anywhere in this chain.
 */
export function approxModuleTimeoutOption(
  fromRequest: number | undefined,
  fromProject: number | null,
): { maxScopePackages?: number; approxModuleTimeoutSec?: number } {
  const chosen =
    typeof fromRequest === 'number' && Number.isInteger(fromRequest) && fromRequest >= 0
      ? fromRequest
      : fromProject;
  return chosen == null ? {} : { approxModuleTimeoutSec: chosen };
}

/**
 * The app's static load closure is scope-INDEPENDENT — it depends only on the app
 * source + node_modules, not the package being analyzed — so compute it ONCE per
 * scan and reuse it across every package request of that scan. After the first
 * (few-second) walk, the per-package fast-path check is an O(1) Set lookup.
 * Best-effort: any failure resolves to `null` → the normal analysis runs.
 */
const loadClosureByScan = new Map<string, Promise<LoadClosure | null>>();
/** Keep only the most-recent N scans' closures resident (bounds memory over
 *  uptime — a scan's closure is only needed while its analyses run). */
const MAX_CACHED_CLOSURES = 8;
function getLoadClosure(
  scanId: string,
  projectPath: string,
  appPackages: string[],
  runtimeScripts: string[] = [],
  servedDirs: string[] = [],
): Promise<LoadClosure | null> {
  // Keyed by scan AND app scope: the closure descends into the project's own
  // packages, so a changed `appPackages` is a different closure — and so is a
  // changed `runtimeScripts` (their entries are app entries, exactly as in the fork).
  const key = `${scanId}|${appPackages.join(',')}|${runtimeScripts.join(',')}|${servedDirs.join(',')}`;
  let p = loadClosureByScan.get(key);
  if (!p) {
    p = (async () => {
      // The platform the fork will use, or detection throws on a web app (the
      // bare default is React Native) and the swallowed error silently sent every
      // web project to a full Jelly run — the 2026-12-02 audit found 18 of 22
      // static-proof findings decided by the fork instead of here.
      const platform = await resolvePlatform(projectPath);
      const detected = await detectEntryPoints(projectPath, { platform });
      // Runtime scripts are app entries on every path — omitting them here would let
      // this fast path prove "never loaded" for a package only the server script loads.
      const runtimeEntries = runtimeScripts.length
        ? (await detectScriptContexts(projectPath, { runtimeScripts })).runtimeEntries
        : [];
      const entryPoints = [...new Set([...detected, ...runtimeEntries])];
      const appFiles = await resolveAppModuleClosure(entryPoints, projectPath, appPackages);
      if (appFiles.length === 0) return null;
      return computeLoadClosure(appFiles, projectPath, { platform, hasRuntimeScripts: runtimeScripts.length > 0, ...(servedDirs.length ? { servedDirs } : {}) });
    })().catch(() => null);
    loadClosureByScan.set(key, p);
    // Evict the oldest entries (Map preserves insertion order).
    while (loadClosureByScan.size > MAX_CACHED_CLOSURES) {
      const oldest = loadClosureByScan.keys().next().value;
      if (oldest === undefined) break;
      loadClosureByScan.delete(oldest);
    }
  }
  return p;
}

/**
 * The built-in sink checks per scan (DOM-XSS, the RN sinks), for a package that
 * is decided WITHOUT a forked pass. They are spec-less and normally arrive with a
 * job's taint pass; a project whose packages are all dev-only or proven never
 * loaded would otherwise never get them — the CLI's `builtinChecksOnly`, on the
 * web. Computed once per scan over the app files (the in-house engine, no
 * Jelly), cached like the load closure. Best-effort: a failure attaches nothing.
 */
const builtinChecksByScan = new Map<string, Promise<BuiltinCheckResult | null>>();
/** Scans for which a forked pass has completed: its own taint pass already carried the built-in checks. */
const scansWithForkedPass = new Set<string>();
function getBuiltinChecks(
  scanId: string,
  projectPath: string,
  appPackages: string[],
  runtimeScripts: string[],
  opts: { networkSources: boolean; storageSources: boolean },
): Promise<BuiltinCheckResult | null> {
  const key = `${scanId}|${appPackages.join(',')}|${runtimeScripts.join(',')}|${opts.networkSources ? 'n' : ''}${opts.storageSources ? 's' : ''}`;
  let p = builtinChecksByScan.get(key);
  if (!p) {
    p = (async () => {
      const platform = await resolvePlatform(projectPath);
      const detected = await detectEntryPoints(projectPath, { platform });
      const runtimeEntries = runtimeScripts.length ? (await detectScriptContexts(projectPath, { runtimeScripts })).runtimeEntries : [];
      const appFiles = await resolveAppModuleClosure([...new Set([...detected, ...runtimeEntries])], projectPath, appPackages);
      if (appFiles.length === 0) return null;
      return runBuiltinChecks({ projectPath, appFiles, platform, networkSources: opts.networkSources, storageSources: opts.storageSources });
    })().catch(() => null);
    builtinChecksByScan.set(key, p);
    while (builtinChecksByScan.size > MAX_CACHED_CLOSURES) {
      const oldest = builtinChecksByScan.keys().next().value;
      if (oldest === undefined) break;
      builtinChecksByScan.delete(oldest);
    }
  }
  return p;
}

/**
 * npm-script contexts per scan (item 4, phase A): every package.json script's
 * own static load closure, probed for the project's effective specs. Cached like
 * the load closure — the scripts and the installed tree do not change within a
 * scan — and keyed by the runtime scripts (excluded from the contexts) and the
 * spec set (the probe). Best-effort: a failure attaches nothing.
 */
const scriptAnalysisByScan = new Map<string, Promise<ScriptAnalysis | null>>();
/**
 * The cache key of a scan's script analysis. The spec set is in it by CONTENT:
 * the analysis probes the scripts for these specs' names, and the library can
 * change while a scan's packages are still being analysed (a pattern edited, a
 * spec added and another removed, a project override, a specs sync) without
 * changing how many specs there are — the count alone handed the second request
 * an analysis probed for the first one's names.
 */
export function scriptAnalysisKey(scanKey: string, runtimeScripts: string[], specs: VulnerableFunctionSpec[]): string {
  const h = createHash('sha256');
  for (const one of specs.map((s) => JSON.stringify(s)).sort()) h.update(one).update('\0');
  return `${scanKey}|${runtimeScripts.join(',')}|${h.digest('hex')}`;
}
function getScriptAnalysis(
  scanKey: string,
  projectPath: string,
  runtimeScripts: string[],
  specs: VulnerableFunctionSpec[],
  installed: Set<string>,
): Promise<ScriptAnalysis | null> {
  const key = scriptAnalysisKey(scanKey, runtimeScripts, specs);
  let p = scriptAnalysisByScan.get(key);
  if (!p) {
    p = analyzeScriptContexts(projectPath, specs, { runtimeScripts, installed }).catch(() => null);
    scriptAnalysisByScan.set(key, p);
    while (scriptAnalysisByScan.size > MAX_CACHED_CLOSURES) {
      const oldest = scriptAnalysisByScan.keys().next().value;
      if (oldest === undefined) break;
      scriptAnalysisByScan.delete(oldest);
    }
  }
  return p;
}

/**
 * POST /api/analyze { projectId, package } → enqueue ONE isolated per-package
 * analysis (rejected 422 unless the package has a spec AND is in range), create
 * a persisted analysis row, reply { jobId, analysisId }. On completion the queue
 * hooks persist the findings + call graph via the repo.
 * GET /api/analyze/:jobId/events streams progress + the final report over SSE.
 */
export function registerAnalyzeRoutes(app: FastifyInstance, ctx: ServerContext): void {
  app.post<{ Body: { projectId?: string; package?: string; advisoryIds?: string[]; networkSources?: boolean; approxTimeoutSec?: number; maxScopePackages?: number; approxModuleTimeoutSec?: number; maxIndirections?: number; scanId?: string; taintScope?: string } }>('/api/analyze', async (req, reply) => {
    const root = await requireProjectRoot(ctx.repo, req.body?.projectId, reply);
    if (root === undefined) return;
    const projectId = req.body!.projectId!;
    const pkg = req.body?.package;
    if (typeof pkg !== 'string' || pkg.trim() === '') {
      return reply.code(400).send({ error: 'Request body must include a non-empty "package".' });
    }
    // Optional: run only the selected advisory's spec(s) instead of all applicable.
    const advisoryIds = Array.isArray(req.body?.advisoryIds)
      ? req.body!.advisoryIds!.filter((a): a is string => typeof a === 'string' && a.trim() !== '')
      : undefined;
    // Deep data flow: descend into the packages that contain the matched calls so
    // a dependency-INTERNAL sink can be confirmed (app-only taint structurally
    // cannot). Whitelisted, and an unrecognized value is REJECTED rather than
    // silently downgraded to app-only — a caller asking for depth must never get
    // a shallow answer labelled as a deep one. `full` is not offered (whole-tree).
    const taintScopeRaw = req.body?.taintScope;
    if (
      taintScopeRaw !== undefined &&
      taintScopeRaw !== 'auto' &&
      taintScopeRaw !== 'app-only' &&
      taintScopeRaw !== 'include-packages'
    ) {
      return reply.code(400).send({
        error: `"taintScope" must be "auto" (default), "app-only", or the deprecated alias "include-packages" (got ${JSON.stringify(taintScopeRaw)}).`,
      });
    }
    const taintScope = taintScopeRaw as 'auto' | 'app-only' | 'include-packages' | undefined;

    try {
      const [installedVersions, curated] = await Promise.all([
        collectInstalledVersions(root),
        ctx.repo.getEffectiveSpecs(projectId),
      ]);
      // Reachability needs the OSV context to synthesize package-level specs when
      // no curated spec exists — reuse the cached scan, or run one on demand.
      // Also resolve the scan session this analysis attaches to: the one the
      // client named (a scan run), else the latest, else the lazily-created one.
      const requestedScanId =
        typeof req.body?.scanId === 'string' && req.body.scanId.trim() !== ''
          ? req.body.scanId
          : undefined;
      let inventory: Awaited<ReturnType<typeof runInventory>> | undefined;
      let scanId = requestedScanId;
      if (requestedScanId) {
        inventory = (await ctx.repo.getScan(requestedScanId))?.inventory;
      }
      if (!inventory) {
        inventory = await ctx.repo.getLatestScan(projectId);
        if (inventory && !scanId) scanId = (await ctx.repo.getLatestScanMeta(projectId))?.id;
      }
      if (!inventory) {
        const codeVersion = await captureCodeVersion(root);
        inventory = await runInventory({
          projectPath: root,
          ...(ctx.osvClient ? { osvClient: ctx.osvClient } : {}),
        });
        scanId = await ctx.repo.saveScan(projectId, inventory, codeVersion);
      }
      // Deep analyze requires an associated (curated/uploaded) spec — there is no
      // synthesized package-level fallback. `advisoryIds` narrows to the picked spec(s).
      const { specs } = resolveSpecsForPackage(
        curated,
        pkg,
        installedVersions.get(pkg) ?? [],
        advisoryIds,
      );
      if (specs.length === 0) {
        return reply.code(422).send({
          error: advisoryIds
            ? `No applicable spec for "${pkg}" matches the selected advisory(ies).`
            : `No spec is associated with "${pkg}".`,
          hint: advisoryIds
            ? 'Pick a spec listed for this package, or clear the selection to run all applicable specs.'
            : 'Upload a spec for this package (its project specs or the global Spec library) to enable deep analyze.',
        });
      }

      const projectSettings = await ctx.repo.getProject(projectId);
      const runtimeScripts = projectSettings?.runtimeScripts ?? [];
      const servedDirs = projectSettings?.servedDirs ?? [];
      const installedNames = new Set(inventory.dependencies.map((d) => d.name));
      let exposureFacts: NextFacts | undefined;
      /**
       * A package decided statically gets no taint pass, so the report it produces
       * carries no built-in finding. Add them — unless a forked pass of this scan
       * already did (its deeper result stands), or another package's analysis of
       * the scan already holds one.
       */
      const withBuiltins = async <R extends ReachabilityReport>(report: R): Promise<R> => {
        try {
          if (!scanId || scansWithForkedPass.has(scanId)) return report;
          // Already brought by ANOTHER package's analysis of this scan (a forked pass
          // before a restart, or an earlier fast path): that one stands. A re-run of
          // THIS package replaces its own earlier result, so it carries them again.
          for (const row of (await ctx.repo.listVulnerabilities(projectId, { scanId })).filter((r) => r.advisoryId.startsWith('MARABOU-'))) {
            const owner = await ctx.repo.getFinding(row.findingId);
            const ownerPackage = owner ? (await ctx.repo.getAnalysisContexts(owner.analysisId))?.package : undefined;
            if (ownerPackage !== pkg) return report;
          }
          const result = await getBuiltinChecks(scanId, root, projectSettings?.appPackages ?? [], runtimeScripts, {
            networkSources: req.body?.networkSources !== false,
            storageSources: projectSettings?.storageSources !== false,
          });
          // A copy per report: the cached findings are shared by every package of the scan.
          if (result) appendBuiltinFindings(report, { ...result, findings: structuredClone(result.findings) });
        } catch {
          /* best-effort: the built-in checks never cost the analysis */
        }
        return report;
      };
      /** Attach the npm-script contexts to a report before it is persisted (additive only). */
      const withContexts = async <R extends ReachabilityReport>(report: R): Promise<R> => {
        try {
          const a = await getScriptAnalysis(scanId ?? `adhoc:${projectId}`, root, runtimeScripts, curated, installedNames);
          if (a) {
            attachScriptContexts(report, a, curated);
            // Phase B, opt-in per project: a forked pass per script that loads THIS
            // job's package. Outside the queue (it belongs to this job), and a pass
            // that dies is that context's unknown — never this analysis's failure.
            if (projectSettings?.scriptAnalysis === 'analyze') {
              const passes = await runScriptPhaseB(a, curated, { forkRunner: ctx.forkRunner, onlyPackages: new Set([pkg]), concurrency: 1 });
              applyPhaseB(report, passes, a.projectRoot);
            }
          }
        } catch {
          /* best-effort: contexts never cost the analysis */
        }
        // Framework exposure (Next.js): same rule — additive, on every path that
        // produces a finding, and never at the cost of the analysis.
        try {
          exposureFacts = await attachExposure(
            report,
            curated,
            root,
            {
              deployment: projectSettings?.deployment ?? 'self-hosted',
              ...(projectSettings?.hostOs ? { hostOs: projectSettings.hostOs } : {}),
              ...(runtimeScripts.length ? { runtimeScripts } : {}),
              ...(servedDirs.length ? { servedDirs } : {}),
            },
            exposureFacts,
          );
        } catch {
          /* best-effort */
        }
        return report;
      };

      /**
       * A log file for an analysis that short-circuits without forking a worker.
       *
       * Written DIRECTLY through the returned sink instead of installing it
       * process-wide: this is the server, serving concurrent requests, and a
       * global sink would rope every other request's `logger` output into this
       * analysis's log. The forked path has no such problem — the worker is its
       * own process and installs its sink there.
       *
       * These analyses answer in milliseconds with no Jelly run at all, which is
       * exactly the result a user is most likely to disbelieve; the log is where
       * the reasoning is written down.
       */
      const shortCircuitLog = async (
        reason: string,
        detail: Record<string, unknown>,
      ): Promise<string | undefined> => {
        try {
          const name = `${randomUUID()}.ndjson`;
          const sink = openScanLog(
            path.join(await ensureScanLogDir(), name),
            { package: pkg, project: projectId, role: 'server-short-circuit' },
            ACTOR.server,
          );
          sink.write({
            level: 'step',
            actor: ACTOR.server,
            how: HOW.inProcess,
            step: 'short-circuit',
            msg: reason,
            detail,
          });
          sink.close();
          return name;
        } catch {
          // A log that cannot be written must not cost the analysis.
          return undefined;
        }
      };

      // Dev-only dependencies never ship in the runtime bundle → definitively
      // not-reachable. Answer from Stage-1 scope, no Jelly run (fast + sound).
      // NOT when the app's load closure contains the package: a devDependency that a
      // declared runtime script — or the app itself — imports does run at runtime.
      // The closure is rooted at the app entries plus the runtime scripts' entries.
      const runtimeClosure = scanId ? await getLoadClosure(scanId, root, projectSettings?.appPackages ?? [], runtimeScripts, servedDirs) : null;
      const loadedAtRuntime = runtimeClosure?.loadedPackages.has(pkg) === true;
      if (!loadedAtRuntime && packageScope(inventory, pkg) === 'dev') {
        const logName = await shortCircuitLog(
          `"${pkg}" is a dev-only dependency — it never ships in the runtime bundle, so it ` +
            'is not-reachable by construction. No Jelly analysis was run.',
          { package: pkg, decidedBy: 'stage-1 dependency scope', jellyRuns: 0 },
        );
        const analysisId = await ctx.repo.createAnalysis(projectId, pkg, scanId, logName);
        await ctx.repo.completeAnalysis(analysisId, await withContexts(await withBuiltins(devOnlyReport(inventory, pkg, root))));
        return reply.code(200).send({ analysisId, done: true, package: pkg });
      }

      // Static load-closure fast-path: if the app provably cannot LOAD this
      // package (a bounded static import closure that omits it), it is sound
      // not-reachable WITHOUT the costly Jelly descent into its dependency path —
      // often heavy build tooling like @expo/cli (19 MB) that Metro never bundles.
      // This is the same proof runReachability applies internally (`staticLoadProof`),
      // hoisted up front so an unloadable package finishes in seconds instead of
      // minutes.
      if (scanId) {
        const closure = await getLoadClosure(scanId, root, projectSettings?.appPackages ?? [], runtimeScripts, servedDirs);
        if (closure?.bounded && !closure.loadedPackages.has(pkg)) {
          const logName = await shortCircuitLog(
            `The app's static load closure is BOUNDED and does not contain "${pkg}", so nothing ` +
              'the app can run is able to load it — not-reachable, proven without a call graph. ' +
              'No Jelly analysis was run.',
            {
              package: pkg,
              decidedBy: 'static load closure',
              closureBounded: true,
              loadedPackages: closure.loadedPackages.size,
              jellyRuns: 0,
            },
          );
          const analysisId = await ctx.repo.createAnalysis(projectId, pkg, scanId, logName);
          await ctx.repo.completeAnalysis(
            analysisId,
            await withContexts(await withBuiltins(staticLoadNotReachableReport(pkg, root, specs, installedVersions.get(pkg) ?? [], closure.boundedNote))),
          );
          return reply.code(200).send({ analysisId, done: true, package: pkg });
        }
      }

      // Deep analyze: descend into the package + its prod dependency path so the
      // runtime import chain app→…→pkg can be traced (scope bounded per package to
      // avoid OOM), with approximate interpretation (--approx) to resolve the
      // dynamic requires that pure-static analysis misses.
      // Scope = the package's prod path UNION its potential callers. The path alone
      // drops the real caller of a hoisted package (`pathInTree` keeps one path),
      // which cost a `reachable` verdict — see `dep-graph.ts`. Best-effort: without
      // the edges the scope degrades to the path, i.e. today's behaviour. One
      // node_modules walk per analyze request, negligible against the analysis.
      let reverseDeps: ReverseDepEdges | undefined;
      try {
        reverseDeps = await buildReverseDependencyEdges(root);
      } catch {
        reverseDeps = undefined;
      }
      // A micro-frontend's private packages ARE the app: without descending into them
      // the closure sees only the shell and taint finds no sources at all.
      const projectRow = await ctx.repo.getProject(projectId);
      const appPackages = projectRow?.appPackages ?? [];
      // The scope decision, the same three steps the CLI orchestrator takes: prod
      // path ∪ callers, callers the bounded load closure omits pruned (config-named
      // ones kept), the rest capped by request > project > default.
      const scope = analysisScope(inventory, reverseDeps, pkg, {
        loadClosure: scanId ? await getLoadClosure(scanId, root, appPackages, runtimeScripts, servedDirs) : null,
        configNamed: await configNamedPackages(root, inventory),
        ...(() => {
          const cap = effectiveMaxScopePackages(
            typeof req.body?.maxScopePackages === 'number' ? req.body.maxScopePackages : undefined,
            projectRow?.maxScopePackages ?? null,
          );
          return cap === undefined ? {} : { cap };
        })(),
      });
      const includePackages = scope.packages;
      // Named before the row exists (the id is generated by the insert), so the
      // worker can be told where to write before anything can fail.
      const logName = `${randomUUID()}.ndjson`;
      const logFile = path.join(await ensureScanLogDir(), logName);
      const analysisId = await ctx.repo.createAnalysis(projectId, pkg, scanId, logName);
      const jobId = ctx.queue.enqueue(
        {
          projectPath: root,
          package: pkg,
          includePackages,
          ...(scope.capped && scope.cap !== undefined
            ? { scopeCap: { cap: scope.cap, size: scope.packages.length, dropped: scope.dropped.length } }
            : {}),
          // The WORKER writes it, in its own process. That is what makes the log
          // survive a heap abort: nothing is buffered here waiting for a report
          // that will never arrive.
          logFile,
          appPackages,
          ...(runtimeScripts.length ? { runtimeScripts } : {}),
              ...(servedDirs.length ? { servedDirs } : {}),
          specs,
          approx: true,
          // Precedence: this request > the project's saved budget > the built-in
          // default. The per-request value stays so a one-off run can still go
          // bigger without changing the project.
          // The per-request value is held to the SAME rule as the saved one (PATCH
          // /api/projects/:id): at least MIN_APPROX_TIMEOUT_SEC, and a whole number of
          // seconds — Jelly parses --approx-timeout with a strict positive-integer
          // parser, so `7.5` reached the argv and failed the approx attempt.
          approxTimeoutSec:
            typeof req.body?.approxTimeoutSec === 'number' &&
            Number.isFinite(req.body.approxTimeoutSec) &&
            req.body.approxTimeoutSec >= MIN_APPROX_TIMEOUT_SEC
              ? Math.round(req.body.approxTimeoutSec)
              : (projectRow?.approxTimeoutSec ?? DEFAULT_APPROX_TIMEOUT_SEC),
          // Same precedence, and 0 is a MEANINGFUL value here (unbounded), so the
          // per-request test is `>= 0` rather than truthiness. Undefined reaches the
          // engine as "no bound", which is why 0 must be translated away below.
          ...maxIndirectionsOption(req.body?.maxIndirections, projectRow?.maxIndirections ?? null),
          // The per-MODULE watchdog: bounds one wedged file, which the phase budget
          // above cannot (it is only checked between files). Absent ⇒ Jelly's own
          // default; 0 ⇒ off, and unlike the bound above that 0 is PASSED THROUGH.
          ...approxModuleTimeoutOption(
            req.body?.approxModuleTimeoutSec,
            projectRow?.approxModuleTimeoutSec ?? null,
          ),
          taint: true,
          // One job is ONE package, so the value-flow export is paid once — and
          // the fixpoint stays out of the worker's heap, where hitting V8's cap
          // aborts the analysis and the UI can only report it as failed.
          dataflowTaint: true,
          // The web is the only surface that renders the enriched flow graph, so
          // it is the only one that pays for building it.
          flowGraph: true,
          ...(taintScope ? { taintScope } : {}),
          // Default ON, matching the CLI (whose flag is the negative
          // `--no-network-sources`): the CVEs fed by downloaded data — parsers,
          // tar, form-data — have exactly this shape, so defaulting off hid the
          // class this tool exists to find. `!== false`, not `=== true`, so a
          // caller must send `false` to opt OUT; omitting the field now means ON.
          networkSources: req.body?.networkSources !== false,
          // The stored tier (review level), ON unless the project opted out — the CLI's --no-storage-sources.
          ...(projectRow?.storageSources !== false ? { storageSources: true } : {}),
        },
        {
          onResult: async (report) => {
            // This job's own taint pass carried the built-in checks: fast paths of the scan stop adding them.
            if (scanId) scansWithForkedPass.add(scanId);
            return ctx.repo.completeAnalysis(analysisId, await withContexts(report));
          },
          onError: (message) => ctx.repo.failAnalysis(analysisId, message),
        },
      );
      return reply.code(202).send({ jobId, analysisId, package: pkg });
    } catch (err) {
      return sendError(reply, err);
    }
  });

  app.get<{ Params: { jobId: string } }>('/api/analyze/:jobId/events', (req, reply) => {
    const job = ctx.queue.get(req.params.jobId);
    if (!job) {
      void reply.code(404).send({ error: `Unknown job: ${req.params.jobId}` });
      return;
    }

    reply.raw.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      Connection: 'keep-alive',
    });
    reply.hijack();

    // Replay everything buffered so a late subscriber never misses events.
    for (const event of job.events) writeSse(reply, event);
    if (job.finished) {
      reply.raw.end();
      return;
    }

    const onEvent = (event: JobEvent): void => {
      writeSse(reply, event);
      if (event.type === 'done') {
        job.emitter.off('event', onEvent);
        reply.raw.end();
      }
    };
    job.emitter.on('event', onEvent);
    req.raw.on('close', () => job.emitter.off('event', onEvent));
  });

  // Cancel a running/queued deep analysis. Kills the whole worker tree (fork +
  // Jelly + approx) so nothing is left orphaned; the SSE stream then closes.
  app.post<{ Params: { jobId: string } }>('/api/analyze/:jobId/cancel', async (req, reply) => {
    const ok = ctx.queue.cancel(req.params.jobId);
    if (!ok) {
      return reply.code(404).send({ error: `Unknown or already-finished job: ${req.params.jobId}` });
    }
    return { cancelled: true };
  });
}
