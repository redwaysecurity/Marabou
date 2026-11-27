import type { FastifyInstance, FastifyReply } from 'fastify';
import { runInventory } from '../../inventory/index.js';
import {
  collectInstalledVersions,
  detectEntryPoints,
  DEFAULT_APPROX_TIMEOUT_SEC,
  DEFAULT_MAX_INDIRECTIONS,
} from '../../reachability/index.js';
import { computeLoadClosure, type LoadClosure } from '../../reachability/analysis/load-closure.js';
import { resolveAppModuleClosure } from '../../reachability/entrypoints/resolve.js';
import { captureCodeVersion } from '../code-version.js';
import {
  analysisScopePackages,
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
  const chosen =
    typeof fromRequest === 'number' && Number.isInteger(fromRequest) && fromRequest >= 0
      ? fromRequest
      : (fromProject ?? DEFAULT_MAX_INDIRECTIONS);
  return chosen === 0 ? {} : { maxIndirections: chosen };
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
): { approxModuleTimeoutSec?: number } {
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
function getLoadClosure(scanId: string, projectPath: string): Promise<LoadClosure | null> {
  let p = loadClosureByScan.get(scanId);
  if (!p) {
    p = (async () => {
      const entryPoints = await detectEntryPoints(projectPath);
      const appFiles = await resolveAppModuleClosure(entryPoints, projectPath);
      if (appFiles.length === 0) return null;
      return computeLoadClosure(appFiles, projectPath);
    })().catch(() => null);
    loadClosureByScan.set(scanId, p);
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
 * POST /api/analyze { projectId, package } → enqueue ONE isolated per-package
 * analysis (rejected 422 unless the package has a spec AND is in range), create
 * a persisted analysis row, reply { jobId, analysisId }. On completion the queue
 * hooks persist the findings + call graph via the repo.
 * GET /api/analyze/:jobId/events streams progress + the final report over SSE.
 */
export function registerAnalyzeRoutes(app: FastifyInstance, ctx: ServerContext): void {
  app.post<{ Body: { projectId?: string; package?: string; advisoryIds?: string[]; networkSources?: boolean; approxTimeoutSec?: number; approxModuleTimeoutSec?: number; maxIndirections?: number; scanId?: string; taintScope?: string } }>('/api/analyze', async (req, reply) => {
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
      if (packageScope(inventory, pkg) === 'dev') {
        const logName = await shortCircuitLog(
          `"${pkg}" is a dev-only dependency — it never ships in the runtime bundle, so it ` +
            'is not-reachable by construction. No Jelly analysis was run.',
          { package: pkg, decidedBy: 'stage-1 dependency scope', jellyRuns: 0 },
        );
        const analysisId = await ctx.repo.createAnalysis(projectId, pkg, scanId, logName);
        await ctx.repo.completeAnalysis(analysisId, devOnlyReport(inventory, pkg, root));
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
        const closure = await getLoadClosure(scanId, root);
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
            staticLoadNotReachableReport(pkg, root, specs, installedVersions.get(pkg) ?? []),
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
      const includePackages = analysisScopePackages(inventory, reverseDeps, pkg);
      // A micro-frontend's private packages ARE the app: without descending into them
      // the closure sees only the shell and taint finds no sources at all.
      const projectRow = await ctx.repo.getProject(projectId);
      const appPackages = projectRow?.appPackages ?? [];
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
          // The WORKER writes it, in its own process. That is what makes the log
          // survive a heap abort: nothing is buffered here waiting for a report
          // that will never arrive.
          logFile,
          appPackages,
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
        },
        {
          onResult: (report) => ctx.repo.completeAnalysis(analysisId, report),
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
