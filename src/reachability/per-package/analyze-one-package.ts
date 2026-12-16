/**
 * Child-process entry point for ONE isolated per-package reachability analysis.
 *
 * The parent (`fork-runner.ts`) forks this module and sends a `start` message
 * with the job params. We run `runReachability` scoped to the package's analysis
 * scope (`includePackages` = `analysisScopePackages(...)`: its prod dependency path
 * plus its caller closure — a reduced analysis, so a Jelly-derived `not-reachable`
 * collapses to `unknown`), stream progress back over IPC, then send the typed report
 * and exit — freeing ALL of Jelly's memory. The peak thus stays bounded by the
 * largest single dependency, never the whole tree.
 */
import { MarabouError } from '../../core/index.js';
import { runReachability } from '../index.js';
import type { ProjectFeature } from '../spec/schema.js';
import type { ProgressReporter } from '../../util/progress.js';
import { ACTOR, HOW, closeScanLog, installScanLog, openScanLog, scanLog } from '../../util/scan-log.js';
import type { ChildMessage, ParentMessage, StartMessage } from './protocol.js';

// Abort the in-flight analysis on a `cancel` message or SIGTERM. The signal is
// threaded into runReachability → runJelly → spawnJelly, which kills the whole
// detached Jelly process group (jelly + approx), so nothing is orphaned.
const abortController = new AbortController();

function send(msg: ChildMessage): void {
  process.send?.(msg);
}

/**
 * Send a TERMINAL message and wait for the IPC write to flush before returning.
 * `process.send` is asynchronous; calling `process.exit()` right after it drops
 * the payload if it hasn't been written yet. For a large report (a big app + its
 * call graph + taint paths) this races → the parent sees "exited without a
 * result". Awaiting the send callback guarantees the message reaches the kernel
 * pipe before we exit.
 */
function sendAndFlush(msg: ChildMessage): Promise<void> {
  return new Promise((resolve) => {
    if (!process.send) return resolve();
    process.send(msg, (_err: Error | null) => resolve());
  });
}

async function handleStart(params: StartMessage['params']): Promise<void> {
  // This worker's own log file. Opened before any analysis so a heap abort mid-run
  // still leaves everything up to that point on disk; the parent folds it in.
  if (params.logFile) {
    installScanLog(
      openScanLog(params.logFile, { package: params.package, role: 'worker' }, ACTOR.worker),
    );
  }
  const onProgress: ProgressReporter = {
    phase: (label) => send({ type: 'phase', label }),
    progress: (current, total) => send({ type: 'progress', current, total }),
  };

  try {
    const report = await runReachability({
      projectPath: params.projectPath,
      specs: params.specs,
      includePackages: params.includePackages,
      // Independent of the Jelly scope above: these packages ARE the app, so the app
      // closure descends into them and the taint pass can see their sources/sinks.
      appPackages: params.appPackages,
      ...(params.runtimeScripts?.length ? { runtimeScripts: params.runtimeScripts } : {}),
      ...(params.servedDirs?.length ? { servedDirs: params.servedDirs } : {}),
      ...(params.alignToLoadClosure === false ? { alignToLoadClosure: false } : {}),
      entryPoints: params.entryPoints,
      jellyBin: params.jellyBin,
      timeoutSec: params.timeoutSec,
      ...(params.platform ? { platform: params.platform } : {}),
      maxIndirections: params.maxIndirections,
      ...(params.scopeCap ? { scopeCap: params.scopeCap } : {}),
      contextLines: params.contextLines,
      approx: params.approx,
      approxTimeoutSec: params.approxTimeoutSec,
      approxModuleTimeoutSec: params.approxModuleTimeoutSec,
      taint: params.taint,
      ...(params.taintScope ? { taintScope: params.taintScope } : {}),
      ...(params.deferTaint ? { deferTaint: true } : {}),
      ...(params.dataflowTaint ? { dataflowTaint: true } : {}),
      ...(params.flowGraph ? { flowGraph: true } : {}),
      ...(params.skipCallGraph ? { skipCallGraph: true } : {}),
      networkSources: params.networkSources,
      ...(params.scriptSources ? { scriptSources: true } : {}),
      ...(params.navigationSinks ? { navigationSinks: true } : {}),
      ...(params.storageSources ? { storageSources: true } : {}),
      // Phase 1.2: reuse the orchestrator's once-per-scan app resolution instead
      // of re-walking the app graph here. The load-closure Set is rebuilt from the
      // IPC-friendly array.
      ...(params.precomputed
        ? {
            precomputed: {
              entryPoints: params.precomputed.entryPoints,
              analysisEntries: params.precomputed.analysisEntries,
              ...(params.precomputed.alignment ? { alignment: params.precomputed.alignment } : {}),
              platform: params.precomputed.platform,
              ...(params.precomputed.loadClosure
                ? {
                    loadClosure: {
                      bounded: params.precomputed.loadClosure.bounded,
                      loadedPackages: new Set(params.precomputed.loadClosure.loadedPackages),
                      ...(params.precomputed.loadClosure.dynamicLoadBlockers
                        ? { dynamicLoadBlockers: params.precomputed.loadClosure.dynamicLoadBlockers }
                        : {}),
                      ...(params.precomputed.loadClosure.boundedNote
                        ? { boundedNote: params.precomputed.loadClosure.boundedNote }
                        : {}),
                      ...(params.precomputed.loadClosure.bundleRuleOff
                        ? { bundleRuleOff: params.precomputed.loadClosure.bundleRuleOff }
                        : {}),
                      ...(params.precomputed.loadClosure.unresolved
                        ? { unresolved: params.precomputed.loadClosure.unresolved }
                        : {}),
                      ...(params.precomputed.loadClosure.unresolvedPackages
                        ? { unresolvedPackages: params.precomputed.loadClosure.unresolvedPackages }
                        : {}),
                      ...(params.precomputed.loadClosure.frameworkRuntime
                        ? {
                            frameworkRuntime: new Set(
                              params.precomputed.loadClosure.frameworkRuntime,
                            ),
                          }
                        : {}),
                      ...(params.precomputed.loadClosure.frameworkRuntimeWhy
                        ? { frameworkRuntimeWhy: params.precomputed.loadClosure.frameworkRuntimeWhy }
                        : {}),
                      ...(params.precomputed.loadClosure.apiUsage
                        ? { apiUsage: params.precomputed.loadClosure.apiUsage }
                        : {}),
                    },
                  }
                : {}),
              ...(params.precomputed.installedVersions
                ? { installedVersions: new Map(Object.entries(params.precomputed.installedVersions)) }
                : {}),
              ...(params.precomputed.projectFeatures
                ? {
                    projectFeatures: {
                      features: new Set(params.precomputed.projectFeatures.features as ProjectFeature[]),
                      scanned: params.precomputed.projectFeatures.scanned,
                    },
                  }
                : {}),
            },
          }
        : {}),
      signal: abortController.signal,
      onProgress,
    });
    if (scanLog.enabled()) closeScanLog();
    await sendAndFlush({ type: 'result', report });
    process.exit(0);
  } catch (err) {
    const msg: ChildMessage =
      err instanceof MarabouError
        ? { type: 'error', message: err.message, ...(err.hint ? { hint: err.hint } : {}) }
        : { type: 'error', message: (err as Error).message ?? String(err) };
    if (scanLog.enabled()) {
      scanLog.write({ level: 'error', actor: ACTOR.worker, how: HOW.fork, msg: msg.message });
      closeScanLog();
    }
    await sendAndFlush(msg);
    process.exit(1);
  }
}

process.on('message', (msg: ParentMessage) => {
  if (!msg) return;
  if (msg.type === 'start') void handleStart(msg.params);
  else if (msg.type === 'cancel') abortController.abort();
});
// Belt-and-suspenders: the parent may SIGTERM us directly on cancel.
process.on('SIGTERM', () => abortController.abort());
// The parent DIED without asking (the server was stopped, or killed outright).
// Node closes the IPC channel and fires `disconnect`, which is the only signal we
// get: no one will read our result, and our Jelly group — detached, in its own
// process group — would outlive us for hours. Abort, which reaps it, then leave.
// The unref'd timer is the floor: if the abort somehow does not unwind, we still
// exit rather than becoming the orphan we are trying to prevent.
process.on('disconnect', () => {
  abortController.abort();
  setTimeout(() => process.exit(1), 5_000).unref();
});
