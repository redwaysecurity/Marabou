import { appendBuiltinFindings, runBuiltinChecks } from '../builtin-checks.js';
import os from 'node:os';
import path from 'node:path';
import { promises as fs, rmSync } from 'node:fs';
import { MarabouError } from '../../core/index.js';
import { runInventory } from '../../inventory/index.js';
import { logger } from '../../util/logger.js';
import { canonicalPath } from '../../util/paths.js';
import { reportPathsInText } from '../../util/report-paths.js';
import { concurrencySource, resolveConcurrency } from '../../util/concurrency.js';
import { phaseTimer } from '../../util/phase-timer.js';
import { loggedProgress, noopProgress, type ProgressReporter } from '../../util/progress.js';
import { ACTOR, HOW, beginStep, scanLog } from '../../util/scan-log.js';
import { mergeScanLogFile } from '../../util/scan-log-read.js';
import {
  applyTaintPass,
  collectInstalledVersions,
  detectEntryPoints,
  EntryPointError,
  ensureNodeModules,
  isApplicable,
  loadSpecsFromPath,
  type ReachabilityReport,
  type VulnerableFunctionSpec,
  withRuntimeScriptEntries,
} from '../index.js';
import { runJelly } from '../jelly/adapter.js';
import { confirmedCount, isConfirmed } from '../confirmed.js';
import type { TaintAdvisoryInput } from '../taint/index.js';
import { isDeepTaintScope } from '../taint/types.js';
import { computeLoadClosure, type LoadClosure } from '../analysis/load-closure.js';
import { apiProbeFor } from '../analysis/api-absence.js';
import { detectProjectFeatures, type ProjectFeatures } from '../analysis/project-features.js';
import { resolveAppModuleClosure } from '../entrypoints/resolve.js';
import { withWorkerEntries } from '../entrypoints/workers.js';
import { resolvePlatform, type Platform } from '../platform.js';
import { forkRunner as defaultForkRunner, type ForkRunner } from './fork-runner.js';
import { mergeReachabilityReports } from './merge.js';
import type { PackageAnalysisParams } from './protocol.js';
import {
  analysisScopePackages,
  devOnlyReportFromSpecs,
  packageScopeByName,
  staticLoadNotReachableReport,
  resolveSpecsForPackage,
  analysisScope,
  configNamedPackages,
} from './scope.js';
import { noEntryPointsReport } from '../analysis/no-entry-report.js';
import { buildReverseDependencyEdges, type ReverseDepEdges } from '../dep-graph.js';

export interface PerPackageOptions {
  projectPath: string;
  /** Specs FILE or DIRECTORY (mutually optional with `specs`). */
  specsPath?: string;
  /** Pre-parsed specs (bypasses `specsPath`; used by tests). */
  specs?: VulnerableFunctionSpec[];
  /** Select which packages to analyze by name (--package-specs). */
  packages?: string[];
  platform?: Platform;
  entryPoints?: string[];
  jellyBin?: string;
  timeoutSec?: number;
  maxIndirections?: number;
  /** Cap on each package's analysis scope (`analysisScope`); undefined = no cap. */
  maxScopePackages?: number;
  contextLines?: number;
  appPackages?: string[];
  /** package.json scripts that run in production: their entries join the app's (`--runtime-scripts`). */
  runtimeScripts?: string[];
  /** Directories a backend serves beyond the build output (`--served-dir`): followed by the load closure. */
  servedDirs?: string[];
  /** `false` (`--no-closure-alignment`): the call graph does not get the load closure's files and resolutions. */
  alignToLoadClosure?: boolean;
  approx?: boolean;
  /** Wall-clock budget (seconds) for the --approx pass before falling back. */
  approxTimeoutSec?: number;
  /** Per-module watchdog (seconds) inside the approx pass; 0 disables it. */
  approxModuleTimeoutSec?: number;
  taint?: boolean;
  networkSources?: boolean;
  /** Opt-in: web navigation sinks (MARABOU-DOM-NAVIGATION). */
  navigationSinks?: boolean;
  storageSources?: boolean;
  /** Value-flow scope for the taint pass (`--taint-scope`); default `auto` (deep). */
  taintScope?: 'auto' | 'app-only' | 'include-packages' | 'full';
  /**
   * WHERE the value-flow pass runs.
   *
   * `shared`: every fork defers, and ONE pass runs afterwards over all
   * packages' targets. Cheap for app-only scope — the graph depends only on the app
   * closure, identical for every package, so one analysis serves all. But under a
   * DEEP scope the shared pass must descend into the UNION of every package's
   * dependency scope, and it is that union — not the depth itself — that inflates
   * the value-flow graph.
   *
   * `per-package`: each fork runs its own deep pass, bounded to its own package's
   * scope (the packages holding ITS matches plus ITS prod dependency path). N solves
   * instead of 1, but each is small and its heap is reclaimed when the fork exits.
   *
   * Implies a deep scope (`auto` unless overridden) — running it
   * per-package with an app-only scope would just be the shared pass N times over,
   * with no recall to show for it.
   *
   * `per-package` is the DEFAULT: it is the web's arrangement (one job is one
   * package, the fork reads its own pass-1 artifact), so the two surfaces give the
   * same taint results by construction. The 2026-12-02 CLI-vs-web audit measured
   * the shared pass against it on 155 corpus cases and found two gaps in `shared`
   * — a source anchor the union-scope artifact failed to resolve (follow-redirects
   * CVE-2026-40895: `unknown` instead of `no-path`) and dependency-internal sinks
   * missing from the union artifact (joi CVE-2026-48038: 1 sink instead of 4) —
   * so `shared` is EXPERIMENTAL until those are closed.
   *
   * `shared` reads its graph from ONE extra Jelly subprocess run at the union
   * scope with `--dataflow-json` instead of a fixpoint solved in this process
   * (this used to be a separate `shared-dataflow` strategy, now a deprecated alias
   * of `shared`). The round trip is paid ONCE for the run; it measured faster and
   * lower-peak than per-package on three apps. Falls back to solving in-process if
   * the export fails, and is skipped entirely under an app-only scope (there the
   * fast in-house engine serves the graph, and an artifact would swap it silently).
   */
  taintStrategy?: 'shared' | 'per-package';
  /** Max concurrent per-package Jelly processes. Default: `MARABOU_CONCURRENCY`, else auto (`resolveConcurrency`); 1 = sequential. */
  concurrency?: number;
  onProgress?: ProgressReporter;
  /** Injectable fork runner for tests (no real Jelly). */
  forkRunner?: ForkRunner;
}

/**
 * Run ONE Jelly subprocess whose only purpose is to serialize the value flow the
 * shared taint pass would otherwise solve in this process.
 *
 * Held identical to that in-process solve, or the graph would be a different
 * analysis: same entry files, same include list, no approx (the orchestrator never
 * enables it for the taint solve), and — the subtle one — an EMPTY vulnerability
 * file. `analyzeTaint` resets the tracked modules and pattern properties before
 * solving; Jelly derives both from `-v`, so passing the real vuln file here would
 * track things the reference solve does not.
 *
 * Best-effort: any failure returns `undefined` and the taint pass solves for
 * itself, exactly as before. This may never become a reason to lose a finding.
 */
async function exportSharedDataflow(
  projectPath: string,
  entryFiles: string[],
  includePackages: string[] | undefined,
  options: PerPackageOptions,
  progress: ProgressReporter,
  resolutionMap?: { imports: Record<string, Record<string, string[]>>; sites: Record<string, Record<string, string[]>> },
): Promise<{ file: string; cleanup: () => Promise<void> } | undefined> {
  progress.phase(
    `Solving the value flow ONCE for the whole run${
      includePackages?.length ? ` (${includePackages.length} package(s) in scope)` : ''
    }, exported for the taint pass`,
  );
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-shared-df-'));
  const file = path.join(dir, 'dataflow.json');
  // The artifact runs to tens of megabytes. The caller removes it in a `finally`
  // once the taint pass is done; the exit hook covers the paths that never get
  // there — a Ctrl-C (the Jelly reaper re-raises the signal) or an uncaught throw.
  // Same lifecycle as pass 1's own artifact in `runReachability`.
  const removeSync = (): void => rmSync(dir, { recursive: true, force: true });
  process.once('exit', removeSync);
  const cleanup = async (): Promise<void> => {
    process.removeListener('exit', removeSync);
    await fs.rm(dir, { recursive: true, force: true }).catch(() => {});
  };
  try {
    const run = await runJelly({
      projectPath,
      entryFiles,
      vulnFile: [],
      dataflowJsonPath: file,
      ...(resolutionMap ? { resolutionMap } : {}),
      ignoreDependencies: !includePackages?.length,
      ...(includePackages?.length ? { includePackages } : {}),
      ...(options.jellyBin ? { jellyBin: options.jellyBin } : {}),
      ...(options.timeoutSec ? { timeoutSec: options.timeoutSec } : {}),
      ...(options.maxIndirections !== undefined ? { maxIndirections: options.maxIndirections } : {}),
    });
    if (run.dataflowArtifact) return { file: run.dataflowArtifact, cleanup };
    logger.warn(
      'shared value-flow export: Jelly produced no artifact; the taint pass will solve its own ' +
        '(same result, and the fixpoint stays in this process).',
    );
  } catch (err) {
    logger.warn(
      `shared value-flow export failed (${err instanceof Error ? err.message : String(err)}); ` +
        'falling back to solving in this process.',
    );
  }
  await cleanup();
  return undefined;
}

/**
 * The report for a package whose forked worker died without a result — out of
 * memory in the worker, in Jelly or in the approx interpreter, or any other
 * crash. Every applicable advisory becomes `unknown` (cause `reduced-scope`:
 * this package's call graph was never built, so nothing proves or rules out a
 * path), the report is marked reduced, and the run goes on with the other
 * packages. The server has always isolated a failed package this way; the CLI
 * used to abort the whole run with exit 1 and no report at all.
 */
function workerFailureReport(
  pkg: string,
  projectPath: string,
  specs: VulnerableFunctionSpec[],
  installedVersions: string[],
  err: Error,
): ReachabilityReport {
  // The message quotes Jelly's output, whose warnings name files by absolute
  // path; the reason is part of the report, which carries none.
  const why = reportPathsInText(err.message, projectPath).replace(/\s+/g, ' ').trim();
  const findings = specs.map((spec) => ({
    advisoryId: spec.advisoryId,
    package: pkg,
    verdict: 'unknown' as const,
    reason:
      `The analysis worker for "${pkg}" failed before producing a result: ${why} ` +
      `No call graph was built for this package, so nothing proves or rules out a path — ` +
      `reported unknown rather than dropped from the report.`,
    targets: [],
    aliases: spec.aliases ?? [],
    versionRange: spec.versionRange,
    installedVersions,
    confirmed: false,
    informational: false,
    unknownReason: {
      cause: 'reduced-scope' as const,
      nextStep:
        `Re-run this package alone (--package-specs ${pkg}) with --concurrency 1, a bounded fixpoint ` +
        `(--max-indirections 3) or a higher MARABOU_MAX_OLD_SPACE_MB; the stderr of this run names the ` +
        `process that ran out of memory.`,
    },
  }));
  return {
    project: projectPath,
    generatedAt: new Date().toISOString(),
    entryPoints: [],
    scopeMode: 'include-packages',
    analysisReduced: true,
    includedPackages: [pkg],
    jelly: { analysisErrors: 1, analysisWarnings: 0, reachablePackages: 0, reachableUnresolvedCalls: -1, truncated: true, approx: false, approxDropped: false },
    specCount: specs.length,
    applicableSpecCount: specs.length,
    summary: { reachable: 0, 'used-in-app': 0, unknown: findings.length, 'not-reachable': 0 },
    confirmedCount: 0,
    findings,
  };
}

/** Run each item through `fn` with at most `limit` in flight; preserves order. */
async function runPool<T, R>(
  items: T[],
  limit: number,
  fn: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let next = 0;
  const worker = async (): Promise<void> => {
    while (next < items.length) {
      const i = next++;
      results[i] = await fn(items[i]!, i);
    }
  };
  const width = Math.max(1, Math.min(limit, items.length));
  await Promise.all(Array.from({ length: width }, () => worker()));
  return results;
}

/**
 * Analyze each vulnerable package in its own bounded, forked `runReachability`
 * (mirroring the server's deep-analyze), then MERGE the per-package reports into
 * one. This is the CLI default: it matches the web's per-package `includePackages`
 * precision and bounds peak memory to the largest single package (avoids the OOM
 * that whole-tree analysis hits). Concurrency: `--concurrency` > `MARABOU_CONCURRENCY` > auto.
 *
 * Jelly-less fast paths short-circuit without forking: a dev-only package
 * (`packageScopeByName`) and a package the static load closure proves cannot load.
 */
export async function runPerPackageReachability(
  options: PerPackageOptions,
): Promise<ReachabilityReport> {
  // Canonical (symlink-free), like the engine: see `util/paths.ts`.
  const projectPath = await canonicalPath(options.projectPath);
  // Two views of the same reporter. `progress` logs each phase as a timed step;
  // `rawProgress` only draws. Per-package phases go to the RAW one: forks run
  // concurrently, so their phases interleave, and a timed step closed by another
  // package's phase would report a duration that never happened. Each fork keeps
  // its own log, where its steps are sequential and the durations are real.
  const rawProgress = options.onProgress ?? noopProgress;
  const progress = loggedProgress(rawProgress, {
    actor: ACTOR.orchestrator,
    how: HOW.inProcess,
  });
  const fork = options.forkRunner ?? defaultForkRunner;

  // Load + package-select specs (mirrors runReachability's selection).
  const loaded =
    options.specs ??
    (await loadSpecsFromPath(
      options.specsPath ??
        (() => {
          throw new MarabouError('A specs path (--specs) or pre-parsed specs are required.');
        })(),
    ));
  const selected =
    options.packages && options.packages.length > 0
      ? loaded.filter((s) => options.packages!.includes(s.package))
      : loaded;
  if (options.packages?.length && selected.length === 0) {
    const available = [...new Set(loaded.map((s) => s.package))].sort();
    logger.warn(
      `--package-specs: no spec matches ${options.packages.join(', ')}. ` +
        `Packages available: ${available.join(', ') || '(none)'}.`,
    );
  }

  // Per-package descent needs node_modules — fail fast once, not N times.
  await ensureNodeModules(projectPath);

  progress.phase('Reading the lockfile dependency graph (no install, no network)');
  const [installedVersions, inventory, platform] = await Promise.all([
    collectInstalledVersions(projectPath),
    runInventory({ projectPath, skipOsv: true }),
    resolvePlatform(projectPath, options.platform),
  ]);

  progress.phase(`Detecting ${platform} entry points (where execution starts)`);
  let entryPoints: string[];
  try {
    entryPoints = await detectEntryPoints(projectPath, {
      entryPoints: options.entryPoints,
      platform,
    });
    // Before the closure is resolved: it gates the fast path and is handed to
    // every fork as `precomputed`, so the runtime scripts' entries must be in it.
    entryPoints = await withRuntimeScriptEntries(projectPath, entryPoints, options.runtimeScripts);
  } catch (err) {
    // Same contract as `runReachability`: no detectable entry point is reported
    // as `unknown` for every applicable advisory, not thrown; an explicit
    // --entry that does not exist still fails.
    if (!(err instanceof EntryPointError) || options.entryPoints?.length) throw err;
    logger.warn(`${err.message} Reporting every applicable advisory as unknown (no entry point).`);
    const applicable = selected.filter((s) => isApplicable(s, installedVersions.get(s.package) ?? []));
    return noEntryPointsReport(projectPath, selected, applicable, installedVersions, err);
  }

  // Resolve the app module closure + static load closure ONCE for the whole scan
  // (both scope-independent) and reuse across packages: the closure gates the
  // Jelly-less fast path, and BOTH are handed to each fork as `precomputed` so it
  // skips re-walking the identical app graph (Phase 1.2). The closure is built
  // app-packages-aware — exactly what each fork's `runReachability` would compute
  // — so results are unchanged. Best-effort: any failure disables both the
  // fast path and the precompute (forks then resolve for themselves).
  let closure: LoadClosure | null = null;
  let analysisEntries: string[] = [];
  let projectFeatures: ProjectFeatures | null = null;
  try {
    progress.phase(
      `Resolving the app module closure from ${entryPoints.length} entry point(s), ` +
        'and proving which packages can load at all',
    );
    analysisEntries = await resolveAppModuleClosure(
      entryPoints,
      projectPath,
      options.appPackages ?? [],
    );
    // Worker scripts start on their own: every fork roots its call graph at them too.
    entryPoints = await withWorkerEntries(entryPoints, analysisEntries);
    if (analysisEntries.length > 0) {
      // The walk also probes where the selected specs' member names are spelled
      // (the API-absence proof's evidence), once for every fork.
      closure = await computeLoadClosure(analysisEntries, projectPath, { apiProbe: apiProbeFor(selected), platform, hasRuntimeScripts: !!options.runtimeScripts?.length, ...(options.servedDirs?.length ? { servedDirs: options.servedDirs } : {}) });
      // Framework features are scanned from the same (identical) closure — compute
      // once here instead of re-reading it in every fork.
      projectFeatures = await detectProjectFeatures(projectPath, analysisEntries);
    }
  } catch {
    closure = null;
    analysisEntries = [];
    projectFeatures = null;
  }

  // Taint PLACEMENT — the only dimension left. Whether the graph comes from an
  // artifact or a fresh solve is NOT a choice: it is used whenever pass 1 could
  // produce one, and `adapter.ts` reports the artifact only if it is really on
  // disk, so a failed export degrades to a solve on its own. Making that a named
  // strategy meant two orthogonal decisions shared one word.
  //
  // `per-package` is the WEB's arrangement: taint inside each fork, fed by that
  // fork's own pass 1. Measured on react_native_vuln against the solving variant
  // it replaces: 1:54.8 -> 1:32.9, fork peak 2.25 -> 1.18 GB, findings identical.
  const perPackageTaint = Boolean(options.taint) && (options.taintStrategy ?? 'per-package') === 'per-package';
  const taintInFork = perPackageTaint;
  // The opposite placement, and the DEFAULT: still ONE shared pass here, but its
  // value flow comes from a single Jelly subprocess instead of a fixpoint in this
  // process — identical findings, and the fixpoint never enters the heap that
  // aborts the run (measured on the corpus).
  //
  // Gated on the DERIVED deep scope, and both exclusions matter. Under `app-only`
  // the graph is served by the in-house def-use engine (~53x faster) and an artifact
  // would silently swap the engine the user opted down to — the same swap
  // `taintBackendScopeConflict` refuses on the other side. Under `full` the shared
  // pass descends into EVERY dependency, while the export would carry only the
  // derived include list: a strictly NARROWER graph, which could lose a flow.
  const sharedDataflow =
    Boolean(options.taint) && !perPackageTaint && isDeepTaintScope(options.taintScope);
  // `full` (descend into EVERY dependency) is not offered per package — that is the
  // whole-tree descent that OOMs, once per package instead of once per run. Say so
  // rather than quietly analyzing something narrower than was asked for.
  if (perPackageTaint && options.taintScope === 'full') {
    logger.warn(
      '--taint-scope full is not available with the per-package taint strategy ' +
        '(it would descend into every dependency once per package). Using the ' +
        'derived "auto" scope instead.',
    );
  }
  const perPackageTaintScope: 'auto' | 'app-only' | 'include-packages' =
    options.taintScope === 'app-only' ? 'app-only' : 'include-packages';

  // Reverse dependency edges, built ONCE for the whole run (one node_modules walk,
  // then a pure BFS per package). They widen each package's analysis scope to its
  // real callers — `pathInTree` keeps only one path, so a hoisted package loses the
  // parent that actually calls it (see `dep-graph.ts`). Best-effort and separate
  // from the closure precompute: without it the scope degrades to today's.
  let reverseDeps: ReverseDepEdges | undefined;
  try {
    reverseDeps = await buildReverseDependencyEdges(projectPath);
  } catch {
    reverseDeps = undefined;
  }

  // The precomputed app-analysis bundle shared by every fork (Phase 1.2). Only
  // built when the closure resolved; loadClosure/projectFeatures included when
  // computed. installedVersions is always available (from the parent lockfile
  // parse) — passing it avoids an Arborist re-parse in every fork (audit B3).
  const precomputed =
    analysisEntries.length > 0
      ? {
          entryPoints,
          analysisEntries,
          ...(closure && options.alignToLoadClosure !== false ? { alignment: closure.alignment } : {}),
          platform,
          installedVersions: Object.fromEntries(installedVersions),
          ...(closure
            ? {
                loadClosure: {
                  bounded: closure.bounded,
                  loadedPackages: [...closure.loadedPackages],
                  dynamicLoadBlockers: closure.dynamicLoadBlockers,
                  ...(closure.bundleRuleOff ? { bundleRuleOff: closure.bundleRuleOff } : {}),
                  ...(closure.boundedNote ? { boundedNote: closure.boundedNote } : {}),
                  unresolved: closure.unresolved,
                  unresolvedPackages: closure.unresolvedPackages,
                  frameworkRuntime: [...closure.frameworkRuntime],
                  frameworkRuntimeWhy: closure.frameworkRuntimeWhy,
                  ...(closure.apiUsage ? { apiUsage: closure.apiUsage } : {}),
                },
              }
            : {}),
          ...(projectFeatures
            ? { projectFeatures: { features: [...projectFeatures.features], scanned: projectFeatures.scanned } }
            : {}),
        }
      : undefined;

  // Packages the build configs name by string: kept as callers even outside the
  // load closure (the closure follows imports; a loader or plugin is loaded by name).
  const configNamed = await configNamedPackages(projectPath, inventory);

  // The specs each package runs, selected by the SAME rule the server's
  // deep-analyze uses (`resolveSpecsForPackage`): every in-range advisory, and
  // where an advisory has both a function-level and a package-level spec, the
  // function-level one. The CLI used to run every in-range spec — harmless while
  // no bundled advisory shipped two, a divergence the moment one does.
  const specsByPackage = new Map<string, VulnerableFunctionSpec[]>();
  for (const pkg of new Set(selected.map((s) => s.package))) {
    const { specs } = resolveSpecsForPackage(selected, pkg, installedVersions.get(pkg) ?? []);
    if (specs.length > 0) specsByPackage.set(pkg, specs);
  }
  const packages = [...specsByPackage.keys()].sort();

  /**
   * The built-in sink checks (DOM-XSS, the RN sinks) are spec-less: they concern
   * the app's own code, not a package. They ride on a package's taint pass, so a
   * run in which NO package got one — nothing vulnerable installed, or every
   * package dev-only / proven never loaded — used to skip them altogether. Then
   * they run here, once, over the app files alone (the in-house engine: no Jelly).
   */
  const builtinChecksOnly = async (report: ReachabilityReport): Promise<void> => {
    if (!options.taint || analysisEntries.length === 0) return;
    progress.phase('No package needed an analysis pass — running the built-in sink checks over the app code');
    appendBuiltinFindings(
      report,
      await runBuiltinChecks({
        projectPath,
        appFiles: analysisEntries,
        platform,
        ...(options.networkSources !== undefined ? { networkSources: options.networkSources } : {}),
        ...(options.navigationSinks ? { navigationSinks: true } : {}),
        ...(options.storageSources ? { storageSources: true } : {}),
        ...(options.contextLines !== undefined ? { contextLines: options.contextLines } : {}),
      }),
    );
  };

  if (packages.length === 0) {
    const empty = mergeReachabilityReports([], { project: projectPath, entryPoints, includedPackages: [] });
    await builtinChecksOnly(empty);
    return empty;
  }

  const total = packages.length;
  // flag > MARABOU_CONCURRENCY > auto — the same rule as the servers. This used to
  // be `options.concurrency ?? autoConcurrency()`, which ignored the env var while
  // the log line below told the user to set it.
  const concurrency = resolveConcurrency(options.concurrency);
  if (concurrency > 1 && total > 1) {
    const source = concurrencySource(options.concurrency);
    logger.info(
      `Analyzing ${total} package(s) with concurrency ${concurrency}` +
        `${
          source === 'auto'
            ? ' (auto; set --concurrency / MARABOU_CONCURRENCY to override)'
            : source === 'env'
              ? ' (from MARABOU_CONCURRENCY)'
              : ''
        }.`,
    );
  }
  const workerLogDir = scanLog.enabled()
    ? await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-workerlog-'))
    : undefined;
  // Close the preceding phase and open one for the pool itself. Per-package
  // phases are deliberately not logged as steps (they interleave), so without
  // this the pool's whole wall-clock would be charged to whatever phase happened
  // to be open when it started.
  progress.finish();
  const endPool = beginStep({
    actor: ACTOR.orchestrator,
    how: HOW.fork,
    step: 'analyze-packages',
    msg: `Analyzing ${total} package(s), each in its own forked worker`,
    detail: { concurrency, packages },
  });
  // How many packages actually got a forked analysis pass (the rest were decided statically).
  let forkedPasses = 0;
  const reports = await runPool(packages, concurrency, async (pkg, i) => {
    const pkgSpecs = specsByPackage.get(pkg)!;
    const installed = installedVersions.get(pkg) ?? [];
    const tag = `[${i + 1}/${total}] ${pkg}`;
    const childProgress: ProgressReporter = {
      phase: (label) => rawProgress.phase(`${tag}: ${label}`),
      progress: (c, t) => rawProgress.progress(c, t),
    };
    // The fork's log file. Its own, not a shared handle: a worker killed by the
    // heap cap still leaves its records on disk, and they are folded in below.
    const workerLog = workerLogDir
      ? path.join(workerLogDir, `${String(i).padStart(3, '0')}-${pkg.replace(/[^\w.@-]+/g, '_')}.ndjson`)
      : undefined;
    const decided = (msg: string): void =>
      scanLog.write({ level: 'step', actor: ACTOR.orchestrator, how: HOW.inProcess, msg: `${tag}: ${msg}` });

    // Fast path 1 — dev-only dependency (graph scope, no OSV needed). NOT when the
    // app's own load closure contains the package: a devDependency that a declared
    // runtime script (`--runtime-scripts`) — or the app itself — imports DOES run
    // at runtime, whatever the lockfile calls it. The closure is rooted at the
    // app entries plus the runtime scripts' entries, so it is the authority here.
    const loadedAtRuntime = closure?.loadedPackages.has(pkg) === true;
    if (loadedAtRuntime && packageScopeByName(inventory, pkg) === 'dev')
      decided('a devDependency, but the app runtime (its entries and declared runtime scripts) loads it — analysed, not short-circuited');
    if (!loadedAtRuntime && packageScopeByName(inventory, pkg) === 'dev') {
      childProgress.phase('dev-only dependency — never shipped, so not-reachable (no analysis needed)');
      decided('dev-only dependency — never shipped, so not-reachable (no Jelly run)');
      return devOnlyReportFromSpecs(pkg, projectPath, pkgSpecs, installed);
    }
    // Fast path 2 — the app provably cannot LOAD this package.
    if (closure?.bounded && !closure.loadedPackages.has(pkg)) {
      childProgress.phase('never loaded by the app — not-reachable, proven statically (no analysis needed)');
      decided('never loaded by the app — not-reachable, proven by the static load closure (no Jelly run)');
      return staticLoadNotReachableReport(pkg, projectPath, pkgSpecs, installed, closure.boundedNote);
    }

    // Full analysis — forked so its Jelly memory is reclaimed on exit.
    const scope = analysisScope(inventory, reverseDeps, pkg, {
      loadClosure: closure,
      configNamed,
      ...(options.maxScopePackages !== undefined ? { cap: options.maxScopePackages } : {}),
    });
    decided(
      `scope ${scope.packages.length} package(s): prod path ${scope.prodPath.length}, callers ${scope.callers.length}` +
        (scope.prunedByClosure.length ? `, ${scope.prunedByClosure.length} pruned (not loadable)` : '') +
        (scope.keptByConfig.length ? `, ${scope.keptByConfig.length} kept (config-named)` : '') +
        (scope.capped ? `, CAPPED at ${scope.cap}: ${scope.dropped.length} caller(s) dropped — reduced` : ''),
    );
    if (scope.capped) {
      logger.warn(
        `${tag}: analysis scope capped at ${scope.cap} packages (${scope.packages.length} analysed, ` +
          `${scope.dropped.length} caller(s) left out: ${scope.dropped.slice(0, 5).join(', ')}${scope.dropped.length > 5 ? ', …' : ''}). ` +
          'The run is reduced for this package: a "no path" reads unknown. Raise --max-scope-packages to widen it.',
      );
    }
    const params: PackageAnalysisParams = {
      projectPath,
      package: pkg,
      includePackages: scope.packages,
      ...(scope.capped && scope.cap !== undefined
        ? { scopeCap: { cap: scope.cap, size: scope.packages.length, dropped: scope.dropped.length } }
        : {}),
      appPackages: options.appPackages,
      specs: pkgSpecs,
      approx: options.approx,
      approxTimeoutSec: options.approxTimeoutSec,
      approxModuleTimeoutSec: options.approxModuleTimeoutSec,
      taint: options.taint,
      // Defer the value-flow pass to ONE shared run below (identical results, the
      // app-sized taint analysis runs once instead of per package). Only when we
      // have the app closure to feed that shared pass (else each fork taints itself).
      // Under `per-package` we do the opposite: each fork solves its own bounded
      // deep scope, so nothing is deferred.
      ...(options.taint && precomputed && !taintInFork ? { deferTaint: true } : {}),
      // Deep scope, per package: the fork derives its OWN include list from its own
      // matches and prod path (`runReachability`), so each solve stays bounded to the
      // one package instead of the union the shared pass would need.
            ...(perPackageTaint ? { taintScope: perPackageTaintScope } : {}),
      // The web's mechanism: the fork's own pass 1 serializes its value flow and
      // the taint pass reads it, instead of solving a second fixpoint inside the
      // process that aborts on V8's cap.
      ...(perPackageTaint ? { dataflowTaint: true } : {}),
      // mergeReachabilityReports discards per-package call graphs — don't build them.
      skipCallGraph: true,
      networkSources: options.networkSources,
      ...(options.alignToLoadClosure === false ? { alignToLoadClosure: false } : {}),
      ...(options.navigationSinks ? { navigationSinks: true } : {}),
      ...(options.storageSources ? { storageSources: true } : {}),
      entryPoints: options.entryPoints,
      jellyBin: options.jellyBin,
      timeoutSec: options.timeoutSec,
      ...(options.platform ? { platform: options.platform } : {}),
      maxIndirections: options.maxIndirections,
      contextLines: options.contextLines,
      ...(precomputed ? { precomputed } : {}),
      ...(workerLog ? { logFile: workerLog } : {}),
    };
    try {
      forkedPasses++;
      return await fork(params, childProgress);
    } catch (err) {
      // A worker that could not even START (no loader, no binary) is a problem of
      // the run, not of the package: every fork would fail the same way. Anything
      // else — the worker, Jelly or the approx interpreter dying mid-analysis —
      // is this package's result: unknown, named on stderr, and the other
      // packages still get their findings.
      const failure = err instanceof Error ? err : new Error(String(err));
      if (failure.message.startsWith('Failed to start analysis worker')) throw failure;
      logger.warn(
        `${tag}: analysis worker failed — ${failure.message.split('\n')[0]} ` +
          `Every advisory of "${pkg}" is reported unknown; the other packages continue.`,
      );
      decided(`worker failed (${failure.message.split('\n')[0]}) — every advisory reported unknown`);
      return workerFailureReport(pkg, projectPath, pkgSpecs, installed, failure);
    } finally {
      // Fold the worker's records in even when it DIED without a report — that
      // is the run the log exists for.
      if (workerLog) mergeScanLogFile(workerLog, { package: pkg });
    }
  });

  endPool({ analyzed: reports.length });
  if (workerLogDir) await fs.rm(workerLogDir, { recursive: true, force: true }).catch(() => {});

  const merged = mergeReachabilityReports(reports, {
    project: projectPath,
    entryPoints,
    includedPackages: packages,
  });

  // Every package was decided without a pass: the built-in checks still run.
  if (taintInFork && forkedPasses === 0) await builtinChecksOnly(merged);

  // ONE shared taint pass over every package's deferred targets. The value-flow
  // graph is built once over the app closure plus the UNION of every package's
  // derived scope (under the default deep `auto` scope), and each
  // advisory's source→sink BFS is independent, so this yields the SAME per-finding
  // taint as running it per package — while the ~app-sized analysis runs once, not
  // N times. Requires the precomputed closure (the app files to analyze).
  // Skipped under `per-package`: every fork already ran (and merged) its own pass.
  if (options.taint && precomputed && !taintInFork) {
    const targets: TaintAdvisoryInput[] = reports.flatMap((r) => r.deferredTaintTargets ?? []);
    // Deep taint scope (`--taint-scope auto`, the default): descend into the packages
    // that CONTAIN the matched vulnerable call sites plus the vulnerable packages —
    // so input flowing THROUGH a dependency into a dep-internal call is caught.
    let taintIncludePackages: string[] | undefined;
    if (isDeepTaintScope(options.taintScope)) {
      const set = new Set<string>(merged.findings.map((f) => f.package));
      const NM = `${path.sep}node_modules${path.sep}`;
      for (const t of targets)
        for (const loc of t.matchLocs) {
          const file = /^(.*):\d+:\d+:\d+:\d+$/.exec(loc)?.[1] ?? loc;
          const i = file.lastIndexOf(NM);
          if (i < 0) continue;
          const segs = file.slice(i + NM.length).split(path.sep);
          const pkg = segs[0]?.startsWith('@') ? `${segs[0]}/${segs[1]}` : segs[0];
          if (pkg) set.add(pkg);
        }
      taintIncludePackages = [...set];
    }
    // SHARED VALUE-FLOW EXPORT (the default `shared` placement): instead of solving the union-scope fixpoint inside THIS
    // process, run one Jelly subprocess over the same entries and the same include
    // list, have it serialize the value flow, and build the graph from that file.
    // One artifact for the whole run — the per-package `dataflow` strategy pays
    // export + load + parse once per PACKAGE, which is what made it lose on a
    // 16-package app. The solve is relocated, not saved; the point is that the
    // fixpoint no longer lives in the orchestrator's heap, which is where a large
    // app hits V8's cap and aborts the run.
    // The same files and resolutions each fork's pass 1 ran with (`alignToLoadClosure`).
    const aligned = precomputed.alignment;
    const sharedFiles = aligned
      ? [...new Set([...precomputed.analysisEntries, ...aligned.files, ...aligned.roots])]
      : precomputed.analysisEntries;
    const sharedMap = aligned ? { imports: aligned.imports, sites: aligned.sites } : undefined;
    const artifact = sharedDataflow
      ? await exportSharedDataflow(
          projectPath,
          sharedFiles,
          taintIncludePackages,
          options,
          progress,
          sharedMap,
        )
      : undefined;
    progress.phase(
      `Pass 2 of 2 — tracing user input to the vulnerable arguments of ${targets.length} ` +
        `advisory(ies), ONE pass for all ${packages.length} package(s)`,
    );
    // The dominant cost of the CLI per-package flow is THIS shared pass (the forks
    // defer taint to here); mark it under MARABOU_TIMING so the bottleneck is
    // actually measured (the per-fork inline mark in runReachability sees ~nothing).
    const timer = phaseTimer('per-package');
    try {
      merged.taint = await applyTaintPass(merged.findings, targets, merged.summary, {
        ...(artifact ? { dataflowArtifact: artifact.file } : {}),
        projectPath,
        appFiles: sharedFiles,
        ...(sharedMap ? { resolutionMap: sharedMap } : {}),
        platform,
        networkSources: options.networkSources ?? false,
        ...(options.navigationSinks ? { navigationSinks: true } : {}),
        ...(options.storageSources ? { storageSources: true } : {}),
        // Unbounded by default — never drop a real flow (accuracy over speed).
        taintTimeoutSec: 0,
        contextLines: options.contextLines ?? 7,
        ...(options.taintScope ? { taintScope: options.taintScope } : {}),
        ...(taintIncludePackages ? { taintIncludePackages } : {}),
      });
    } finally {
      // On the error path too: the artifact is tens of MB and must not outlive the run.
      await artifact?.cleanup();
    }
    timer.mark('taint (shared 2nd Jelly pass)');
    // Derive confirmed now that taint has landed (applyTaintPass leaves it).
    for (const f of merged.findings) f.confirmed = isConfirmed(f);
    merged.confirmedCount = confirmedCount(merged.findings);
  }

  progress.finish({ packages: packages.length, findings: merged.findings.length });
  return merged;
}
