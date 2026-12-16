/**
 * FUSED pass 1: run Jelly IN-PROCESS and retain the fixpoint.
 *
 * Today the analysis runs Jelly TWICE. Pass 1 is a subprocess (`adapter.ts`) that
 * writes the call graph and matches as JSON; its points-to solution — including
 * the value flow — dies with the process. Pass 2 then rebuilds a value-flow graph
 * from scratch for taint, and because rebuilding the whole tree is unaffordable it
 * is scoped APP-ONLY, which structurally cannot see user input flowing THROUGH a
 * dependency into a vulnerable call inside dependency code.
 *
 * Fusing removes the second pass: one `analyzeFiles`, and all three consumers —
 * call graph, matches, value flow — are read off the SAME `FragmentState`. The
 * transitive class is then covered by construction, because pass 1's scope already
 * descends into the vulnerable package's dependency path.
 *
 * DESIGN NOTES (each one is a mistake already made and measured):
 *
 * - Outputs go through Jelly's OWN serializers (`saveCallGraph`, `saveMatches`,
 *   `saveReachable`) into a temp dir which is then read back, rather than being
 *   rebuilt by hand. Hand-rolling the matches serializer produced a false "the two
 *   paths differ" result: it reads `vr.call`/`vr.function` through `normalizeInfoLoc`,
 *   which is not obvious from the shape of the data.
 *
 * - `analysisWarnings` and `dynamicLoadSites` are parsed from Jelly's LOG, and they
 *   gate `not-reachable` (the ambiguity gate and the dynamic-load check). A
 *   subprocess has a log; in-process there is none, so Jelly's logger output is
 *   captured off stdout and parsed with the SAME functions the adapter uses. If
 *   these silently came back as zero, the analysis could emit a false
 *   `not-reachable` — the one error the whole tool is built to avoid.
 *
 * - Jelly keeps analysis state in process-wide singletons (`options`, the token
 *   canonicalizer). Sequential runs through `runReachability` were verified to work
 *   — three in one process, including different projects, scopes and spec sets — so
 *   this is not a hard one-per-process limit. But the state IS shared, so `options`
 *   is set explicitly on every run rather than relying on whatever the previous one
 *   left behind, and the taint pass must not reset the tracked modules / pattern
 *   properties that this run is still holding.
 */
import path from 'node:path';
import os from 'node:os';
import { promises as fs } from 'node:fs';
import { analyzeFiles } from '@cs-au-dk/jelly/lib/analysis/analyzer.js';
import * as SolverModule from '@cs-au-dk/jelly/lib/analysis/solver.js';
import {
  options,
  resolveBaseDir,
  setDefaultTrackedModules,
  setPatternProperties,
} from '@cs-au-dk/jelly/lib/options.js';
import { setLogLevel } from '@cs-au-dk/jelly/lib/misc/logger.js';
import { AnalysisStateReporter } from '@cs-au-dk/jelly/lib/output/analysisstatereporter.js';
import { saveDataFlow } from '@cs-au-dk/jelly/lib/output/dataflowfile.js';
import { saveMatches } from '@cs-au-dk/jelly/lib/output/matchesfile.js';
import { saveReachable } from '@cs-au-dk/jelly/lib/output/reachablefile.js';
import { VulnerabilityDetector } from '@cs-au-dk/jelly/lib/patternmatching/vulnerabilitydetector.js';
import { getGlobs, getProperties } from '@cs-au-dk/jelly/lib/patternmatching/patternloader.js';
import { logger } from '../../util/logger.js';
import { hasResolutions, parseDiagnostics, parseDynamicLoadSites, type RunJellyOptions } from './adapter.js';
import { jellyBasedir, rebaseCallGraph } from './basedir.js';
import type { JellyCallGraph, JellyMatches, JellyReachable, JellyRunResult } from './types.js';

/**
 * A fused pass-1 result: everything `runJelly` returns, plus the retained fixpoint.
 *
 * `fragmentState` is deliberately `unknown` — Jelly ships no useful types for it and
 * only the taint engine consumes it (it already accepts the same shape from its own
 * solver). Keeping it opaque here stops Jelly's internals leaking into the pipeline.
 */
export interface FusedJellyResult extends JellyRunResult {
  fragmentState: unknown;
}

/** Jelly's Solver is exported through a few layers of CJS/ESM interop. */
function solverCtor(): new () => {
  fragmentState: unknown;
  globalState: { vulnerabilities?: unknown };
  diagnostics?: { vulnerabilities?: unknown; timeout?: boolean };
} {
  let candidate: unknown = SolverModule;
  for (let i = 0; i < 4 && candidate && typeof candidate !== 'function'; i++)
    candidate = (candidate as { default?: unknown }).default;
  if (typeof candidate !== 'function') throw new Error('Could not resolve Jelly Solver constructor');
  return candidate as new () => never;
}

/**
 * Mirror the flags `buildJellyArgs` passes to the subprocess. Any divergence here
 * makes the fused path a DIFFERENT analysis than the one that was validated — a
 * mismatch on `ignoreUnresolved` alone already sent one memory comparison astray.
 */
function applyOptions(opts: RunJellyOptions): void {
  options.basedir = opts.basedir ?? opts.projectPath;
  options.printProgress = false;
  options.tty = false;
  options.ignoreUnresolved = true;
  options.warningsUnsupported = true;
  // The modeling switches `buildJellyArgs` sets unconditionally. Jelly defaults
  // both to false, and this process may already have been configured by an earlier
  // run (`options` is a process-wide singleton), so they are set explicitly rather
  // than assumed. `skipTests` has no counterpart here: it only filters Jelly's
  // expansion of DIRECTORY arguments in `main.ts`, and the in-process path passes
  // `analyzeFiles` an explicit file list that is never expanded.
  options.objSpread = true;
  options.proto = true;
  options.approx = Boolean(opts.approx);
  if (opts.timeoutSec) options.timeout = opts.timeoutSec;
  if (opts.maxIndirections !== undefined) options.maxIndirections = opts.maxIndirections;
  // Explicit --include-packages wins over --ignore-dependencies (same precedence
  // as buildJellyArgs).
  if (opts.includePackages?.length) {
    options.ignoreDependencies = false;
    options.includePackages = opts.includePackages;
  } else {
    options.ignoreDependencies = Boolean(opts.ignoreDependencies);
    options.includePackages = undefined;
  }
  // `--loglevel info`: the "Analysis errors: N, warnings: M" line the ambiguity
  // gate depends on is only emitted at info level.
  setLogLevel('info');
  resolveBaseDir();
}

export async function runJellyInProcess(optsIn: RunJellyOptions): Promise<FusedJellyResult> {
  const basedir = optsIn.basedir ?? (await jellyBasedir(optsIn.projectPath));
  const opts: RunJellyOptions = basedir === optsIn.projectPath ? optsIn : { ...optsIn, basedir };
  applyOptions(opts);

  const detector = new VulnerabilityDetector(opts.vulnFile as never);
  const patterns = detector.getPatterns();
  setDefaultTrackedModules(getGlobs(patterns));
  setPatternProperties(getProperties(patterns));

  const Solver = solverCtor();
  const solver = new Solver();
  solver.globalState.vulnerabilities = detector;
  if (solver.diagnostics)
    solver.diagnostics.vulnerabilities = (detector as { diagnostics?: unknown }).diagnostics;

  // Jelly's winston logger writes to stdout. Two reasons to intercept it: stdout is
  // the CLI's report channel and must not be polluted, and the log text is the ONLY
  // source of the warning counts / dynamic-load sites that gate `not-reachable`.
  const captured: string[] = [];
  const originalWrite = process.stdout.write.bind(process.stdout);
  process.stdout.write = ((chunk: unknown, enc?: unknown, cb?: unknown) => {
    captured.push(String(chunk));
    return (process.stderr.write as (...a: unknown[]) => boolean)(chunk, enc, cb);
  }) as typeof process.stdout.write;

  const workdir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-fused-'));
  // Same map the subprocess path passes as `--resolution-map`. `options` is a
  // process-wide singleton, so it is always set — to nothing when there is none.
  (options as { resolutionMap?: string }).resolutionMap = undefined;
  if (hasResolutions(opts.resolutionMap)) {
    const mapPath = path.join(workdir, 'resolution-map.json');
    await fs.writeFile(mapPath, JSON.stringify(opts.resolutionMap), 'utf8');
    (options as { resolutionMap?: string }).resolutionMap = mapPath;
  }
  try {
    await analyzeFiles(opts.entryFiles, solver as never);

    const cgPath = path.join(workdir, 'callgraph.json');
    const matchesPath = path.join(workdir, 'matches.json');
    const reachPath = path.join(workdir, 'reachable.json');
    new AnalysisStateReporter(solver.fragmentState as never).saveCallGraph(cgPath, opts.entryFiles);
    saveMatches(
      detector.collectAllVulnerabilityResults(solver as never, undefined),
      opts.vulnFile as never,
      matchesPath,
    );
    saveReachable(solver as never, reachPath);
    // Same artifact the subprocess path emits via `--dataflow-json`. Redundant for
    // fused itself (it hands the live fixpoint straight to the taint pass), but it
    // makes the two value-flow sources comparable on ONE solve — which is how the
    // artifact backend is held to parity with the fixpoint it claims to reproduce.
    if (opts.dataflowJsonPath)
      saveDataFlow(solver.fragmentState as never, opts.dataflowJsonPath, opts.entryFiles);

    const log = captured.join('');
    const { analysisErrors, analysisWarnings } = parseDiagnostics(log);
    return {
      callGraph: rebaseCallGraph(JSON.parse(await fs.readFile(cgPath, 'utf8')) as JellyCallGraph, basedir, opts.projectPath),
      matches: await readJsonOr<JellyMatches>(matchesPath, {}),
      reachable: await readJsonOr<JellyReachable>(reachPath, { packages: [], modules: [] }),
      log,
      analysisErrors,
      analysisWarnings,
      dynamicLoadSites: parseDynamicLoadSites(log),
      truncated: Boolean(solver.diagnostics?.timeout),
      // The fused path runs Jelly directly, so there is no subprocess to crash and
      // retry: approx either ran or was never requested.
      approxDropped: false,
      ...(opts.dataflowJsonPath ? { dataflowArtifact: opts.dataflowJsonPath } : {}),
      fragmentState: solver.fragmentState,
    };
  } finally {
    process.stdout.write = originalWrite;
    await fs.rm(workdir, { recursive: true, force: true }).catch(() => {});
  }
}

/** Jelly omits matches/reachable when there is nothing to report; tolerate that. */
async function readJsonOr<T>(file: string, fallback: T): Promise<T> {
  try {
    return JSON.parse(await fs.readFile(file, 'utf8')) as T;
  } catch {
    logger.debug(`Fused Jelly produced no ${path.basename(file)}; using the empty default.`);
    return fallback;
  }
}
