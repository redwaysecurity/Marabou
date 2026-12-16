import { fromReportPath, toReportPath } from '../util/report-paths.js';
import os from 'node:os';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { promises as fs, rmSync } from 'node:fs';
import semver from 'semver';
import { MarabouError, type ReachabilityFinding, type Verdict } from '../core/index.js';
import { parseLockfile } from '../inventory/lockfile/index.js';
import { logger } from '../util/logger.js';
import { canonicalPath } from '../util/paths.js';
import { loggedProgress, noopProgress, type ProgressReporter } from '../util/progress.js';
import { ACTOR, HOW } from '../util/scan-log.js';
import { phaseTimer } from '../util/phase-timer.js';
import { startMemoryWatchdog } from '../util/memory-watchdog.js';
import { loadSpecs, loadSpecsFromPath } from './spec/loader.js';
import { specIsInformational, specPatterns, type ProjectFeature, type VulnerableFunctionSpec } from './spec/schema.js';
import { specsToJellyVulnFile } from './spec/to-jelly.js';
import { findWorkspaceRoot } from './entrypoints/workspace-source.js';
import { withWorkerEntries, workerEntryFiles } from './entrypoints/workers.js';
import { detectEntryPoints, EntryPointError } from './entrypoints/detect.js';
import type { ExposureSummary, FindingExposure } from './analysis/next-exposure.js';
import { detectScriptContexts, type FindingContext, type ReportContext, type ScriptExposure } from './scripts/contexts.js';

/**
 * The app's entry points plus the entry files of the scripts named in
 * `runtimeScripts` (a custom production server). Shared by the engine, the
 * orchestrator and the server's closure, so all three root at the same files.
 */
export async function withRuntimeScriptEntries(projectPath: string, entryPoints: string[], runtimeScripts?: string[]): Promise<string[]> {
  if (!runtimeScripts?.length) return entryPoints;
  const det = await detectScriptContexts(projectPath, { runtimeScripts });
  for (const w of det.warnings) logger.warn(w);
  return [...new Set([...entryPoints, ...det.runtimeEntries])];
}
import { noEntryPointsReport } from './analysis/no-entry-report.js';
import { resolvePlatform, type Platform } from './platform.js';
import { resolveAppModuleClosure } from './entrypoints/resolve.js';
import { runJelly } from './jelly/adapter.js';
import { runJellyInProcess } from './jelly/in-process.js';
import { DEFAULT_APPROX_MODULE_TIMEOUT_SEC as JELLY_DEFAULT_APPROX_MODULE_TIMEOUT_SEC } from '@cs-au-dk/jelly/lib/options.js';
import {
  readDeclaredDependencies,
  scanFrameworkInvocations,
  type FrameworkEdge,
} from './framework/invocations.js';
import { CallGraphModel, parseLoc, type SerializedCallGraph } from './analysis/callgraph.js';
import { buildCallLayer, buildDependencyLayer } from './analysis/flow-graph.js';
import { FunctionNamer } from './analysis/function-names.js';
import type {
  DefinitionFlowLayer,
  EnrichedFlowGraph,
  TechniqueDescriptor,
  TechniqueId,
  ValueFlowLayer,
} from '../core/flow-graph.js';
import { classifyDynamicLoadSites } from './analysis/dynamic-requires.js';
import { scanWorkerEdges } from './framework/worker-edges.js';
import { computeLoadClosure, type ClosureAlignment, type LoadClosure } from './analysis/load-closure.js';
import { apiProbeFor } from './analysis/api-absence.js';
import type { ApiUsageIndex } from './analysis/api-usage-probe.js';
import { verdictForSpec, type VerdictContext, chooseTarget } from './analysis/verdict.js';
import { confirmedCount, isConfirmed } from './confirmed.js';
import { detectProjectFeatures, featureGatedOut, type ProjectFeatures } from './analysis/project-features.js';
import { beautifyAround, isMinifiedSource, offsetOf } from './util/beautify.js';
import type { TaintAdvisoryInput, TaintFindingInfo } from './taint/index.js';
import { isDeepTaintScope, resolveTaintScope } from './taint/types.js';
import type { TaintBackend } from './taint/types.js';

/** Lines of source context shown around a call site (each side). */
const DEFAULT_CONTEXT_LINES = 7;
/** Max distinct call sites shown per finding. */
const MAX_CODE_SITES = 3;

/** A snippet of source around a vulnerable call site. */
export interface CodeSnippet {
  /** Display path (relative to the project when possible, else absolute). */
  file: string;
  /** 1-based line of the vulnerable call (highlighted). */
  focusLine: number;
  /** 1-based line number of `lines[0]`. */
  startLine: number;
  /** The source lines in the window. */
  lines: string[];
  /**
   * True when `lines` was BEAUTIFIED from a minified bundle for readability. The
   * line numbers are then synthetic (relative to the beautified fragment, not the
   * on-disk file) — `focusLine`/`startLine` index into `lines`, not the original.
   */
  beautified?: boolean;
}

export * from './spec/schema.js';
export type { SerializedCallGraph, SerializedCallGraphNode } from './analysis/callgraph.js';
export { loadSpecs, loadSpecsFromPath, SpecError } from './spec/loader.js';
export { detectEntryPoints, EntryPointError } from './entrypoints/detect.js';
export { runJelly, buildJellyArgs } from './jelly/adapter.js';
export { locateJelly } from './jelly/locate.js';

export interface ReachabilityOptions {
  projectPath: string;
  /**
   * Path to a specs FILE or DIRECTORY (YAML/JSON). A directory loads every spec
   * in it (via `loadSpecsFromPath`). Mutually optional with `specs`: provide
   * exactly one. `specs` wins if both are given.
   */
  specsPath?: string;
  /**
   * Pre-parsed specs. Bypasses `specsPath` — used by callers that already hold
   * validated specs (e.g. the per-package server runner passes a filtered
   * subset), avoiding a temp file round-trip.
   */
  specs?: VulnerableFunctionSpec[];
  /**
   * Select only the specs whose `package` is in this list. Lets the caller point
   * `specsPath` at a whole spec library/directory and pick which package(s) to
   * analyze by name. Applied BEFORE version-gating; empty/undefined = all specs.
   */
  packages?: string[];
  /**
   * App platform: selects entry-point detection + taint source taxonomy.
   * `react-native` (default) or `web`. Omitted → auto-detected from dependencies
   * (react-native/expo → RN; react-dom/next/remix → web; else RN).
   */
  platform?: Platform;
  /** Override entry points (paths relative to project or absolute). */
  entryPoints?: string[];
  /** Explicit Jelly binary. */
  jellyBin?: string;
  /** Jelly analysis timeout (seconds). */
  timeoutSec?: number;
  /** Restrict Jelly to these packages (perf). */
  includePackages?: string[];
  /**
   * Packages that are really part of the APPLICATION, not third-party deps — a
   * micro-frontend shipping its UI as private packages (`@acme/*`). The app module
   * closure DESCENDS into these, so their files are analyzed and — since the closure
   * also feeds the taint pass's `appFiles` — their user-input sources and vulnerable
   * sinks become visible. Without it a shell app (pages that only wrap a private
   * package) has all its real code behind the dependency boundary and looks to have
   * no sources at all, leaving every finding `unknown`.
   *
   * Deliberately SEPARATE from `includePackages`: that one is Jelly's analysis scope
   * and the server fills it automatically with the vulnerable package's dependency
   * path, which must NOT drag those deps into the app closure.
   */
  appPackages?: string[];
  /**
   * package.json scripts that run in PRODUCTION (`--runtime-scripts`, the project's
   * runtime scripts): their entry files join the app's entry points. Every other
   * script is an npm-script context, reported beside the verdict and never in it.
   */
  runtimeScripts?: string[];
  /** Directories a backend serves beyond the build output (`--served-dir`): followed by the load closure. */
  servedDirs?: string[];
  /**
   * Full mode: descend into ALL dependencies (analyze node_modules). It is the
   * only scope whose `reducedAnalysis` is false, i.e. the only one that lets the
   * CALL GRAPH emit `not-reachable`.
   *
   * LIBRARY/TEST ONLY — deliberately not exposed on any surface (no CLI flag, no
   * web action) because it cannot deliver that in practice. Measured: with the
   * shipped defaults Jelly hits the `--approx` budget on the whole tree, returns
   * a partial graph and sets `truncated` → `reducedAnalysis` → the very verdict
   * it exists for collapses to `unknown` anyway (verdicts came out IDENTICAL to
   * the per-package run at 2.8-9x the memory); with approx off it OOM'd at 8.8 GB
   * on a mid-size web app. Scoping it to the provably-loadable closure (32 of
   * 1398 packages) OOM'd too — the cost is the code volume of the big UI packages,
   * not the package count.
   *
   * DEFAULT (fullMode unset): analyze only the app's own source (Jelly
   * `--ignore-dependencies`). Vulnerable-API matching still works (the `<pkg>`
   * access path comes from the import string), at a fraction of the memory and
   * without needing node_modules. The analysis is reduced, so `not-reachable`
   * collapses to `unknown` — except for the sound static load-closure proof,
   * which is what earns `not-reachable` in practice. An explicit
   * `includePackages` narrows to those deps.
   */
  fullMode?: boolean;
  /** Bound Jelly's points-to fixpoint (--max-indirections). */
  maxIndirections?: number;
  /**
   * The caller closure behind `includePackages` was CAPPED by the caller
   * (`analysisScope`): `size` packages analysed out of `size + dropped`, cap
   * `cap`. The run is then reduced — a dropped caller may be the one that
   * matters — so "no path" reads `unknown`, never `not-reachable`, and the report
   * says so (`scope`, `reducedReason: 'caller-closure-capped'`).
   */
  scopeCap?: { cap: number; size: number; dropped: number };
  /**
   * Framework invocation models (`framework/registry.ts`): synthetic call-graph
   * edges for callbacks a framework invokes but JavaScript never calls — a React
   * Native `onPress` handler, a registered root component. Without them the BFS
   * stops at the framework boundary and the finding falls to `used-in-app`.
   *
   * ON by default. Edges only ADD reachability, so they cannot manufacture a
   * false `not-reachable`; set `false` to analyze with Jelly's call graph exactly
   * as produced (used by tests that assert the un-modelled behaviour).
   */
  frameworkModels?: boolean;
  /**
   * Enable Jelly's approximate interpretation (`--approx`) to resolve dynamic
   * require/property access and patch the call graph — improves recall on
   * dynamic code (e.g. React Native). Over-approximation-safe. Used by deep
   * analyze; heavier, so opt-in.
   */
  approx?: boolean;
  /**
   * Wall-clock budget (seconds) for the `--approx` pass. Approx force-executes
   * library code and can run for a very long time on a large app closure; when
   * it exceeds this, the analysis falls back to a fast, sound no-approx run.
   * Only applies when `approx` is on. Undefined = unbounded (library/test default).
   */
  approxTimeoutSec?: number;
  /**
   * Per-module watchdog (seconds) inside the `--approx` pass
   * (`--approx-module-timeout`). **0 disables it**; undefined keeps Jelly's own
   * default (`DEFAULT_APPROX_MODULE_TIMEOUT_SEC`). Bounds ONE wedged file, which
   * the phase budget structurally cannot — see `RunJellyOptions`.
   */
  approxModuleTimeoutSec?: number;
  /**
   * Abort the analysis. On abort the running Jelly subprocess (and its detached
   * approx grandchild) is killed and `runReachability` throws — used to cancel a
   * deep-analysis job without leaving orphaned, CPU-burning processes.
   */
  signal?: AbortSignal;
  /**
   * Enable the taint (data-flow) pass: after computing verdicts, check whether
   * user input can reach the vulnerable call's argument (a second, app-only
   * Jelly analysis over the value-flow graph). Only runs for actionable findings
   * (`reachable`/`used-in-app`). Augments each finding with `taint`; never
   * downgrades a verdict (over-approximation contract).
   */
  taint?: boolean;
  /**
   * Opt-in (requires `taint`): also treat network RESPONSES (`fetch().json()`,
   * axios `.data`/`{ data }`) as user-input sources, under the
   * `react-native:network` taxonomy. Aligns with the CVE library (parsers, tar,
   * form-data consume downloaded data) but broadens the confirmed cut, so it is
   * off by default. Over-approximation-safe (only adds `reaches`).
   */
  networkSources?: boolean;
  /** Opt-in (`--navigation-sinks`): report user input reaching location.href / assign / replace / window.open. */
  navigationSinks?: boolean;
  storageSources?: boolean;
  /** A script-context pass (phase B): detect argv / env / file-read / stdin sources too. */
  scriptSources?: boolean;
  /**
   * OPT-IN wall-clock budget (seconds) for the taint value-flow solve. Default
   * (undefined / 0) is UNBOUNDED — a full fixpoint, so no source→sink flow (and
   * thus no exploitable) is ever dropped for speed. Set a value only to knowingly
   * trade completeness for speed; truncation is then surfaced (`taint.truncated`).
   */
  taintTimeoutSec?: number;
  /**
   * Value-flow SCOPE for the taint pass (`--taint-scope`). `auto` (default, also
   * when undefined — see `resolveTaintScope`): descend into the packages holding the
   * matched calls plus the vulnerable packages' prod dependency paths — catches user
   * input flowing THROUGH a dependency into a dep-internal vulnerable call; uses the
   * Jelly backend and needs `node_modules`. `include-packages` is its deprecated
   * alias. `app-only`: app closure only (fast, bounded, in-house backend). `full`:
   * all deps.
   */
  taintScope?: 'auto' | 'app-only' | 'include-packages' | 'full';
  /**
   * Collect the taint TARGETS but DON'T run the (expensive) value-flow pass — the
   * caller will run ONE shared pass over all packages' targets instead (the CLI
   * per-package orchestrator). The value-flow graph depends only on the app
   * closure (identical across packages) and each advisory's source→sink BFS is
   * independent, so a single shared pass yields byte-identical per-advisory
   * results while running the ~app-sized analysis once, not per package. Requires
   * `taint`. When set, the report carries `deferredTaintTargets` and leaves
   * `taint`/`confirmed` for the caller to fill.
   */
  deferTaint?: boolean;
  /**
   * FUSED analysis: run Jelly ONCE, in-process, and read the call graph, the
   * matches AND the taint value-flow off that single fixpoint — instead of a
   * subprocess for pass 1 plus a second, app-only solve for taint.
   *
   * The payoff is recall, not speed: pass 1's scope already descends into the
   * vulnerable package's dependency path, so the value flow spans dependency code
   * and user input flowing THROUGH a dependency into a dep-internal vulnerable call
   * becomes visible. The default app-only taint pass structurally cannot see that
   * class — it surfaces as `used-in-app`, never `confirmed`.
   *
   * Requires `taint` to be worth anything, and implies the Jelly value-flow backend
   * (the in-house def-use graph is app-only by construction).
   *
   * LIBRARY/TEST ONLY — like `fullMode`, there is no CLI flag and no web action.
   * The `--taint-strategy fused` placement was RETIRED once the shared value-flow
   * artifact (then `shared-dataflow`, now simply the default `shared` placement)
   * delivered the same value flow without running Jelly in this process: fusion
   * gives up the subprocess's two safety properties (its heap is no longer
   * reclaimed by process exit, and a native `--approx` abort — Jelly's proxy
   * reaching `Module._resolveFilename` aborts Node, not a catchable exception —
   * takes THIS process down instead of being absorbed and retried), and it bought
   * ZERO extra confirmations on five real apps. It stays as a seam: one in-process
   * run yields the live `FragmentState` AND the serialized artifact, which is how
   * the dataflow consumer is held to parity with the fixpoint it reproduces.
   */
  fused?: boolean;
  /**
   * DATAFLOW taint: have pass 1 serialize its value-flow graph (Jelly
   * `--dataflow-json`) and build the taint graph from that artifact instead of
   * solving a second fixpoint in THIS process.
   *
   * Same graph and same scope as solving here — measured identical — but the
   * fixpoint lives in the Jelly subprocess and dies with it. That matters where
   * the taint pass shares a process with something that must survive: on the WEB
   * each analysis runs in a forked worker, and hitting V8's cap there aborts the
   * worker, which the UI shows as a failed analysis (the reason
   * `MARABOU_MAX_OLD_SPACE_MB` exists).
   *
   * This is a PER-RUN cost, so it is for callers whose run analyzes ONE package —
   * the server, where one job is one package. The CLI orchestrator analyzes many
   * packages per run and would pay it N times; its default `--taint-strategy
   * shared` exports once for the whole run instead.
   *
   * Requires `taint`; ignored under `deferTaint` (the caller's shared pass runs
   * elsewhere, over its own scope) and under `fused` (the live fixpoint is already
   * the same graph). No artifact ⇒ the pass solves for itself, never an error.
   */
  dataflowTaint?: boolean;
  /**
   * Skip building the call-graph subgraph (`report.callGraph`). The CLI
   * per-package orchestrator sets this because `mergeReachabilityReports`
   * DISCARDS per-package call graphs anyway — so building + serializing +
   * shipping them over IPC is pure waste. The server does NOT set it (its
   * single-package deep-analyze persists the call graph for the UI view).
   */
  skipCallGraph?: boolean;
  /**
   * Build the ENRICHED FLOW GRAPH (`report.flowGraph`): a bounded subgraph of
   * both the call graph and the value flow in which every edge records whether
   * Jelly observed the relation or a Marabou model asserts it.
   *
   * Opt-in and default OFF, like `taint` and `approx`: it costs a walk over both
   * graphs plus the serialized payload over IPC, which a run that will never
   * render it should not pay for. The web turns it on for deep-analyze.
   */
  flowGraph?: boolean;
  /** Lines of source context around each call site (each side). Default 7. */
  contextLines?: number;
  /** Optional progress reporter (CLI supplies an animated one). */
  onProgress?: ProgressReporter;
  /**
   * Pre-resolved app analysis inputs from the per-package orchestrator (Phase 1.2):
   * skip re-detecting entry points, re-walking the app module closure, and
   * re-computing the static load closure when the caller already did so ONCE for
   * the whole scan (each fork otherwise re-walks the identical app graph). These
   * MUST be the app-packages-aware values this call would otherwise compute (same
   * `entryPoints`/`appPackages`) — the orchestrator guarantees it — so the
   * analysis result is unchanged, only faster. `loadClosure` is optional: when
   * absent (only entry/closure precomputed) the load-closure proof is recomputed.
   */
  /**
   * Hand the call graph and the taint pass the files the load closure found
   * loaded, resolved the way the closure resolved them (default ON; `false` is the
   * pre-2026-12-14 behaviour, kept for A/B measurement and `--no-closure-alignment`).
   * The closure reaches files Jelly cannot: through the app's aliases, through
   * every condition of an `exports`/`imports` map, in the source of an unbuilt
   * workspace member, by a pattern `import()`, by a worker URL, a copy rule or a
   * served directory. With this on they are analysed, the requests that lead to
   * them resolve, and the scripts a page starts on its own are roots. It only
   * ADDS files, edges and roots: a path found stays valid, and `not-reachable`
   * never comes from the call graph.
   */
  alignToLoadClosure?: boolean;
  precomputed?: {
    entryPoints: string[];
    analysisEntries: string[];
    loadClosure?: {
      bounded: boolean;
      loadedPackages: Set<string>;
      dynamicLoadBlockers?: string[];
      bundleRuleOff?: string;
      boundedNote?: string;
      unresolved?: string[];
      unresolvedPackages?: { pkg: string; count: number; expected?: string }[];
      frameworkRuntime?: Set<string>;
      /** Why each `frameworkRuntime` package was force-added (see load-closure.ts). */
      frameworkRuntimeWhy?: Record<string, string>;
      /** The API-usage probe collected for the run's specs (see analysis/api-usage-probe.ts). */
      apiUsage?: ApiUsageIndex;
    };
    /** The closure's `alignment`, computed once by the orchestrator (see `alignToLoadClosure`). */
    alignment?: ClosureAlignment;
    platform: Platform;
    /** Lockfile name→versions, computed once by the orchestrator (audit B3). */
    installedVersions?: Map<string, string[]>;
    /** Framework features, computed once by the orchestrator (audit B3). */
    projectFeatures?: ProjectFeatures;
  };
}

/** Default Jelly time budget (seconds) applied in the default app-only mode. */
const DEFAULT_SCALABLE_TIMEOUT_SEC = 300;

/**
 * Default budget (seconds) for the `--approx` pass on the surfaces that enable
 * approx (CLI + server). Approx force-execution is CPU-bound and can run for a
 * very long time on a large closure; past this we fall back to no-approx. Shared
 * so the CLI flag and the web setting default to the same value.
 */
export const DEFAULT_APPROX_TIMEOUT_SEC = 300;

/**
 * Jelly's own default for the per-MODULE approx watchdog
 * (`--approx-module-timeout`), re-exported rather than restated: it is the value
 * that applies when Marabou passes no option at all, so a literal here would go
 * stale the moment the fork changed it and every help string and UI label would
 * quietly lie. Used ONLY for text — the engine still selects it by OMITTING the
 * option, never by passing this number.
 */
export const DEFAULT_APPROX_MODULE_TIMEOUT_SEC = JELLY_DEFAULT_APPROX_MODULE_TIMEOUT_SEC;

/**
 * Default bound on Jelly's points-to fixpoint for the WEB surface.
 *
 * Jelly's memory scales with the fixpoint, and on a large app closure that solve
 * is what exhausts the heap. Measured on a micro-frontend whose `--app-packages`
 * closure is 2772 files: unbounded it died at the cap (10 602 MB against 10 240,
 * and raising the cap to 12 288 only moved the peak to 12 756 — the peak tracks
 * the cap), while `--max-indirections 3` COMPLETED at 9 928 MB.
 *
 * 3 is a measurement, not a guess, and the cost of it was measured too: on the
 * reference app (81 findings / 39 confirmed, the corpus's richest taint) the
 * bounded run is IDENTICAL — same verdicts, same confirmed, same `taint.status`
 * on all 81 findings.
 *
 * Bounding only REMOVES call-graph edges, so it can downgrade a verdict but never
 * manufacture a false "safe"; `analysisReduced` already accounts for it (see the
 * `reducedAnalysis` computation below), and the web already runs reduced anyway.
 *
 * ONE default for both surfaces (`effectiveMaxIndirections`): the server always
 * applied it, the CLI used to run unbounded, and the 2026-12-02 CLI-vs-web audit
 * traced every taint-level difference between them to that gap. The engine
 * itself still reads "no option" as unbounded — the default is applied by the
 * callers, so a library consumer that passes nothing is not silently bounded.
 */
export const DEFAULT_MAX_INDIRECTIONS = 3;

/**
 * Default cap on a per-package analysis SCOPE (prod path ∪ caller closure, in
 * packages). Measured on 2026-12-03 on the audit's micro-frontend project (lodash
 * under a 28-package charting family, heap 8192 MB): scopes of 2, 4 and 6 ran
 * Jelly at 3.7–3.8 GB; 8 lost the approx attempt and finished without it at
 * 7.6 GB; 10 and above died at the cap. Every corpus case has a scope of 3 or
 * fewer, so 6 caps none of them. 0 = no cap. Shared by the CLI
 * (`--max-scope-packages`) and the server (`projects.max_scope_packages`).
 */
export const DEFAULT_MAX_SCOPE_PACKAGES = 6;

/** Same precedence as `effectiveMaxIndirections`: request > stored > default; 0 = no cap (undefined). */
export function effectiveMaxScopePackages(
  requested: number | undefined,
  stored: number | null | undefined = undefined,
): number | undefined {
  const chosen =
    typeof requested === 'number' && Number.isInteger(requested) && requested >= 0
      ? requested
      : (stored ?? DEFAULT_MAX_SCOPE_PACKAGES);
  return chosen === 0 ? undefined : chosen;
}

/**
 * The fixpoint bound a run uses, resolved the same way on the CLI and the server:
 * an explicit request > the project's stored value (web) > `DEFAULT_MAX_INDIRECTIONS`.
 * **0 means UNBOUNDED** and is spelled by returning `undefined`, because that is
 * what `runReachability` reads as "no bound"; passing 0 through would bound the
 * fixpoint at zero rounds. Every test is `>= 0`, never truthiness: 0 is a value.
 */
export function effectiveMaxIndirections(
  requested: number | undefined,
  stored: number | null | undefined = undefined,
): number | undefined {
  const chosen =
    typeof requested === 'number' && Number.isInteger(requested) && requested >= 0
      ? requested
      : (stored ?? DEFAULT_MAX_INDIRECTIONS);
  return chosen === 0 ? undefined : chosen;
}

/**
 * A SUGGESTED wall-clock budget (seconds) for the taint value-flow solve, for a
 * caller that OPTS IN to bounding it (`taintTimeoutSec`). NOT applied by default:
 * the taint solve runs unbounded so it never drops a real source→sink flow (a
 * bound could miss an exploitable — a false negative we refuse). The taint pass
 * is a SECOND in-process Jelly analysis over the whole app closure and dominates
 * a large scan (~25min / 90% on a ~1400-file micro-frontend), so the perf work
 * eliminates its REPETITION (shared pass) rather than truncating it.
 */
export const DEFAULT_TAINT_TIMEOUT_SEC = 300;

/** Shown when --full-mode is used, explaining the memory cost. */
const FULL_MODE_DISCLAIMER =
  'full mode: Jelly will descend into every dependency in node_modules. Its ' +
  'points-to analysis grows super-linearly with the amount of code analyzed, so ' +
  'large dependency trees (especially React Native, which pulls in the whole ' +
  'framework) can require many GB of RAM and may run out of memory. The default ' +
  'mode analyzes only your app source (matching vulnerable APIs at their call ' +
  'sites) and avoids this. Full mode also requires node_modules to be installed.';

/** A reachability finding enriched with spec metadata. */
export interface ReachabilityFindingFull extends ReachabilityFinding {
  /** Whether the framework feature this advisory needs is enabled in the project (Next.js exposure checks). */
  exposure?: FindingExposure;
  /** This advisory's verdict per npm script — beside the app-runtime verdict, never in it. */
  contexts?: FindingContext[];
  aliases: string[];
  vulnerableSymbol?: string;
  /** Rich CVE/advisory prose from the spec (`description`), surfaced verbatim. */
  description?: string;
  versionRange: string;
  /** Installed versions of the package found in the lockfile. */
  installedVersions: string[];
  /** Source snippets around the vulnerable call site(s), when locatable. */
  codeContext?: CodeSnippet[];
  /** Call-graph node ids (fn indices) of the vulnerable call sites. */
  targetNodeIds?: number[];
  /** Call-graph node ids along the traced entry→call-site evidence path. */
  evidenceNodeIds?: number[];
  /**
   * Data-flow (taint) result, when the taint pass ran for this finding. Answers
   * "does user input reach the vulnerable argument?" — augments, never
   * overrides, the reachability verdict.
   */
  taint?: TaintFindingInfo;
  /**
   * Derived high-precision flag (see `confirmed.ts`): user input reaches a
   * vulnerable call in app code — `taint.status === 'reaches'` AND the sink
   * ships (`verdict` is `reachable` or `used-in-app`). The default CLI/web view
   * surfaces only confirmed findings.
   */
  confirmed: boolean;
  /**
   * PACKAGE-LEVEL / informational detection (see `specIsInformational`): the
   * spec matches by presence (`import`/`read`/`component`), not a taint-traceable
   * `call` sink, so this finding can be reachability-classified but taint can
   * never CONFIRM it. Presentation flag — separates these from exploitable-flow
   * findings; does not affect the verdict. Always `false` for the DOM-XSS finding.
   */
  informational: boolean;
  /** The framework feature this finding's relevance is gated on (`requiresFeature`). */
  requiresFeature?: ProjectFeature;
  /**
   * NOT APPLICABLE: a `requiresFeature` advisory whose feature is confidently absent
   * from the project (e.g. a Next.js middleware CVE with no `middleware.ts`). The
   * finding is kept for transparency but sits outside the relevant cut. Never set
   * when detection couldn't run (over-approximation-safe).
   */
  notApplicable?: boolean;
}

export interface ReachabilityReport {
  project: string;
  generatedAt: string;
  entryPoints: string[];
  /**
   * The project's npm-script contexts (attached by the CLI and the server, never
   * by the engine): each package.json script with its own static load closure.
   */
  contexts?: ReportContext[];
  /** Exposure outcomes over the findings that carry one (attached by the surfaces). */
  exposure?: ExposureSummary;
  /** Warnings from script detection (a server-looking script, an unknown runtime script). */
  scriptWarnings?: string[];
  /** The advisories some script does not prove unreachable (the CLI summary's npm-scripts block). */
  scriptExposure?: ScriptExposure[];
  /**
   * How Jelly's scope was set:
   *  - `ignore-deps` (default): only the app's own source analyzed (no descent).
   *  - `full`: all dependencies analyzed (--full-mode).
   *  - `include-packages`: only the listed dependencies analyzed.
   */
  scopeMode: 'ignore-deps' | 'full' | 'include-packages';
  /**
   * True when the analysis was reduced (scope-limited, bounded, or truncated),
   * meaning `not-reachable` was collapsed to `unknown` to stay sound.
   */
  analysisReduced: boolean;
  /** The effective --analyze-packages list, when scoped to specific packages. */
  includedPackages?: string[];
  jelly: {
    analysisErrors: number;
    analysisWarnings: number;
    reachablePackages: number;
    /** Unresolved dynamic calls in reachable code (over-approximation signal). */
    reachableUnresolvedCalls: number;
    /** True if Jelly stopped early on its time budget (partial call graph). */
    truncated: boolean;
    /** True if approximate interpretation (`--approx`) was enabled AND ran. */
    approx: boolean;
    /**
     * True when `--approx` was REQUESTED but had to be dropped: it crashed or
     * blew its time budget, and the analysis fell back to a plain static run.
     *
     * Surfaced explicitly (CLI summary + web) rather than inferred from
     * `approx: false`, which cannot distinguish "not requested" from "requested
     * and failed". The fallback is sound — approx only ADDS call-graph edges, so
     * nothing is hidden — but recall on dynamic code is reduced, and an analyst
     * comparing two runs must be able to see that it happened.
     */
    approxDropped: boolean;
    /**
     * WHY approx was dropped. The remedies are opposite — `os-oom` must NOT be
     * answered by raising the heap cap, which is exactly what a bare
     * "out of memory" would suggest — so the cause is carried, not inferred.
     */
    approxDroppedReason?: 'timeout' | 'heap-pressure' | 'heap-cap' | 'os-oom' | 'native-abort' | 'silent-exit' | 'unknown';
    /**
     * The points-to fixpoint bound this run used (`--max-indirections`): a number,
     * `null` for unbounded, absent when no Jelly run took place (a Jelly-less
     * fast path). Printed by both surfaces so two runs can be compared on it.
     */
    maxIndirections?: number | null;
  };
  /**
   * The per-package scope this run analysed (prod path ∪ caller closure) and the
   * cap applied to it, when the caller computed one. Printed on both surfaces.
   */
  scope?: { size: number; cap: number | null; capped: boolean; dropped: number };
  /** Why `analysisReduced` is true when a reason beyond scope/bound/timeout applies. */
  reducedReason?: 'caller-closure-capped';
  specCount: number;
  /** Specs whose package+version actually applies to this project. */
  applicableSpecCount: number;
  summary: Record<Verdict, number>;
  /**
   * Confirmed-exploitable count: findings where user input reaches a vulnerable
   * call in app code (taint `reaches` AND verdict `reachable`/`used-in-app`).
   * The default CLI/web presentation focuses on these; the CI gate (exit 3)
   * fires when this is > 0.
   */
  confirmedCount: number;
  findings: ReachabilityFindingFull[];
  /** A focused, navigable subgraph around the reachable vulnerable call sites. */
  callGraph?: SerializedCallGraph;
  /**
   * The enriched flow graph: Jelly's two graphs plus what Marabou added to each,
   * with the technique behind every addition. Present only when requested.
   */
  flowGraph?: EnrichedFlowGraph;
  /** Taint (data-flow) pass metadata, present when `--taint` was enabled. */
  taint?: {
    enabled: true;
    /**
     * How deep the value-flow pass looked (`taintScope`, defaulting to
     * `app-only`). PROVENANCE: a `no-path` from the app-only pass says nothing
     * about a sink INSIDE a dependency, while one from a deep scope does — the
     * surfaces show it so an analyst can tell the two apart instead of
     * re-running the expensive pass blindly.
     */
    scope: 'auto' | 'app-only' | 'include-packages' | 'full';
    /**
     * Which value-flow engine built the graph (provenance, alongside `scope`).
     * Absent when the pass never got that far (an engine-level error) or when
     * merged sub-reports disagree.
     */
    backend?: TaintBackend;
    /** User-input sources detected in the app source. */
    sourcesDetected: number;
    /** Detected sources that did not map to a value-flow var (a mapping gap). */
    sourcesUnresolved?: number;
    /** App files that could not be parsed for sources (surfaced, not silent). */
    filesSkipped?: number;
    /** How many findings the taint pass concluded `reaches` for. */
    reaches: number;
    /**
     * The value-flow solve hit its time budget → partial graph (surfaced, not
     * silent): `reaches`/confirmed are a lower bound, never a false verdict.
     */
    truncated?: boolean;
    /** Engine-level failure message, if the pass could not run. */
    error?: string;
  };
  /**
   * Present only under `deferTaint`: the taint targets this (per-package) run
   * collected but did NOT trace. The orchestrator gathers these across every
   * package and runs ONE shared value-flow pass, then fills `taint`/`confirmed`.
   */
  deferredTaintTargets?: TaintAdvisoryInput[];
}

/**
 * Attach a taint (data-flow) pass to `findings`: run the value-flow analysis for
 * `targets`, set each finding's `taint`, add the built-in DOM-XSS finding (web),
 * and return the taint meta. Extracted so BOTH the inline per-run path and the
 * per-package orchestrator's SINGLE shared pass use the exact same attach logic —
 * guaranteeing the shared pass is byte-identical to running it per package.
 * Mutates `findings` (taint + DOM-XSS) and `summary` (DOM-XSS). Does NOT set
 * `confirmed`; the caller derives it afterward (taint may have just landed).
 */
export async function applyTaintPass(
  findings: ReachabilityFindingFull[],
  targets: TaintAdvisoryInput[],
  summary: Record<Verdict, number>,
  opts: {
    projectPath: string;
    appFiles: string[];
    platform: Platform;
    networkSources: boolean;
    navigationSinks?: boolean;
    storageSources?: boolean;
    scriptSources?: boolean;
    taintTimeoutSec: number;
    contextLines: number;
    taintScope?: 'auto' | 'app-only' | 'include-packages' | 'full';
    taintIncludePackages?: string[];
    /** The load closure's resolutions, for a taint pass that solves with Jelly itself. */
    resolutionMap?: { imports: Record<string, Record<string, string[]>>; sites: Record<string, Record<string, string[]>> };
    /** FUSED: pass 1's retained fixpoint, reused instead of a second solve. */
    fusedFragmentState?: unknown;
    /** DATAFLOW: pass 1's serialized value flow, read instead of a second solve. */
    dataflowArtifact?: string;
    /**
     * Also build the enriched-flow-graph VALUE layer, into `collectFlow`.
     *
     * An out-collector rather than a wider return type: this function returns the
     * taint META, which is persisted as-is, and the layer belongs on
     * `report.flowGraph` instead. Putting it in the return would smuggle a
     * bounded subgraph into a column meant for a handful of counters.
     */
    flowGraph?: boolean;
    collectFlow?: {
      layer?: ValueFlowLayer;
      definition?: DefinitionFlowLayer;
      techniques?: Record<string, TechniqueDescriptor>;
    };
    signal?: AbortSignal;
  },
): Promise<NonNullable<ReachabilityReport['taint']>> {
  const { projectPath, appFiles, platform, networkSources, taintTimeoutSec, contextLines } = opts;
  // Effective depth, recorded on the meta so every surface can tell an app-only
  // `no-path` (which cannot see a dependency-internal sink) from a deep one.
  // Fused reuses pass 1's solve, which descends into the vulnerable package's
  // dependency path — reporting `app-only` there would understate the depth and
  // tell the analyst a `no-path` was blind to dep-internal sinks when it was not.
  const scope =
    opts.fusedFragmentState || opts.dataflowArtifact ? 'auto' : resolveTaintScope(opts.taintScope);
  // Run when there are SCA sinks to check, OR always (the built-in spec-less
  // checks need no CVE'd package — DOM-XSS on web, WebView-injection / URL-open
  // on RN). Both platforms have a built-in sink check, so taint always runs.
  if (!(targets.length > 0 || platform === 'web' || platform === 'react-native')) {
    return { enabled: true, scope, sourcesDetected: 0, reaches: 0 };
  }
  const byId = new Map(findings.map((f) => [f.advisoryId, f] as const));
  try {
    const { analyzeTaint } = await import('./taint/index.js');
    const result = await analyzeTaint({
      projectPath,
      appFiles,
      advisories: targets,
      networkSources,
      ...(opts.scriptSources ? { scriptSources: true } : {}),
      ...(opts.navigationSinks ? { navigationSinks: true } : {}),
      ...(opts.storageSources ? { storageSources: true } : {}),
      platform,
      timeoutSec: taintTimeoutSec,
      ...(opts.taintScope ? { scope: opts.taintScope } : {}),
      ...(opts.taintIncludePackages ? { includePackages: opts.taintIncludePackages } : {}),
      ...(opts.resolutionMap ? { resolutionMap: opts.resolutionMap } : {}),
      ...(opts.fusedFragmentState ? { fusedFragmentState: opts.fusedFragmentState } : {}),
      ...(opts.dataflowArtifact ? { dataflowArtifact: opts.dataflowArtifact } : {}),
      ...(opts.flowGraph ? { flowGraph: true } : {}),
    });
    if (opts.collectFlow) {
      if (result.flowLayer) opts.collectFlow.layer = result.flowLayer;
      if (result.definitionLayer) opts.collectFlow.definition = result.definitionLayer;
      if (result.techniques) opts.collectFlow.techniques = result.techniques;
    }
    if (result.error) {
      for (const t of targets) {
        const f = byId.get(t.advisoryId);
        if (f) f.taint = { status: 'unknown', sources: [], reason: `Taint pass failed: ${result.error}` };
      }
    } else {
      for (const [advisoryId, info] of Object.entries(result.perAdvisory)) {
        const f = byId.get(advisoryId);
        if (f) {
          f.taint = info;
          for (const sink of [...(info.sinks ?? []), ...(info.reviewSinks ?? [])]) {
            sink.code = await extractSnippetAt(sink.file, sink.line, projectPath, contextLines);
          }
        }
      }
    }
    // Built-in DOM-XSS: a spec-less finding when user input reaches a DOM sink.
    if (result.domXss?.status === 'reaches') {
      for (const sink of [...(result.domXss.sinks ?? []), ...(result.domXss.reviewSinks ?? [])]) {
        sink.code = await extractSnippetAt(sink.file, sink.line, projectPath, contextLines);
      }
      findings.push({
        advisoryId: 'MARABOU-DOM-XSS',
        package: '<dom>',
        verdict: 'used-in-app',
        reason:
          'A DOM-XSS sink (innerHTML / dangerouslySetInnerHTML / eval / document.write) in the ' +
          'app is reached by user input — see the data flow. No sanitizer model: confirm the ' +
          'value is escaped (e.g. DOMPurify) before it is written.',
        targets: [],
        aliases: ['CWE-79'],
        vulnerableSymbol: 'DOM cross-site scripting (untrusted HTML/JS sink)',
        versionRange: '',
        installedVersions: [],
        taint: result.domXss,
        // Reached only from stored data → review level, not confirmed.
        confirmed: result.domXss.trust !== 'stored',
        informational: false,
      });
      summary['used-in-app']++;
    }
    // Built-in RN sinks: spec-less findings (WebView JS injection / URL open) — the
    // RN analog of DOM-XSS. One synthetic finding per reaching sink class.
    const RN_SINK_META = {
      'webview-inject': {
        advisoryId: 'MARABOU-RN-WEBVIEW-INJECT',
        package: '<webview>',
        cwe: 'CWE-94',
        symbol: 'WebView JavaScript injection (untrusted injectJavaScript payload)',
      },
      'web-navigation': {
        advisoryId: 'MARABOU-DOM-NAVIGATION',
        package: '<dom>',
        cwe: 'CWE-601',
        symbol: 'Navigation to an untrusted URL (open redirect / javascript: URL)',
      },
      'open-url': {
        advisoryId: 'MARABOU-RN-OPEN-URL',
        package: '<linking>',
        cwe: 'CWE-601',
        symbol: 'Untrusted URL open (open-redirect / arbitrary scheme)',
      },
    } as const;
    for (const rs of result.rnSinks ?? []) {
      if (rs.info.status !== 'reaches') continue;
      for (const sink of rs.info.sinks ?? []) {
        sink.code = await extractSnippetAt(sink.file, sink.line, projectPath, contextLines);
      }
      const meta = RN_SINK_META[rs.kind];
      findings.push({
        advisoryId: meta.advisoryId,
        package: meta.package,
        verdict: 'used-in-app',
        reason: rs.info.reason,
        targets: [],
        aliases: [meta.cwe],
        vulnerableSymbol: meta.symbol,
        versionRange: '',
        installedVersions: [],
        taint: rs.info,
        confirmed: true,
        informational: false,
      });
      summary['used-in-app']++;
    }
    const reaches = findings.filter((f) => f.taint?.status === 'reaches').length;
    // Surface detection gaps (never silent).
    if (result.filesSkipped)
      logger.warn(`taint: ${result.filesSkipped} app file(s) could not be parsed for user-input sources`);
    if (result.sourcesUnresolved)
      logger.warn(`taint: ${result.sourcesUnresolved} detected source(s) did not map to a value-flow var`);
    if (result.truncated)
      logger.warn(
        'taint: value-flow solve hit its time budget — partial graph; confirmations are a ' +
          'lower bound (raise taintTimeoutSec / pass 0 for a full solve).',
      );
    return {
      enabled: true,
      scope,
      ...(result.backend ? { backend: result.backend } : {}),
      sourcesDetected: result.sourcesDetected.length,
      ...(result.sourcesUnresolved !== undefined ? { sourcesUnresolved: result.sourcesUnresolved } : {}),
      ...(result.filesSkipped !== undefined ? { filesSkipped: result.filesSkipped } : {}),
      reaches,
      ...(result.truncated ? { truncated: true } : {}),
      ...(result.error ? { error: result.error } : {}),
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    logger.warn(`Taint pass could not run: ${message}`);
    for (const t of targets) {
      const f = byId.get(t.advisoryId);
      if (f) f.taint = { status: 'unknown', sources: [], reason: `Taint pass failed: ${message}` };
    }
    return { enabled: true, scope, sourcesDetected: 0, reaches: 0, error: message };
  }
}

/**
 * Stage 2 orchestration: load specs → version-gate against the lockfile →
 * detect entry points → run Jelly (call graph + vuln pattern matching) →
 * compute per-advisory reachability verdicts.
 */
export async function runReachability(options: ReachabilityOptions): Promise<ReachabilityReport> {
  // Every phase this engine announces is also a timed step in the scan log,
  // attributed to the engine and to how it ran. Wrapping once here (rather than
  // logging at each `phase()` call) keeps the log and the progress display from
  // drifting, and captures phases added later for free.
  const progress = loggedProgress(options.onProgress ?? noopProgress, {
    actor: ACTOR.reachability,
    how: HOW.inProcess,
  });
  // Canonical (symlink-free): see `util/paths.ts` for why every path the engine
  // compares must be in the same form as the module resolver's answers.
  const projectPath = await canonicalPath(options.projectPath);

  progress.phase('Selecting the vulnerable-function specs to check');
  const loaded = options.specs ?? (await loadSpecsFromPath(requireSpecsPath(options.specsPath)));
  // Select by package name when requested (e.g. a specs DIRECTORY + --package-specs).
  const specs =
    options.packages && options.packages.length > 0
      ? loaded.filter((s) => options.packages!.includes(s.package))
      : loaded;
  if (options.packages?.length && specs.length === 0) {
    const available = [...new Set(loaded.map((s) => s.package))].sort();
    logger.warn(
      `--package-specs: no spec matches ${options.packages.join(', ')}. ` +
        `Packages available in the specs source: ${available.join(', ') || '(none)'}.`,
    );
  }
  // Guard-rail: `--analyze-packages` is a Jelly SCOPE knob, not spec selection.
  // If the user named a package that has specs but didn't pass `--package-specs`, they
  // likely meant to select specs by name. (CLI only — the server passes `specs`.)
  if (
    options.specsPath &&
    options.includePackages?.length &&
    !options.packages?.length &&
    options.includePackages.some((p) => loaded.some((s) => s.package === p))
  ) {
    logger.warn(
      `--analyze-packages sets Jelly's analysis SCOPE (which deps to descend into), ` +
        `not which specs run — all ${loaded.length} spec(s) from --specs were loaded. ` +
        `To analyze only certain packages' specs, use: --package-specs ${options.includePackages.join(' ')}`,
    );
  }

  // Installed versions per package, from the lockfile (Stage 1 reuse).
  progress.phase('Version-gating those specs against the installed versions');
  const installedVersions =
    options.precomputed?.installedVersions ?? (await collectInstalledVersions(projectPath));

  // Version-gate: keep specs whose package is installed at an affected version.
  const applicable = specs.filter((spec) =>
    isApplicable(spec, installedVersions.get(spec.package) ?? []),
  );
  logger.debug(`${applicable.length}/${specs.length} specs apply to installed versions.`);

  // Scope/budget derivation. Precedence: include-packages > full-mode > default.
  //  - default (no options): analyze ONLY the app source (Jelly --ignore-dependencies).
  //    Matching still works from import strings, memory stays ∝ app size, and
  //    node_modules isn't needed. Neither CLI path selects it (both name packages).
  //  - `fullMode` (library/test option only — there is no `--full-mode` flag any
  //    more): descend into all dependencies (memory-heavy, needs node_modules).
  //  - `includePackages` (`--analyze-packages`, and every per-package fork):
  //    analyze just those dependencies.
  // Any scope narrowing/bounding makes the analysis "reduced", which the verdict
  // engine uses to avoid false not-reachable (it only removes edges).
  const effectiveInclude = options.includePackages;
  const scopeMode: ReachabilityReport['scopeMode'] =
    effectiveInclude !== undefined ? 'include-packages' : options.fullMode ? 'full' : 'ignore-deps';
  const ignoreDependencies = scopeMode === 'ignore-deps';
  const effectiveTimeout =
    options.timeoutSec ?? (ignoreDependencies ? DEFAULT_SCALABLE_TIMEOUT_SEC : undefined);
  const reducedScope =
    ignoreDependencies || effectiveInclude !== undefined || options.maxIndirections !== undefined;

  // Phase 1.2: reuse the orchestrator's once-per-scan platform/entry resolution
  // when provided (each per-package fork would otherwise redo the identical work).
  const platform = options.precomputed?.platform ?? (await resolvePlatform(projectPath, options.platform));
  let entryPoints: string[];
  if (options.precomputed?.entryPoints) {
    entryPoints = options.precomputed.entryPoints;
  } else {
    progress.phase(`Detecting ${platform} entry points (where execution starts)`);
    try {
      entryPoints = await detectEntryPoints(projectPath, {
        entryPoints: options.entryPoints,
        platform,
      });
      entryPoints = await withRuntimeScriptEntries(projectPath, entryPoints, options.runtimeScripts);
    } catch (err) {
      // No entry point is an ANSWER, not a crash: every applicable advisory is
      // `unknown` (no-entry-points) with the detector's hint. Anything else
      // (an explicit --entry that does not exist is also an EntryPointError, but
      // one the user asked for) still fails loudly.
      if (!(err instanceof EntryPointError) || options.entryPoints?.length) throw err;
      logger.warn(`${err.message} Reporting every applicable advisory as unknown (no entry point).`);
      return noEntryPointsReport(projectPath, specs, applicable, installedVersions, err, scopeMode);
    }
  }

  const summary: Record<Verdict, number> = {
    reachable: 0,
    'used-in-app': 0,
    unknown: 0,
    'not-reachable': 0,
  };

  // No SCA specs to check → return early, UNLESS taint is on, where the built-in
  // spec-less checks still run (DOM-XSS on web, WebView-injection / URL-open on RN).
  if (applicable.length === 0 && !options.taint) {
    return {
      project: projectPath,
      generatedAt: new Date().toISOString(),
      entryPoints,
      scopeMode,
      analysisReduced: reducedScope,
      includedPackages: effectiveInclude,
      jelly: {
        analysisErrors: 0,
        analysisWarnings: 0,
        reachablePackages: 0,
        reachableUnresolvedCalls: 0,
        truncated: false,
        approx: false,
              approxDropped: false,
      },
      specCount: specs.length,
      applicableSpecCount: 0,
      summary,
      confirmedCount: 0,
      findings: [],
    };
  }

  // Full mode is memory-heavy — warn before spending time on it.
  if (scopeMode === 'full') logger.warn(FULL_MODE_DISCLAIMER);

  // node_modules is only needed when we descend into dependencies: Jelly resolves
  // library imports through it. In ignore-deps mode the app-only analysis matches
  // from import strings, so node_modules is not required.
  if (!ignoreDependencies) await ensureNodeModules(projectPath);

  // A script pass also matches patterns that name ANOTHER package (see to-jelly.ts).
  const { vulnFile, idToSpec } = specsToJellyVulnFile(applicable);

  // Analyze the whole app source graph, not just the entry file: Jelly's `.js`
  // module resolver won't follow a JS bootstrap into TS app code (e.g. index.js
  // → App.tsx), so we resolve the local module closure ourselves and hand every
  // app source file to Jelly. The reachability BFS still roots at `entryPoints`.
  // `--app-packages` makes the closure DESCEND into packages that are really part of
  // the app (a micro-frontend's private packages), so their code is analyzed and —
  // since this list also feeds the taint pass's `appFiles` — their sources and sinks
  // become visible. See `appPackages`.
  const timer = phaseTimer();
  timer.reset();
  let analysisEntries: string[];
  if (options.precomputed?.analysisEntries) {
    // Phase 1.2: the orchestrator resolved this exact (app-packages-aware) closure
    // once for the whole scan — skip the per-fork re-walk of the app module graph.
    analysisEntries = options.precomputed.analysisEntries;
  } else {
    progress.phase('Resolving the app module closure (the files Jelly will analyze)');
    analysisEntries = await resolveAppModuleClosure(
      entryPoints,
      projectPath,
      options.appPackages ?? [],
    );
    // Worker scripts start on their own: root the call graph at them too.
    entryPoints = await withWorkerEntries(entryPoints, analysisEntries);
  }
  const inPackages = options.appPackages?.length
    ? analysisEntries.filter((f) => f.includes(`${path.sep}node_modules${path.sep}`)).length
    : 0;
  logger.debug(
    `Analyzing ${analysisEntries.length} app source file(s) from ${entryPoints.length} entry point(s)` +
      (inPackages > 0 ? ` (${inPackages} inside ${options.appPackages!.join(', ')}).` : '.'),
  );

  // Align the call graph with the load closure (see `alignToLoadClosure`). The
  // closure is computed from the app's own files, BEFORE they are extended, so its
  // answer is the one every other path computes.
  let earlyClosure: LoadClosure | null = null;
  let alignment: ClosureAlignment | undefined;
  if (options.alignToLoadClosure !== false) {
    alignment = options.precomputed?.alignment;
    if (!alignment && !options.precomputed?.loadClosure && analysisEntries.length > 0) {
      progress.phase('Walking the load closure (which files load, and how each import resolves)');
      try {
        earlyClosure = await computeLoadClosure(analysisEntries, projectPath, { apiProbe: apiProbeFor(idToSpec.values()), platform, hasRuntimeScripts: !!options.runtimeScripts?.length, ...(options.servedDirs?.length ? { servedDirs: options.servedDirs } : {}) });
        alignment = earlyClosure.alignment;
      } catch (err) {
        logger.debug(`Load closure failed before the call graph (${err instanceof Error ? err.message : String(err)}) — no alignment.`);
      }
    }
  }
  if (alignment) {
    const known = new Set(analysisEntries);
    const extra = [...new Set([...alignment.files, ...alignment.roots])].filter((f) => !known.has(f));
    const roots = alignment.roots.filter((f) => !entryPoints.includes(f));
    if (extra.length > 0) analysisEntries = [...analysisEntries, ...extra];
    if (roots.length > 0) entryPoints = [...entryPoints, ...roots];
    const mapped = Object.keys(alignment.imports).length + Object.keys(alignment.sites).length;
    if (extra.length > 0 || roots.length > 0 || mapped > 0)
      logger.debug(
        `Load-closure alignment: ${extra.length} more file(s) analysed, ${roots.length} more root(s) ` +
          `(scripts started by URL, copied or served), resolutions for ${mapped} importing file(s).`,
      );
  }

  timer.mark(`resolve app closure (${analysisEntries.length} files)`);
  // Ask pass 1 to serialize its value flow so the taint pass can read it instead
  // of solving again. Only when the taint pass actually runs HERE — under
  // `deferTaint` the caller's shared pass has its own scope, and a fused run
  // already holds the live fixpoint, so the artifact would be written (tens of MB,
  // seconds of export) and never read.
  // NOT under app-only: that scope is served by the in-house def-use engine, and
  // handing it an artifact would silently swap the engine the caller opted down to.
  // NOT under `full` either (isDeepTaintScope is true only for `auto`): a full-scope
  // taint pass descends into EVERY dependency, so pass 1's bounded artifact would be
  // strictly narrower than the graph it replaces — that could LOSE a flow, which is
  // the one direction this must never take.
  const wantDataflowArtifact =
    Boolean(options.dataflowTaint) &&
    Boolean(options.taint) &&
    !options.deferTaint &&
    !options.fused &&
    isDeepTaintScope(options.taintScope);
  const dataflowDir = wantDataflowArtifact
    ? await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-dataflow-'))
    : undefined;
  // The artifact runs to tens of megabytes, so it goes as soon as the taint pass
  // is done with it. The exit hook covers the paths that never get there (a throw
  // in between, a cancelled run).
  const cleanupDataflow = dataflowDir
    ? () => rmSync(dataflowDir, { recursive: true, force: true })
    : undefined;
  if (cleanupDataflow) process.once('exit', cleanupDataflow);
  // Announced AFTER the decision above so the step names what this run actually
  // does. When the artifact is requested, this ONE Jelly run also serializes the
  // value flow — that is where the extra seconds go, and a step that said only
  // "call graph + pattern matching" would send the reader looking elsewhere.
  // Say what this run DECIDES, not just which tool runs: the pass produces the
  // verdict, and the scope it produces it at is the thing an analyst second-guesses.
  const scopeNote = effectiveInclude?.length
    ? `${analysisEntries.length} app file(s) + ${effectiveInclude.length} package(s)`
    : `${analysisEntries.length} app file(s), no dependencies`;
  progress.phase(
    options.fused
      ? `Pass 1 — call graph, vulnerable-API matches AND value flow from one fixpoint over ${scopeNote}`
      : wantDataflowArtifact
        ? `Pass 1 — call graph + vulnerable-API matches over ${scopeNote}, exporting the value flow for taint`
        : `Pass 1 — call graph + vulnerable-API matches over ${scopeNote} (decides the verdict)`,
  );
  const jellyOpts = {
    projectPath,
    entryFiles: analysisEntries,
    vulnFile,
    ...(dataflowDir ? { dataflowJsonPath: path.join(dataflowDir, 'dataflow.json') } : {}),
    jellyBin: options.jellyBin,
    timeoutSec: effectiveTimeout,
    includePackages: effectiveInclude,
    ignoreDependencies,
    ...(alignment ? { resolutionMap: { imports: alignment.imports, sites: alignment.sites } } : {}),
    maxIndirections: options.maxIndirections,
    approx: options.approx,
    approxTimeoutSec: options.approxTimeoutSec,
    approxModuleTimeoutSec: options.approxModuleTimeoutSec,
    signal: options.signal,
  };
  // Fused runs Jelly in THIS process so the fixpoint survives for the taint pass;
  // otherwise pass 1 stays a subprocess whose heap is freed on exit.
  const jelly = options.fused
    ? await runJellyInProcess(jellyOpts)
    : await runJelly(jellyOpts);
  const fusedFragmentState = options.fused
    ? (jelly as { fragmentState?: unknown }).fragmentState
    : undefined;
  timer.mark(`Jelly call-graph + match${options.approx ? ' + approx' : ''}`);

  // Reduced = scope-limited/bounded OR truncated by timeout → collapse
  // not-reachable to unknown in the verdict engine.
  const reducedAnalysis = reducedScope || jelly.truncated || Boolean(options.scopeCap);

  progress.phase('Walking the call graph from the entry points (the reachability verdict)');

  // Versions map for FunctionIdentity: prefer versions Jelly observed, fall back
  // to the lockfile (first installed version per package).
  const versions = new Map<string, string>();
  for (const [name, vs] of installedVersions) if (vs[0]) versions.set(name, vs[0]);
  for (const p of jelly.reachable.packages) versions.set(p.name, p.version);

  // Framework-mediated call edges. A React Native handler is invoked by the
  // runtime across the JSI boundary, so Jelly's call graph has no edge to it and
  // the BFS stops at the component — the enclosing function looks callerless and
  // the finding falls to `used-in-app`. The models in `framework/registry.ts`
  // restore only the edges a framework's own contract guarantees. Best-effort:
  // any failure just leaves the graph as Jelly built it.
  let frameworkEdges: FrameworkEdge[] = [];
  if (options.frameworkModels !== false) {
    try {
      // The declared dependencies GATE the models: a contract that cites React
      // Native's documentation may only speak about a project that HAS React
      // Native. Without this the gate is inert and models match on attribute
      // name alone — measured on formbricks (a Next.js app with zero RN): 59
      // edges attributed to React Native, 58 of them `onValueChange` on Radix
      // `<Tabs>`/`<Select>` wrappers, each citing RN's `Switch` docs.
      //
      // It can only WITHHOLD edges, never add one, so it trades recall for
      // correctness and never the reverse.
      const installed = await readDeclaredDependencies(projectPath);
      frameworkEdges = await scanFrameworkInvocations(
        analysisEntries,
        entryPoints,
        installed,
        projectPath,
      );
    } catch (e) {
      logger.debug(`Framework model scan failed (continuing without it): ${String(e)}`);
    }
    try {
      // Workers: the browser starts the script and delivers its messages.
      frameworkEdges.push(...(await scanWorkerEdges(analysisEntries, [...(await workerEntryFiles(analysisEntries)), ...(alignment?.roots ?? [])], alignment?.wrappers ?? [])));
    } catch (e) {
      logger.debug(`Worker edge scan failed (continuing without it): ${String(e)}`);
    }
  }

  const model = new CallGraphModel(jelly.callGraph, projectPath, versions, frameworkEdges);
  if (frameworkEdges.length > 0) {
    logger.debug(
      `Framework models resolved ${model.frameworkEdgeCount}/${frameworkEdges.length} edge(s) ` +
        'into the call graph.',
    );
  }
  const entryFns = model.entryFunctionIndices(entryPoints);
  if (entryFns.length === 0) {
    logger.warn(
      'No entry function found in the call graph for the given entry points; ' +
        'results will be conservative (verdicts downgraded to unknown).',
    );
  }
  const { reachable, parent } = model.computeReachable(entryFns);

  // Over-approximation ambiguity gate. The genuine danger to a "not-reachable"
  // verdict for a PACKAGE is a load hidden by a DYNAMIC module load
  // (`require`/`import` with a non-literal specifier) — NOT the bulk of Jelly's
  // "unsupported feature" warnings, which are dynamic property/method access and
  // cannot pull in a package. So we gate on the dynamic MODULE-LOAD sites only
  // (Jelly `Unhandled 'require'`/`'import'`), classified to those that could reach
  // an external package (see classifyDynamicLoadSites). We deliberately do NOT
  // gate on zero-callee calls (benign native leaf calls). When no entry root was
  // found, force maximal ambiguity.
  const externalLoadAmbiguity =
    (await classifyDynamicLoadSites(jelly.dynamicLoadSites)).externalCapable;
  const dynamicAmbiguity =
    entryFns.length === 0 ? Number.MAX_SAFE_INTEGER : externalLoadAmbiguity;
  // Informational only (surfaced in the report, not used for gating).
  const reachableUnresolvedCalls =
    entryFns.length === 0 ? -1 : model.reachableUnresolvedCallCount(reachable);

  const reachablePackages = new Set(jelly.reachable.packages.map((p) => p.name));
  const contextLines = options.contextLines ?? DEFAULT_CONTEXT_LINES;

  // SOUND static proof of non-loadability, for the reduced-analysis case only:
  // Jelly's "not loaded" can't emit not-reachable under a reduced scope, but the
  // app's static import/require closure (a superset of the modules actually
  // loaded) can — a bounded closure that omits a package proves nothing reachable
  // loads it. Computed once here and consulted per spec. Skipped in full mode
  // (Jelly's own not-reachable is already trustworthy) and when there is no entry
  // root (dynamicAmbiguity is already maximal → everything stays unknown).
  let staticLoadProof: VerdictContext['staticLoadProof'] = null;
  if (reducedAnalysis && entryFns.length > 0) {
    if (options.precomputed?.loadClosure) {
      // Phase 1.2: the load closure is seed-independent (it descends into
      // node_modules regardless of app-packages), so the orchestrator's single
      // computation is exactly what this fork would produce — reuse it.
      staticLoadProof = options.precomputed.loadClosure;
    } else {
      progress.phase('Proving statically whether the app can load the package at all');
      // The same walk also probes where the specs' member names are spelled —
      // the evidence for the API-absence proof on a package that DOES load.
      // Reuse the walk made before the call graph; `appSourceFiles` there were the app's own files.
      const closure = earlyClosure ?? await computeLoadClosure(analysisEntries, projectPath, { apiProbe: apiProbeFor(idToSpec.values()), platform, hasRuntimeScripts: !!options.runtimeScripts?.length, ...(options.servedDirs?.length ? { servedDirs: options.servedDirs } : {}) });
      // Pass the blockers through: a verdict that cannot name what withheld the
      // proof leaves the reader with a number and no way to act on it.
      staticLoadProof = {
        bounded: closure.bounded,
        loadedPackages: closure.loadedPackages,
        dynamicLoadBlockers: closure.dynamicLoadBlockers,
        ...(closure.bundleRuleOff ? { bundleRuleOff: closure.bundleRuleOff } : {}),
        ...(closure.boundedNote ? { boundedNote: closure.boundedNote } : {}),
        unresolved: closure.unresolved,
        unresolvedPackages: closure.unresolvedPackages,
        frameworkRuntime: closure.frameworkRuntime,
        frameworkRuntimeWhy: closure.frameworkRuntimeWhy,
        ...(closure.apiUsage ? { apiUsage: closure.apiUsage } : {}),
      };
      if (closure.bounded) {
        logger.debug(
          `Static load closure is bounded (${closure.loadedPackages.size} packages, ` +
            `${closure.filesWalked} files) — unloaded packages can be proven not-reachable.`,
        );
      } else {
        logger.debug(
          `Static load closure is UNBOUNDED (${closure.externalDynamicSites} dynamic-external, ` +
            `${closure.unresolved.length} unresolved) — no static not-reachable proof available.`,
        );
      }
    }
  }

  // Accumulate every match function that is reachable, to seed a single focused
  // call-graph subgraph for the whole analysis (the UI navigates it).
  const subgraphTargets = new Set<number>();

  // Advisories whose vulnerable API is actually used in the app (reachable /
  // used-in-app) — the only ones worth a taint pass (they have app-code sinks).
  const taintTargets: TaintAdvisoryInput[] = [];

  // Framework CONVENTIONS the project uses (middleware.ts, 'use server', SSR, app/),
  // for the spec `requiresFeature` relevance gate. Computed once. Over-approximate:
  // only ever DROPS a finding when the feature is confidently absent.
  const projectFeatures =
    options.precomputed?.projectFeatures ?? (await detectProjectFeatures(projectPath, analysisEntries));

  const findings: ReachabilityFindingFull[] = [];
  for (const [jellyId, spec] of idToSpec) {
    const finding = verdictForSpec(jellyId, spec, {
      model,
      matches: jelly.matches,
      reachableSet: reachable,
      parent,
      ambiguityCount: dynamicAmbiguity,
      reachablePackages,
      reducedAnalysis,
      staticLoadProof,
    });
    // Under a capped scope EVERY unknown may be the cap's doing: a "no match"
    // as much as a "no path", since the call site can sit in a dropped caller
    // (lodash under a charting family: the chart packages call it, not the app).
    if (options.scopeCap && finding.verdict === 'unknown') {
      finding.reason +=
        ` The analysis scope was capped at ${options.scopeCap.cap} packages (${options.scopeCap.size} analysed, ` +
        `${options.scopeCap.dropped} caller(s) left out), so a caller that reaches this API may not have been analysed; ` +
        `raise --max-scope-packages (web: the project's scope cap) to widen it.`;
    }
    summary[finding.verdict]++;
    // Source snippets around the actual vulnerable call site(s) (if any matched).
    const codeContext = await extractCodeContext(jelly.matches[jellyId] ?? [], projectPath, contextLines);

    // Call-graph node ids for this finding: the enclosing functions of its
    // matches (targets) and the traced entry→call-site path (evidence).
    const targetFns = model.matchFunctionIndices(jelly.matches[jellyId] ?? []);
    const reachableTargets = targetFns.filter((i) => reachable.has(i));
    // The same site the verdict's evidence path leads to (order-independent).
    const evidenceNodeIds =
      reachableTargets.length > 0
        ? model.pathIndicesTo(chooseTarget(reachableTargets, model, parent), parent)
        : targetFns;
    for (const t of targetFns) if (reachable.has(t)) subgraphTargets.add(t);

    if (
      options.taint &&
      (finding.verdict === 'reachable' || finding.verdict === 'used-in-app')
    ) {
      const matchLocs = jelly.matches[jellyId] ?? [];
      if (matchLocs.length > 0)
        taintTargets.push({
          advisoryId: spec.advisoryId,
          matchLocs,
          apiPatterns: specPatterns(spec),
          sources: spec.sources,
          sinkAliases: spec.sinkAliases,
          returnedSinks: spec.returnedSinks,
        });
    }

    findings.push({
      ...finding,
      aliases: spec.aliases,
      vulnerableSymbol: spec.vulnerableSymbol,
      ...(spec.description ? { description: spec.description } : {}),
      versionRange: spec.versionRange,
      installedVersions: installedVersions.get(spec.package) ?? [],
      // Recomputed after the taint pass attaches `taint` below.
      confirmed: false,
      // A static-load `not-reachable` is a package-presence conclusion (the app
      // cannot load it), not a matched call — informational, exactly as the
      // Jelly-less fast paths report it, so the flag does not depend on which
      // path happened to decide the package.
      informational: finding.provedBy === 'static-load' ? true : specIsInformational(spec),
      ...(spec.requiresFeature ? { requiresFeature: spec.requiresFeature } : {}),
      // A framework-runtime advisory whose required feature is confidently absent →
      // not applicable to this project (kept, but out of the relevant cut).
      ...(featureGatedOut(spec.requiresFeature, projectFeatures) ? { notApplicable: true } : {}),
      ...(codeContext.length > 0 ? { codeContext } : {}),
      ...(targetFns.length > 0 ? { targetNodeIds: targetFns } : {}),
      ...(evidenceNodeIds.length > 0 ? { evidenceNodeIds } : {}),
    });
  }

  // Taint (data-flow) pass: does user input reach the vulnerable argument? A
  // second, app-only Jelly analysis over the value-flow graph, run only for
  // actionable findings. Augments each finding's `taint`; never changes the
  // verdict. Lazy-imported so non-taint runs don't load Jelly's internal API.
  // Cancelled between the Jelly pass and taint? Stop before the (in-process,
  // uninterruptible) taint analysis rather than spend more work on a dead job.
  options.signal?.throwIfAborted();

  timer.mark('verdicts + load-closure proof + snippets');
  // Filled by the taint pass when the flow graph is requested (see applyTaintPass).
  const collectFlow: {
    layer?: ValueFlowLayer;
    definition?: DefinitionFlowLayer;
    techniques?: Record<string, TechniqueDescriptor>;
  } = {};
  let taintMeta: ReachabilityReport['taint'];
  let deferredTaintTargets: TaintAdvisoryInput[] | undefined;
  // `deferTaint` and `fused` are mutually exclusive, and fused wins. Deferring hands
  // the targets to ONE shared, APP-ONLY pass — which would discard the fixpoint this
  // run just built and analyze a NARROWER graph, i.e. pay fusion's cost and get none
  // of its recall. Silently, since both options are individually valid. The shared
  // pass's amortization is the deliberate trade for fusion's dependency-spanning flow.
  const deferTaint = options.deferTaint && !options.fused;
  try {
  if (options.taint && deferTaint) {
    // Defer the value-flow pass: hand the targets up so the orchestrator runs ONE
    // shared pass over every package's targets (see `deferTaint`). Web still
    // defers even with no SCA targets, so the single shared pass can do DOM-XSS.
    deferredTaintTargets = taintTargets;
  } else if (options.taint) {
    if (taintTargets.length > 0 || platform === 'web' || platform === 'react-native')
      progress.phase(
        jelly.dataflowArtifact
          ? 'Pass 2 — tracing user input to the vulnerable argument, from the exported value flow (confirms exploitability)'
          : 'Pass 2 — tracing user input to the vulnerable argument (confirms exploitability)',
      );
    // Deep taint scope: which dependency packages to descend into. Two sources,
    // unioned: (a) the packages that CONTAIN the matched vulnerable call sites — a
    // dep-internal sink (`node_modules/<pkg>/…`) is exactly the transitive-wrapper
    // case; and (b) the applicable packages' prod dependency PATHS (intermediates),
    // so input flowing THROUGH a dependency into a dep-internal call is reachable.
    // `prodPathPackages` is inlined to avoid an index↔per-package import cycle.
    // NOTE this deliberately does NOT add the caller closure that the per-package
    // analysis scope uses (`analysisScopePackages`, see `dep-graph.ts`). The
    // one-path-per-package limitation is the same, but here (a) source (b) already
    // covers the case that matters — a dep-internal sink contributes its OWN package
    // via `pkgOfMatch`, which is exactly the transitive-wrapper shape the caller
    // closure was needed for in the call-graph scope — and (b) deep taint already
    // inflates the value-flow graph 8–21×, so widening it further is a real OOM risk
    // for a narrow gain. Revisit if a missed flow is traced to a path intermediate
    // that holds neither the match nor a `pathInTree` entry.
    let taintIncludePackages: string[] | undefined;
    if (isDeepTaintScope(options.taintScope) && applicable.length > 0) {
      const set = new Set<string>(applicable.map((s) => s.package));
      const NM = `${path.sep}node_modules${path.sep}`;
      const pkgOfMatch = (loc: string): string | undefined => {
        const file = /^(.*):\d+:\d+:\d+:\d+$/.exec(loc)?.[1] ?? loc;
        const i = file.lastIndexOf(NM);
        if (i < 0) return undefined;
        const segs = file.slice(i + NM.length).split(path.sep);
        return segs[0]?.startsWith('@') ? `${segs[0]}/${segs[1]}` : segs[0];
      };
      for (const t of taintTargets)
        for (const loc of t.matchLocs) {
          const p = pkgOfMatch(loc);
          if (p) set.add(p);
        }
      try {
        const { dependencies } = await parseLockfile(projectPath);
        const wanted = new Set(applicable.map((s) => s.package));
        for (const d of dependencies)
          if (wanted.has(d.name) && d.scope === 'prod')
            for (const p of d.pathInTree) if (p !== '<app>') set.add(p);
      } catch {
        /* proceed with match-derived + vuln packages */
      }
      taintIncludePackages = [...set];
    }
    const memGuard = startMemoryWatchdog(
      `the taint pass (--taint-scope ${options.taintScope ?? 'auto'})`,
    );
    try {
    taintMeta = await applyTaintPass(findings, taintTargets, summary, {
      projectPath,
      appFiles: analysisEntries,
      platform,
      networkSources: options.networkSources ?? false,
      ...(options.scriptSources ? { scriptSources: true } : {}),
      ...(options.navigationSinks ? { navigationSinks: true } : {}),
      ...(options.storageSources ? { storageSources: true } : {}),
      // UNBOUNDED by default — see `taintTimeoutSec`; a cap could drop a real
      // flow and miss an exploitable, which we refuse.
      taintTimeoutSec: options.taintTimeoutSec ?? 0,
      contextLines,
      ...(options.taintScope ? { taintScope: options.taintScope } : {}),
      ...(taintIncludePackages ? { taintIncludePackages } : {}),
      ...(alignment ? { resolutionMap: { imports: alignment.imports, sites: alignment.sites } } : {}),
      ...(fusedFragmentState ? { fusedFragmentState } : {}),
      // Present only when pass 1 really wrote it: an approx crash, a timeout or a
      // Jelly without the flag leave nothing, and the taint pass then solves for
      // itself rather than silently analyzing a graph that is not there.
      ...(jelly.dataflowArtifact ? { dataflowArtifact: jelly.dataflowArtifact } : {}),
      ...(options.flowGraph ? { flowGraph: true, collectFlow } : {}),
      ...(options.signal ? { signal: options.signal } : {}),
    });
    } finally {
      memGuard.stop();
    }
  }
  } finally {
    // Tens of megabytes, and the server calls this over and over — so it goes as
    // soon as the taint pass is done with it, on the error path too (which is also
    // what keeps the exit hook from piling up per failed run).
    if (cleanupDataflow) {
      process.removeListener('exit', cleanupDataflow);
      cleanupDataflow();
    }
  }
  if (wantDataflowArtifact && !jelly.dataflowArtifact)
    logger.warn(
      'taint: Jelly produced no value-flow artifact for this run, so the data-flow pass ' +
        'solved its own (same result, in this process). Expected when --approx crashed and ' +
        'was retried, or when the analysis timed out.',
    );
  timer.mark(options.taint ? 'taint (2nd Jelly pass)' : 'taint (skipped)');

  // Derive the confirmed-exploitable flag now that taint (if any) is attached.
  for (const f of findings) f.confirmed = isConfirmed(f);
  const confirmedTotal = confirmedCount(findings);

  // One focused, bounded subgraph around all reachable vulnerable call sites.
  // Skipped when the caller discards it (CLI per-package merge) — see skipCallGraph.
  const callGraph =
    options.skipCallGraph || subgraphTargets.size === 0
      ? undefined
      : model.serializeSubgraph([...subgraphTargets], parent);

  // The ENRICHED FLOW GRAPH — both layers under one envelope.
  //
  // The two layers are assembled here rather than fused at construction because
  // they are produced at different times and, on the CLI's deferred path, in
  // different PROCESSES: the value flow only exists inside `analyzeTaint`, and
  // under `deferTaint` that runs in the orchestrator, where no `CallGraphModel`
  // exists at all. Each layer is therefore independently optional.
  const flowGraph = options.flowGraph
    ? buildEnrichedFlowGraph({
        model,
        targets: [...subgraphTargets],
        parent,
        entryFns,
        frameworkEdgesRequested: frameworkEdges.length,
        valueLayer: collectFlow.layer,
        definitionLayer: collectFlow.definition,
        valueTechniques: collectFlow.techniques,
        backend: taintMeta?.backend,
      })
    : undefined;

  // Deterministic order: reachable first, then unknown, then not-reachable.
  const rank: Record<Verdict, number> = {
    reachable: 0,
    'used-in-app': 1,
    unknown: 2,
    'not-reachable': 3,
  };
  findings.sort(
    (a, b) => rank[a.verdict] - rank[b.verdict] || a.advisoryId.localeCompare(b.advisoryId),
  );

  // Close the last phase so its duration is the phase's, not the whole process's.
  progress.finish({ findings: findings.length, confirmed: confirmedTotal });

  return {
    project: projectPath,
    generatedAt: new Date().toISOString(),
    // Reports never carry an absolute path besides `project` itself.
    entryPoints: entryPoints.map((e) => toReportPath(e, projectPath)),
    scopeMode,
    // A report that consists ONLY of static-load proofs is not reduced: those
    // conclusions rest on the load closure, which the bounded/scoped Jelly run
    // cannot weaken — the same `analysisReduced: false` the fast path reports.
    analysisReduced:
      reducedAnalysis && !(findings.length > 0 && findings.every((f) => f.provedBy === 'static-load')),
    ...(options.scopeCap
      ? {
          scope: { size: options.scopeCap.size, cap: options.scopeCap.cap, capped: true, dropped: options.scopeCap.dropped },
          reducedReason: 'caller-closure-capped' as const,
        }
      : effectiveInclude
        ? { scope: { size: effectiveInclude.length, cap: null, capped: false, dropped: 0 } }
        : {}),
    includedPackages: effectiveInclude,
    jelly: {
      analysisErrors: jelly.analysisErrors,
      analysisWarnings: jelly.analysisWarnings,
      reachablePackages: jelly.reachable.packages.length,
      reachableUnresolvedCalls,
      truncated: jelly.truncated,
      maxIndirections: options.maxIndirections ?? null,
      // approxDropped ⇒ approx was requested but crashed and we fell back to a
      // plain static run, so it did NOT contribute — report it as off, and say
      // so explicitly rather than leaving the analyst to infer it from a missing
      // "approx on".
      approx: Boolean(options.approx) && !jelly.approxDropped,
      approxDropped: Boolean(options.approx) && jelly.approxDropped,
      ...(Boolean(options.approx) && jelly.approxDropped && jelly.approxDroppedReason
        ? { approxDroppedReason: jelly.approxDroppedReason }
        : {}),
    },
    specCount: specs.length,
    applicableSpecCount: applicable.length,
    summary,
    confirmedCount: confirmedTotal,
    findings,
    ...(callGraph ? { callGraph } : {}),
    ...(flowGraph ? { flowGraph } : {}),
    ...(taintMeta ? { taint: taintMeta } : {}),
    ...(deferredTaintTargets ? { deferredTaintTargets } : {}),
  };
}

/** Require that one specs source was provided; return the path or throw. */
function requireSpecsPath(specsPath: string | undefined): string {
  if (!specsPath) {
    throw new MarabouError(
      'No specs provided.',
      'Pass either `specsPath` (a specs file or directory) or `specs` (pre-parsed specs) to runReachability.',
    );
  }
  return specsPath;
}

/** Build packageName -> installed versions from the lockfile. */
export async function collectInstalledVersions(projectPath: string): Promise<Map<string, string[]>> {
  const { dependencies } = await parseLockfile(projectPath);
  const map = new Map<string, string[]>();
  for (const dep of dependencies) {
    let list = map.get(dep.name);
    if (!list) map.set(dep.name, (list = []));
    if (!list.includes(dep.version)) list.push(dep.version);
  }
  return map;
}

/**
 * Ensure `node_modules` is installed. Jelly resolves library imports through it;
 * without it, no library is "loaded", every match fails, and the report would
 * claim "nothing reachable" from a crippled analysis (a false safe). Throw a
 * clear, actionable error instead.
 */
export async function ensureNodeModules(projectPath: string): Promise<void> {
  if (await hasNodeModules(projectPath)) return;
  throw new MarabouError(
    `node_modules not found in ${projectPath}.`,
    'Reachability needs the installed dependencies — Jelly resolves library ' +
      'imports through node_modules. Run `npm install` (or `yarn install`) in the ' +
      'project first; without it every verdict would be a misleading "not loaded".',
  );
}

/**
 * Whether the project's dependencies are installed: `node_modules` in the
 * project directory, or — for a workspace MEMBER, whose dependencies npm/pnpm/
 * yarn hoist to the monorepo root — in a directory between it and its workspace
 * root. Node resolves upward the same way; requiring the folder in the member
 * itself made every member of a hoisted monorepo a hard error (corpus
 * COV-monorepo-workspaces, 2026-12-07).
 */
export async function hasNodeModules(projectPath: string): Promise<boolean> {
  const start = path.resolve(projectPath);
  const root = await findWorkspaceRoot(start).catch(() => start);
  let dir = await fs.realpath(start).catch(() => start);
  for (;;) {
    try {
      if ((await fs.stat(path.join(dir, 'node_modules'))).isDirectory()) return true;
    } catch {
      /* not here */
    }
    if (dir === root) return false;
    const up = path.dirname(dir);
    if (up === dir || !dir.startsWith(root)) return false;
    dir = up;
  }
}

/**
 * A spec applies if the package is installed at a version within its affected
 * range. Over-approximation: if the range is unparseable, the spec is treated
 * as applicable (we never silently drop a potential vulnerability).
 */
export function isApplicable(spec: VulnerableFunctionSpec, installed: string[]): boolean {
  if (installed.length === 0) return false; // package not in the tree at all
  if (!semver.validRange(spec.versionRange)) {
    logger.warn(
      `Spec ${spec.advisoryId}: versionRange "${spec.versionRange}" is not a valid semver range; ` +
        'treating as applicable (over-approximation).',
    );
    return true;
  }
  return installed.some((v) => {
    const coerced = semver.valid(v) ?? semver.coerce(v)?.version;
    return coerced ? semver.satisfies(coerced, spec.versionRange, { includePrerelease: true }) : true;
  });
}

/**
 * Extract source snippets around the vulnerable call site(s). Jelly's match
 * locations are absolute paths; we pick the NARROWEST distinct locations (the
 * actual call expressions, not the enclosing function span), read each file, and
 * return a window of `contextLines` lines on each side. Unreadable files are
 * skipped silently.
 */
async function extractCodeContext(
  matchLocs: string[],
  projectPath: string,
  contextLines: number,
): Promise<CodeSnippet[]> {
  const parsed = matchLocs
    .map((l) => parseLoc(l))
    .filter((p): p is NonNullable<typeof p> => p != null && p.startLine != null)
    // Narrowest span first — that is the call expression, not the whole function.
    .sort((a, b) => spanSize(a) - spanSize(b));

  // Narrowest-first, then drop any candidate whose window would overlap one
  // already picked in the same file (e.g. the enclosing-function span that Jelly
  // reports alongside the call site).
  const picks: typeof parsed = [];
  for (const p of parsed) {
    const overlaps = picks.some(
      (q) => q.fileToken === p.fileToken && Math.abs((q.startLine ?? 0) - (p.startLine ?? 0)) <= contextLines,
    );
    if (overlaps) continue;
    picks.push(p);
    if (picks.length >= MAX_CODE_SITES) break;
  }

  const fileCache = new Map<string, string | null>();
  const snippets: CodeSnippet[] = [];
  for (const p of picks) {
    const abs = p.fileToken;
    let text = fileCache.get(abs);
    if (text === undefined) {
      text = await fs.readFile(abs, 'utf8').catch(() => null);
      fileCache.set(abs, text);
    }
    if (text == null) continue;
    const snip = snippetFromText(text, abs, p, projectPath, contextLines);
    if (snip) snippets.push(snip);
  }
  return snippets;
}

/**
 * Build one snippet from raw file text. A minified bundle (a call site buried in
 * a 27 000-column line) is BEAUTIFIED around the matched span so the report shows
 * readable code; a normal file gets the usual line window.
 */
function snippetFromText(
  text: string,
  abs: string,
  p: { startLine: number | null; startCol: number | null; endLine: number | null; endCol: number | null },
  projectPath: string,
  contextLines: number,
): CodeSnippet | undefined {
  const focus = p.startLine;
  if (focus == null) return undefined;
  const file = displayPath(abs, projectPath);

  if (isMinifiedSource(text, abs)) {
    const startOff = offsetOf(text, focus, p.startCol ?? 1);
    const endOff = offsetOf(text, p.endLine ?? focus, p.endCol ?? (p.startCol ?? 1));
    const region = beautifyAround(text, startOff, endOff);
    const from = Math.max(1, region.focusLine - contextLines);
    const to = Math.min(region.lines.length, region.focusLine + contextLines);
    return {
      file,
      focusLine: region.focusLine,
      startLine: from,
      lines: region.lines.slice(from - 1, to),
      beautified: true,
    };
  }

  const lines = text.split('\n');
  const start = Math.max(1, focus - contextLines);
  const end = Math.min(lines.length, focus + contextLines);
  return { file, focusLine: focus, startLine: start, lines: lines.slice(start - 1, end) };
}

/** Read one source snippet centered on `focusLine` of a display/absolute path. */
async function extractSnippetAt(
  fileRef: string,
  focusLine: number,
  projectPath: string,
  contextLines: number,
): Promise<CodeSnippet | undefined> {
  if (focusLine < 1) return undefined;
  const abs = fromReportPath(fileRef, projectPath);
  const lines = await fs
    .readFile(abs, 'utf8')
    .then((s) => s.split('\n'))
    .catch(() => null);
  if (!lines) return undefined;
  const start = Math.max(1, focusLine - contextLines);
  const end = Math.min(lines.length, focusLine + contextLines);
  return { file: displayPath(abs, projectPath), focusLine, startLine: start, lines: lines.slice(start - 1, end) };
}

function spanSize(p: { startLine: number | null; startCol: number | null; endLine: number | null; endCol: number | null }): number {
  if (p.startLine == null || p.endLine == null) return Number.MAX_SAFE_INTEGER;
  return (p.endLine - p.startLine) * 10000 + ((p.endCol ?? 0) - (p.startCol ?? 0));
}

/** Path relative to the project when it lives under it, else the absolute path. */
function displayPath(abs: string, projectPath: string): string {
  return toReportPath(abs, projectPath);
}

/**
 * Assemble the two layers into one enriched-flow-graph document.
 *
 * The layers are kept SEPARATE inside the envelope, not merged: a node is a
 * function in one and a value in the other, and an edge means "calls" in one and
 * "may flow into" in the other. Jelly's own typings make the same point about
 * its two artifacts — a call may induce value flow, but the relations are not
 * interchangeable. What links them for a reader is `file:line`, not identity.
 */
function buildEnrichedFlowGraph(args: {
  model: CallGraphModel;
  targets: number[];
  parent: Map<number, number>;
  entryFns: number[];
  frameworkEdgesRequested: number;
  valueLayer?: ValueFlowLayer;
  definitionLayer?: DefinitionFlowLayer;
  valueTechniques?: Record<string, TechniqueDescriptor>;
  backend?: string;
}): EnrichedFlowGraph {
  const techniques: Record<TechniqueId, TechniqueDescriptor> = { ...(args.valueTechniques ?? {}) };

  // One source index for both layers: each file is read and parsed once.
  const namer = new FunctionNamer();
  const call =
    args.targets.length > 0
      ? buildCallLayer(args.model, args.targets, args.parent, args.entryFns, techniques, {
          frameworkEdgesRequested: args.frameworkEdgesRequested,
          namer,
        })
      : undefined;
  const dependency =
    args.targets.length > 0
      ? buildDependencyLayer(args.model, args.targets, args.parent, args.entryFns, techniques, { namer })
      : undefined;

  // The stats answer "what did Marabou ADD to Jelly's graphs". The definition
  // layer is a re-reading of the program text, not an addition to either graph —
  // every one of its edges is Marabou's by construction — so counting it would
  // swamp the enrichment numbers with hundreds of `ast-definition` entries.
  const nodes = [...(call?.nodes ?? []), ...(dependency?.nodes ?? []), ...(args.valueLayer?.nodes ?? [])];
  const edges = [...(call?.edges ?? []), ...(dependency?.edges ?? []), ...(args.valueLayer?.edges ?? [])];
  const byTechnique: Record<TechniqueId, number> = {};
  for (const el of [...nodes, ...edges]) {
    for (const p of el.provenance) byTechnique[p.technique] = (byTechnique[p.technique] ?? 0) + 1;
  }

  return {
    version: 1,
    idScope: {
      // Function indices are stable for ONE analysis and variable indices for one
      // solve. Nothing outside this document may join on them, and recording the
      // scope is what makes that checkable rather than folklore.
      epoch: randomUUID(),
      ...(args.backend ? { backend: args.backend } : {}),
    },
    techniques,
    ...(call ? { call } : {}),
    ...(dependency ? { dependency } : {}),
    ...(args.valueLayer ? { value: args.valueLayer } : {}),
    ...(args.definitionLayer ? { definition: args.definitionLayer } : {}),
    stats: {
      jellyNodes: nodes.filter((n) => n.origin === 'jelly').length,
      jellyEdges: edges.filter((e) => e.origin === 'jelly').length,
      marabouNodes: nodes.filter((n) => n.origin === 'marabou').length,
      marabouEdges: edges.filter((e) => e.origin === 'marabou').length,
      byTechnique,
    },
  };
}
