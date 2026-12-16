import type { Platform } from '../platform.js';
import type { ApiUsageIndex } from '../analysis/api-usage-probe.js';
import type { ReachabilityReport, VulnerableFunctionSpec } from '../index.js';

/** Parameters for one isolated per-package reachability analysis. */
export interface PackageAnalysisParams {
  projectPath: string;
  /** The package being analyzed (its findings are keyed to it). */
  package: string;
  /**
   * Jelly `--include-packages` scope: the package plus every package on its
   * prod dependency path (so the import chain app→…→pkg is traced). Bounded per
   * package, which is how "deep analyze" avoids the OOM of full-mode.
   */
  includePackages: string[];
  /**
   * Packages that are part of the APP itself (a micro-frontend's private packages).
   * The app module closure descends into them, so their code is analyzed and their
   * taint sources/sinks are visible. Distinct from `includePackages` above, which is
   * Jelly's scope and is derived from the vulnerable package's dependency path.
   */
  appPackages?: string[];
  /**
   * package.json scripts that run in PRODUCTION (`--runtime-scripts`, the project's
   * runtime scripts): their entry files join the app's entry points. Every other
   * script is an npm-script context, reported beside the verdict and never in it.
   */
  runtimeScripts?: string[];
  /** Directories a backend serves beyond the build output (`--served-dir`, `projects.served_dirs`). */
  servedDirs?: string[];
  /** `false` turns the load-closure alignment of the call graph off (`--no-closure-alignment`). */
  alignToLoadClosure?: boolean;
  /** Pre-filtered specs for this package (already version-gated at derivation). */
  specs: VulnerableFunctionSpec[];
  /** Enable Jelly approximate interpretation (deep analyze). */
  approx?: boolean;
  /** Wall-clock budget (seconds) for the --approx pass before falling back. */
  approxTimeoutSec?: number;
  /**
   * Per-module watchdog (seconds) inside the approx pass; 0 disables it,
   * undefined keeps Jelly's default. Bounds one wedged FILE, which the phase
   * budget above cannot (it is only checked between interpretation requests).
   */
  approxModuleTimeoutSec?: number;
  /** Enable the taint (data-flow) pass: does user input reach the sink? */
  taint?: boolean;
  /**
   * How deep the taint value-flow pass looks. `app-only` analyzes only the app
   * closure, so a sink INSIDE a dependency can never be confirmed — the finding
   * stays `used-in-app`/not-confirmed. `auto` (the default; `include-packages` is its
   * deprecated alias) also descends
   * into the packages that CONTAIN the matched calls (derived from the 1st Jelly
   * pass's `matchLocs`) plus the vulnerable packages' prod dependency paths,
   * which is what catches user input flowing THROUGH a dependency.
   *
   * Deep scopes force the Jelly taint backend, need `node_modules` and inflate
   * the value-flow graph 8-21x — opt-in per analysis, never the default. `full`
   * is deliberately NOT offered here (that is the whole-tree analysis that OOMs).
   */
  taintScope?: 'auto' | 'app-only' | 'include-packages';
  /**
   * Have pass 1 serialize its value flow (`--dataflow-json`) and build the taint
   * graph from that artifact instead of solving a second fixpoint in this fork.
   *
   * The server sets it: one job is ONE package, so the round trip is paid once,
   * and the fixpoint no longer shares a heap with the worker — where hitting V8's
   * cap aborts the analysis outright and the UI shows it as failed. No artifact ⇒
   * the fork solves for itself.
   */
  dataflowTaint?: boolean;
  /**
   * Build the enriched flow graph (`report.flowGraph`) in this worker.
   *
   * Must be built HERE: the value-flow graph exists only inside `analyzeTaint`,
   * which runs in this process, and the `CallGraphModel` never leaves it either.
   * Only the serialized, bounded document crosses the IPC boundary.
   */
  flowGraph?: boolean;
  /**
   * Collect taint targets but DEFER the value-flow pass — the orchestrator runs
   * ONE shared pass over all packages' targets (identical results, the app-sized
   * analysis runs once, not per package). Requires `taint`.
   */
  deferTaint?: boolean;
  /** Skip the call-graph subgraph — the orchestrator's merge discards it. */
  skipCallGraph?: boolean;
  /** Opt-in: also treat network responses (fetch/axios) as user-input sources. */
  networkSources?: boolean;
  /** Opt-in: web navigation sinks (MARABOU-DOM-NAVIGATION). */
  navigationSinks?: boolean;
  storageSources?: boolean;
  /** Script-context pass (phase B): argv / env / file-read / stdin are sources. */
  scriptSources?: boolean;
  /** Optional entry-point overrides (paths relative to project or absolute). */
  entryPoints?: string[];
  /**
   * Write this worker's debug log here (NDJSON).
   *
   * Each fork owns its OWN file rather than sharing the parent's handle, and that
   * is what preserves the crash guarantee: a worker killed by the V8 heap cap
   * still leaves its records on disk for the parent to fold in afterwards,
   * whereas anything buffered for IPC would die with it — and that run is exactly
   * the one worth reading.
   */
  logFile?: string;
  /** Explicit Jelly binary. */
  jellyBin?: string;
  /** Jelly analysis timeout (seconds). */
  timeoutSec?: number;
  /** App platform override (react-native | web); auto-detected when omitted. */
  platform?: Platform;
  /** Bound Jelly's points-to fixpoint (fewer indirections = less memory). */
  maxIndirections?: number;
  /** The caller closure was capped (`analysisScope`): the fork reports the run reduced for that reason. */
  scopeCap?: { cap: number; size: number; dropped: number };
  /** Lines of source context around each call site. */
  contextLines?: number;
  /**
   * Pre-resolved app analysis inputs (Phase 1.2). The orchestrator resolves the
   * app module closure + entry points + static load closure ONCE for the whole
   * scan and passes them here so each fork SKIPS re-walking the (identical) app
   * graph — the dominant per-fork overhead on a large `--app-packages` closure.
   * Omitted → the fork resolves them itself. `analysisEntries`/`loadClosure` MUST
   * be the app-packages-aware values the fork would otherwise build (the
   * orchestrator uses the same `entryPoints`/`appPackages`), so results are
   * unchanged — this is a pure-performance shortcut. The `Set` is sent as an
   * array over IPC and rebuilt child-side.
   */
  precomputed?: {
    entryPoints: string[];
    analysisEntries: string[];
    /** The closure's alignment data for the call graph (plain JSON; see `ReachabilityOptions.alignToLoadClosure`). */
    alignment?: import('../analysis/load-closure.js').ClosureAlignment;
    loadClosure?: {
      bounded: boolean;
      loadedPackages: string[];
      /** Files whose dynamic require/import left the closure unbounded — the
       *  blocker a verdict names so an `unknown` can be acted on. */
      dynamicLoadBlockers?: string[];
      bundleRuleOff?: string;
      boundedNote?: string;
      unresolved?: string[];
      unresolvedPackages?: { pkg: string; count: number; expected?: string }[];
      /** Framework-runtime packages force-loaded into the closure (e.g. `next`) —
       *  sent as an array, rebuilt into a Set child-side. */
      frameworkRuntime?: string[];
      /** Why each `frameworkRuntime` package was force-added (plain JSON). */
      frameworkRuntimeWhy?: Record<string, string>;
      /** The API-usage probe (plain JSON already) — evidence for the API-absence proof. */
      apiUsage?: ApiUsageIndex;
    };
    platform: Platform;
    /** Lockfile name→versions (audit B3) — avoids an Arborist re-parse per fork. */
    installedVersions?: Record<string, string[]>;
    /** Framework features (audit B3) — avoids re-scanning the closure per fork. */
    projectFeatures?: { features: string[]; scanned: boolean };
  };
}

/** Parent → child: the job parameters, sent once the child is forked. */
export interface StartMessage {
  type: 'start';
  params: PackageAnalysisParams;
}

/** Parent → child: abort the in-flight analysis (kills the Jelly subprocess tree). */
export interface CancelMessage {
  type: 'cancel';
}

/** Every parent → child message. */
export type ParentMessage = StartMessage | CancelMessage;

/** Child → parent: progress + terminal messages, bridged to the SSE stream. */
export type ChildMessage =
  | { type: 'phase'; label: string }
  | { type: 'progress'; current: number; total: number }
  | { type: 'result'; report: ReachabilityReport }
  | { type: 'error'; message: string; hint?: string };
