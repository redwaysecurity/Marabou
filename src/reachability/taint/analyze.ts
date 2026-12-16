import { jellyBasedir } from '../jelly/basedir.js';
import { basename, join } from 'node:path';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import { hasResolutions } from '../jelly/adapter.js';
import * as SolverMod from '@cs-au-dk/jelly/lib/analysis/solver.js';
import { analyzeFiles } from '@cs-au-dk/jelly/lib/analysis/analyzer.js';
import {
  options,
  resolveBaseDir,
  setDefaultTrackedModules,
  setPatternProperties,
} from '@cs-au-dk/jelly/lib/options.js';
import { setLogLevel } from '@cs-au-dk/jelly/lib/misc/logger.js';
import type { TechniqueDescriptor, ValueFlowLayer } from '../../core/flow-graph.js';
import { attachHopCalls, buildValueLayer } from './flow-subgraph.js';
import { buildDefinitionLayer, type DefinitionTraceInput } from './definition-graph.js';
import {
  allowedSinkShapes,
  applyBridgeRequests,
  applyPromiseBridges,
  applyReactStateBridges,
  buildFlowGraph,
  type FlowGraph,
  resolveAutoSinkAliasSites,
  resolveDomXssSites,
  resolveReturnedSinkSites,
  resolveSinkAliasSites,
  resolveSinkSites,
  resolveSourceVars,
  taintToAllSinks,
} from './engine.js';
import { detectSources } from './sources.js';
import { buildInhouseFlowGraph } from './backends/inhouse.js';
import { buildFlowGraphFromArtifact } from './backends/jelly-dataflow.js';
import { phaseTimer } from '../../util/phase-timer.js';
import { logger } from '../../util/logger.js';
import { attachEnclosingCalls, type CallsCache } from './enclosing-calls.js';
import { classifySinkRuntimes, type RegionCache } from './runtime.js';
import { resolveTaintScope } from './types.js';
import type {
  RnSinkFinding,
  TaintAnalysisResult,
  TaintBackend,
  TaintFindingInfo,
  TaintRunInput,
} from './types.js';

/** The synthetic advisory id `applyTaintPass` gives each built-in RN sink class. */
const RN_SINK_ADVISORY: Record<RnSinkFinding['kind'], string> = {
  'webview-inject': 'MARABOU-RN-WEBVIEW-INJECT',
  'open-url': 'MARABOU-RN-OPEN-URL',
  'web-navigation': 'MARABOU-DOM-NAVIGATION',
};

/** Analyst-facing reason per built-in RN sink class (no sanitizer model). */
const RN_SINK_REASON: Record<RnSinkFinding['kind'], (n: number) => string> = {
  'webview-inject': (n) =>
    `User input reaches ${n} WebView JS-injection sink${n === 1 ? '' : 's'} ` +
    `(injectJavaScript / injectedJavaScript) — the embedded web page executes the value. ` +
    `No escaping model: confirm the value is not attacker-controlled (else script injection).`,
  'web-navigation': (n) =>
    `User input reaches ${n} navigation sink${n === 1 ? '' : 's'} ` +
    `(location.href / location.assign / location.replace / window.open) — an attacker-controlled ` +
    `value can redirect the user to another site or run a javascript: URL. Navigating to user input is ` +
    `often intended: confirm the target is validated or allowlisted.`,
  'open-url': (n) =>
    `User input reaches ${n} URL-opening sink${n === 1 ? '' : 's'} ` +
    `(Linking.openURL / InAppBrowser.open) — an attacker-controlled URL can open an arbitrary ` +
    `scheme (javascript:/file:) or redirect. Confirm the URL is validated / allowlisted.`,
};
import type { Platform } from '../platform.js';

// Jelly's Solver is a CJS default export; Node's ESM interop wraps it. Unwrap
// until we reach the constructor (handles both direct-node and tsx double-wrap).
function unwrapCtor(m: unknown): any {
  let x: any = m;
  for (let i = 0; i < 4 && x && typeof x !== 'function'; i++) x = x.default;
  return x;
}
const Solver = unwrapCtor(SolverMod);

/**
 * Extract `package::method` targets from an advisory's `call <pkg>.….method`
 * patterns — used to select the auto-detected wrapper sinks that forward to the
 * SAME package method (so an unrelated `.get` is never anchored for this spec).
 * Non-`call` / method-less (import/read/deep-import) patterns yield nothing.
 */
/** Package names referenced by `call/import/... <pkg>...` patterns. */
function apiPatternPackages(patterns: string[]): Set<string> {
  const out = new Set<string>();
  for (const raw of patterns) {
    const lt = raw.indexOf('<');
    const gt = raw.indexOf('>');
    if (lt >= 0 && gt > lt) {
      const pkg = raw.slice(lt + 1, gt).trim();
      if (pkg) out.add(pkg);
    }
  }
  return out;
}

function apiPatternTargets(patterns: string[]): Set<string> {
  const out = new Set<string>();
  for (const raw of patterns) {
    const p = raw.trim();
    if (!p.startsWith('call ')) continue;
    const lt = p.indexOf('<');
    const gt = p.indexOf('>');
    if (lt < 0 || gt < 0 || gt < lt) continue;
    const pkg = p.slice(lt + 1, gt);
    const segs = p
      .slice(gt + 1)
      .split('.')
      .map((s) => s.replace(/\(\)/g, '').trim())
      .filter(Boolean);
    const method = segs[segs.length - 1];
    if (pkg && method && /^[A-Za-z_$][\w$]*$/.test(method)) out.add(`${pkg}::${method}`);
  }
  return out;
}

/**
 * A spec that matches by PRESENCE (`import`/`read`/`component`) and never by a
 * `call` — the package-level/informational case. It has no call argument, so the
 * taint dimension cannot apply to it (as opposed to applying and finding nothing).
 * Empty/absent patterns mean "match anything", which is NOT presence-only.
 */
function isPresenceOnly(patterns: string[] | undefined): patterns is string[] {
  return (
    patterns !== undefined &&
    patterns.length > 0 &&
    !patterns.some((p) => p.trim().startsWith('call '))
  );
}

/** Name the user-input taxonomy actually in force, so the reason isn't misleading. */
function taxonomyName(platform: Platform | undefined): string {
  return platform === 'web' ? 'web' : 'RN';
}

/**
 * Run a taint (data-flow) pass over an app: drive Jelly programmatically to
 * build the value-flow graph, detect user-input sources, and BFS source→sink
 * for each advisory's vulnerable call sites.
 *
 * App-only scope (Jelly `--ignore-dependencies`): the sink is the *argument* of
 * the vulnerable call — app code — so the whole source→sink chain lives in the
 * app. Fast and bounded (no node_modules descent). Any failure yields an
 * `error` so callers keep every advisory `unknown` (never a false "safe").
 */
export async function analyzeTaint(input: TaintRunInput): Promise<TaintAnalysisResult> {
  let mapDir: string | undefined;
  try {
    return await analyzeTaintInner(input, (dir) => void (mapDir = dir));
  } finally {
    if (mapDir) await fs.rm(mapDir, { recursive: true, force: true }).catch(() => {});
  }
}

async function analyzeTaintInner(input: TaintRunInput, ownDir: (dir: string) => void): Promise<TaintAnalysisResult> {
  const pt = phaseTimer('taint-internal');
  let mapDir: string | undefined;
  try {
    // In FUSED mode the fixpoint is already solved and these globals would only
    // configure an analysis that never runs — worse, resetting the tracked modules
    // and pattern properties mutates state pass 1 is still holding. Leave it alone.
    const fused = Boolean(input.fusedFragmentState);
    // Reading pass 1's serialized value flow is the same situation: the graph is
    // already solved, so nothing here should configure (or reset) an analysis that
    // never runs.
    const prebuilt = fused || Boolean(input.dataflowArtifact);
    if (!prebuilt) {
      setLogLevel('error');
      options.basedir = await jellyBasedir(input.projectPath); // a workspace member is rooted at the workspace root
      options.printProgress = false;
      // The same modeling switches pass 1 runs with (`buildJellyArgs`). Pass 2 must
      // solve the graph pass 1 would have solved: when a value-flow artifact exists
      // (the default `shared` placement, or the web) this very graph is READ from it instead, and a solve that models
      // `{...obj}` and `__proto__` differently would make the two paths different
      // analyses. Set explicitly because `options` is a process-wide singleton.
      options.objSpread = true;
      options.proto = true;
      // The same module resolutions pass 1 ran with, or this solve follows fewer
      // imports than the call graph did. Always assigned: `options` is a singleton.
      (options as { resolutionMap?: string }).resolutionMap = undefined;
      if (hasResolutions(input.resolutionMap)) {
        mapDir = await fs.mkdtemp(join(os.tmpdir(), 'marabou-taint-map-'));
        const mapPath = join(mapDir, 'resolution-map.json');
        await fs.writeFile(mapPath, JSON.stringify(input.resolutionMap), 'utf8');
        (options as { resolutionMap?: string }).resolutionMap = mapPath;
        ownDir(mapDir);
      }
      resolveBaseDir();
      setDefaultTrackedModules(undefined);
      setPatternProperties(new Set());
    }

    // Value-flow SCOPE (`--taint-scope`). 'auto' (default) and 'full' descend into
    // dependency code to catch input flowing THROUGH a dependency into a vulnerable
    // call inside dep code; 'app-only' analyzes only the app closure.
    // Fused and the dataflow artifact both reuse pass 1's solve, whose scope already
    // descends into the vulnerable package's dependency path — report it as such
    // rather than as `app-only`, which would tell the analyst the pass was blind to
    // dep-internal sinks when it was not.
    // `include-packages` is the former name for `auto` and normalizes to it, so the
    // rest of the pipeline (and every report) speaks one word. DEFAULT is `auto`:
    // the depth is decided from the run's own findings rather than by the user.
    const scope = prebuilt ? 'auto' : resolveTaintScope(input.scope);
    if (!prebuilt) {
      if (scope === 'auto') {
        options.ignoreDependencies = false;
        options.includePackages = input.includePackages ?? [];
      } else if (scope === 'full') {
        options.ignoreDependencies = false;
        options.includePackages = undefined;
      } else {
        options.ignoreDependencies = true;
      }
    }

    // Backend selection. DEFAULT 'inhouse' — a lightweight Babel def-use value-flow
    // graph (~53x faster; precision-equivalent + recall-parity on 18 apps + 5
    // fixtures). Env MARABOU_TAINT_BACKEND=jelly
    // selects the in-process Andersen fixpoint. A DEEP scope descends into deps, which
    // only Jelly can do — so it forces the jelly backend regardless of the env.
    // FUSED: pass 1 already solved a fixpoint in this process, and its value flow
    // spans dependency code. Reuse it — a second `analyzeFiles` here would not just
    // be wasted work, it would hit Jelly's process-wide `token conflict`.
    // Only the app-only scope can be served by the in-house def-use backend (it is
    // app-only by construction). `auto` and `full` descend into dependency code, so
    // they require Jelly's solver.
    // DATAFLOW: pass 1 serialized the same value flow fused holds live. Reading it
    // costs a load + a parse instead of a solve, and pass 1 keeps its own process —
    // so Jelly's heap is gone by the time this runs. Preferred over a fresh solve
    // whenever the artifact is there, but NEVER over a live fixpoint already in
    // hand (that would be the same graph via a round trip).
    const backend = input.fusedFragmentState
      ? 'fused'
      : input.dataflowArtifact
        ? 'dataflow'
        : scope !== 'app-only'
          ? 'jelly'
          : (process.env.MARABOU_TAINT_BACKEND ?? 'inhouse');
    // The CLI rejects this combination outright; a library/server caller does not
    // pass through that check, so state plainly which engine actually ran rather
    // than letting the scope override the request in silence.
    if (backend === 'jelly' && process.env.MARABOU_TAINT_BACKEND === 'inhouse') {
      logger.warn(
        `MARABOU_TAINT_BACKEND=inhouse was ignored: taint scope "${scope}" descends into ` +
          'dependency code, which the in-house engine cannot do. Ran on the Jelly engine. ' +
          'Use scope "app-only" to get the in-house engine.',
      );
    }
    let graph: FlowGraph;
    let truncated = false;
    if (backend === 'fused') {
      graph = buildFlowGraph(input.fusedFragmentState);
    } else if (backend === 'dataflow') {
      // No basedir override: the artifact records the root Jelly resolved (realpath'd),
      // and its node locations must stay the ones the fixpoint used — overriding with
      // an un-resolved project path would re-anchor them onto a different spelling of
      // the same files and silently drop source/sink lookups.
      graph = buildFlowGraphFromArtifact(input.dataflowArtifact!);
    } else if (backend === 'inhouse') {
      graph = await buildInhouseFlowGraph(input.appFiles, input.projectPath);
    } else {
      // Bound the value-flow solve (the dominant cost on a large closure — a full
      // in-process fixpoint over every app file). Jelly honors `options.timeout`
      // (seconds) and stops GRACEFULLY, returning the partial graph built so far;
      // taint only ever adds `reaches`, so a partial graph can only miss a
      // confirmation, never flip a verdict. Save/restore the shared global. 0 /
      // undefined = unbounded.
      const prevTimeout = options.timeout;
      if (input.timeoutSec) options.timeout = input.timeoutSec;
      const solver = new Solver();
      // Jelly's winston logger writes to process.stdout — even error level (e.g. an
      // "Unrecoverable parse error" on a file with a stray binary char). Running the
      // taint pass IN-PROCESS, that stray line would CORRUPT the CLI's stdout report
      // (stdout = report only). Nothing legitimately writes the report during the
      // solve, so redirect stdout → stderr for the duration; diagnostics still surface
      // on stderr, where everything-but-the-report belongs. Restored in `finally`.
      const origStdoutWrite = process.stdout.write.bind(process.stdout);
      process.stdout.write = ((chunk: unknown, enc?: unknown, cb?: unknown) =>
        (process.stderr.write as (...a: unknown[]) => boolean)(chunk, enc, cb)) as typeof process.stdout.write;
      try {
        await analyzeFiles(input.appFiles, solver);
      } finally {
        process.stdout.write = origStdoutWrite;
        options.timeout = prevTimeout;
      }
      // Surfaced by the caller (runReachability) via the report's taint meta.
      truncated = Boolean(solver.diagnostics?.timeout);
      graph = buildFlowGraph(solver.fragmentState);
    }
    // Union of every advisory's declared wrapper methods (sink aliases), so the
    // single app-source scan can locate them all.
    const sinkAliasMethods = new Set(
      input.advisories.flatMap((a) => (a.sinkAliases ?? []).map((s) => s.method)),
    );
    // Union of every advisory's returned-sink factories (`useNavigate` etc.).
    const returnedSinkFactories = new Set(
      input.advisories.flatMap((a) => (a.returnedSinks ?? []).map((r) => r.factory)),
    );
    // Per-advisory `package::method` targets for generic auto sink-aliases; enable
    // the (small) auto-detection pass only when some advisory has a `call` pattern.
    const advisoryTargets = new Map<string, Set<string>>();
    for (const a of input.advisories) advisoryTargets.set(a.advisoryId, apiPatternTargets(a.apiPatterns ?? []));
    const wantAutoSinkAlias = [...advisoryTargets.values()].some((s) => s.size > 0);
    pt.mark(`graph build (${backend})`);
    const vulnerablePackages = new Set<string>();
    for (const a of input.advisories)
      for (const pk of apiPatternPackages(a.apiPatterns ?? [])) vulnerablePackages.add(pk);
    const detected = await detectSources(input.appFiles, {
      networkSources: input.networkSources,
      ...(input.storageSources ? { storageSources: true } : {}),
      ...(input.platform ? { platform: input.platform } : {}),
      ...(sinkAliasMethods.size ? { sinkAliasMethods } : {}),
      ...(returnedSinkFactories.size ? { returnedSinkFactories } : {}),
      ...(wantAutoSinkAlias ? { autoSinkAlias: true } : {}),
      ...(vulnerablePackages.size ? { vulnerablePackages } : {}),
      ...(input.projectPath ? { projectPath: input.projectPath } : {}),
    });
    // A script's input is its command line, environment, files and stdin — only
    // when the pass is rooted at a script (never for the app runtime).
    if (input.scriptSources) {
      const { detectScriptSources } = await import('./script-sources.js');
      detected.hits.push(...(await detectScriptSources(input.appFiles)));
    }
    applyReactStateBridges(graph, detected.bridges);
    applyBridgeRequests(graph, detected.passThrough);
    applyPromiseBridges(graph, detected.promiseBridges);

    // Observability: how many DETECTED sources failed to map to a value-flow var
    // (a mapping gap, distinct from "no source found"). Computed once over the
    // global hits — the same for every advisory.
    const sourcesUnresolved = resolveSourceVars(graph, detected.hits, []).unresolved;
    // Calls a request stream is piped into (`req.pipe(SINK())`), keyed basename:line,
    // so resolveSinkSites can add their call-result var as a sink candidate.
    const pipeSinkKeys = new Set(
      detected.pipeSinkCalls.map((c) => `${basename(c.file)}:${c.line}`),
    );
    pt.mark('detectSources + bridges');

    // Run-scoped parse caches (B1): the per-advisory loop re-reads+re-parses the
    // same sink/path files once per advisory; these collapse it to once per file.
    // Scoped to this call only (no cross-run staleness on the long-lived server).
    const regionCache: RegionCache = new Map();
    const callsCache: CallsCache = new Map();

    const perAdvisory: Record<string, TaintFindingInfo> = {};
    // Enriched-flow-graph accumulators. Opt-in (`input.flowGraph`): building the
    // layer walks the value-flow graph, which a run that will not render it
    // should not pay for.
    const flowChains: number[][] = [];
    // Parallel to `flowChains`: the reached sink argument's own location (see `SinkSite.args`).
    const flowSinkArgs: ({ line: number; col: number; name?: string } | undefined)[] = [];
    // The same chains WITH their finding: `taintToAllSinks` pushes one chain per
    // reached sink, in hit order, so zipping right after each call recovers which
    // advisory and which sink a chain belongs to without changing the engine.
    const flowTraces: DefinitionTraceInput[] = [];
    const zipChains = (advisoryId: string, from: number, sinks: { file: string; line: number }[]): void => {
      sinks.forEach((s, i) => {
        const vars = flowChains[from + i];
        const arg = flowSinkArgs[from + i];
        if (vars) flowTraces.push({ advisoryId, sink: { file: s.file, line: s.line, ...(arg ? { arg } : {}) }, vars });
      });
    };
    const flowSinkVars: { index: number; origin: string; label: string; meta?: Record<string, string> }[] = [];
    const flowSourceVars: { index: number; taxonomy: string; label: string }[] = [];
    const recordFlowSinks = (sites: { vars: any[]; origin: string; label: string; meta?: unknown }[]): void => {
      for (const site of sites) {
        for (const v of site.vars) {
          flowSinkVars.push({
            index: graph.rep(v).index,
            origin: site.origin,
            label: site.label,
            ...(site.meta ? { meta: site.meta as Record<string, string> } : {}),
          });
        }
      }
    };
    const recordFlowSources = (vars: any[], taxonomies: string[], labels: string[]): void => {
      vars.forEach((v, i) => {
        flowSourceVars.push({
          index: graph.rep(v).index,
          taxonomy: taxonomies[i] ?? 'unknown',
          label: labels[i] ?? 'source',
        });
      });
    };
    const sinkSitesOf = (adv: (typeof input.advisories)[number]) => {
      const targets = advisoryTargets.get(adv.advisoryId);
      const autoAliasHits =
        targets && targets.size
          ? detected.autoSinkAliasHits.filter((h) => targets.has(`${h.package}::${h.method}`))
          : [];
      return [
        ...resolveSinkSites(graph, adv.matchLocs, allowedSinkShapes(adv.apiPatterns ?? []), pipeSinkKeys),
        // Extra sinks anchored on declared app wrappers (`Api().GET(url)`).
        ...(adv.sinkAliases?.length ? resolveSinkAliasSites(graph, detected.sinkAliasHits, adv.sinkAliases) : []),
        // Auto-detected app wrappers forwarding to this advisory's package method.
        ...(autoAliasHits.length ? resolveAutoSinkAliasSites(graph, autoAliasHits) : []),
        // Extra sinks on calls of a factory-returned callable (`useNavigate()→nav(x)`).
        ...(adv.returnedSinks?.length
          ? resolveReturnedSinkSites(graph, detected.returnedSinkHits, adv.returnedSinks)
          : []),
      ];
    };
    for (const adv of input.advisories) {
      const { vars: sourceVars, labels, runtimes: sourceRuntimes, taxonomies } = resolveSourceVars(
        graph,
        detected.hits,
        adv.sources ?? [],
      );
      const sinkSites = sinkSitesOf(adv);

      // PRESENCE-ONLY spec (`import`/`read`/`component`, no `call`): the finding is
      // matched by the package being present, not by a vulnerable call. There is no
      // argument to taint, so the data-flow dimension does not APPLY here — say that,
      // rather than blaming a missing source or an unresolved sink (both misleading).
      if (isPresenceOnly(adv.apiPatterns)) {
        perAdvisory[adv.advisoryId] = {
          status: 'unknown',
          sources: [],
          reason:
            `This is a package-level spec (${adv.apiPatterns!.join(', ')}): it matches the ` +
            'presence of the vulnerable package, not a call into it. There is no call argument ' +
            'to trace, so data flow does not apply — assess it from the package/version instead.',
        };
        continue;
      }
      if (sinkSites.length === 0) {
        perAdvisory[adv.advisoryId] = {
          status: 'unknown',
          sources: labels,
          reason:
            'Could not resolve the vulnerable call\'s argument in the value-flow graph; ' +
            'taint could not be determined (treated as unknown, not safe).',
        };
        continue;
      }
      if (sourceVars.length === 0) {
        perAdvisory[adv.advisoryId] = {
          status: 'unknown',
          sources: [],
          reason:
            `No known user-input source (${taxonomyName(input.platform)} taxonomy or spec ` +
            '`sources`) was identified in the app, so taint could not be assessed — not ' +
            'concluding the input is untainted.',
        };
        continue;
      }

      // Scope source→sink by runtime (web only): a server request source can't
      // reach a client sink and vice versa, dropping cross-runtime false flows.
      // RN / all-client apps carry no runtime split → this is a no-op.
      const runtimeScope =
        input.platform === 'web'
          ? {
              sourceRuntimes,
              sinkRuntimes: await classifySinkRuntimes(sinkSites, input.projectPath, regionCache),
            }
          : undefined;

      // Every sink the user input reaches — not just the first BFS hit — so a
      // genuinely-unguarded sink surfaces alongside any sanitized one.
      const chainsBefore = flowChains.length;
      const sinks = taintToAllSinks(
        graph,
        sourceVars,
        sinkSites,
        input.projectPath,
        runtimeScope,
        input.flowGraph ? flowChains : undefined,
        input.flowGraph ? flowSinkArgs : undefined,
      );
      if (input.flowGraph) {
        zipChains(adv.advisoryId, chainsBefore, sinks);
        recordFlowSinks(sinkSites);
        recordFlowSources(sourceVars, taxonomies, labels);
      }
      // Enrich every hop with the call it is submitted to (`fn(arg)`, from source).
      await attachEnclosingCalls(sinks, input.projectPath, callsCache);
      perAdvisory[adv.advisoryId] = sinks.length > 0
        ? {
            status: 'reaches',
            sources: labels,
            sinks,
            path: sinks[0]!.path,
            reason:
              `User input reaches ${sinks.length} vulnerable call site` +
              `${sinks.length === 1 ? '' : 's'} (over-approximate: flow-insensitive, no ` +
              `sanitizer model — a size/scheme guard on a path would NOT be recognized).`,
          }
        : {
            status: 'no-path',
            sources: labels,
            reason:
              'No static data-flow path from a known user-input source reaches the vulnerable ' +
              'argument. NOT a safety proof (flow-insensitive, app-only scope, no dependency-internal flow).',
          };
    }
    pt.mark(`per-advisory loop (${input.advisories.length} advisories)`);

    // Stored data (opt-in `storageSources`) is a SECOND, lower-trust tier:
    // consulted only for an advisory no ordinary source reaches, so nothing that
    // reaches today changes, and what it adds is marked `trust: 'stored'` — which
    // the confirmed cut excludes. A value read back from localStorage is input
    // only if something attacker-controlled wrote it.
    const storageHits = detected.storageHits ?? [];
    const stored = storageHits.length ? resolveSourceVars(graph, storageHits, []) : undefined;
    /** The sinks stored data reaches that are NOT among the ones ordinary sources reach. No flow-graph chains: an additive note. */
    const storedOnlySinks = (sites: Parameters<typeof taintToAllSinks>[2], ordinary: { file: string; line: number }[]) => {
      if (!stored || stored.vars.length === 0) return [];
      const known = new Set(ordinary.map((x) => `${x.file}:${x.line}`));
      return taintToAllSinks(graph, stored.vars, sites, input.projectPath).filter((x) => !known.has(`${x.file}:${x.line}`));
    };
    if (stored && stored.vars.length > 0) {
      for (const adv of input.advisories) {
        const cur = perAdvisory[adv.advisoryId];
        if (!cur || isPresenceOnly(adv.apiPatterns)) continue;
        const sinkSites = sinkSitesOf(adv);
        if (sinkSites.length === 0) continue;
        if (cur.status === 'reaches') {
          // Ordinary sources already reach: the finding stays exactly as it is, and
          // the sinks only stored data reaches are reported beside it.
          const extra = storedOnlySinks(sinkSites, cur.sinks ?? []);
          if (extra.length > 0) {
            await attachEnclosingCalls(extra, input.projectPath, callsCache);
            cur.reviewSinks = extra;
            cur.reviewSources = stored.labels;
          }
          continue;
        }
        const chainsBefore = flowChains.length;
        const sinks = taintToAllSinks(
          graph,
          stored.vars,
          sinkSites,
          input.projectPath,
          undefined,
          input.flowGraph ? flowChains : undefined,
          input.flowGraph ? flowSinkArgs : undefined,
        );
        if (sinks.length === 0) continue;
        if (input.flowGraph) {
          zipChains(adv.advisoryId, chainsBefore, sinks);
          recordFlowSinks(sinkSites);
          recordFlowSources(stored.vars, stored.taxonomies, stored.labels);
        }
        await attachEnclosingCalls(sinks, input.projectPath, callsCache);
        perAdvisory[adv.advisoryId] = {
          status: 'reaches',
          trust: 'stored',
          sources: stored.labels,
          sinks,
          path: sinks[0]!.path,
          reason:
            `STORED data (localStorage / sessionStorage) reaches ${sinks.length} vulnerable call site` +
            `${sinks.length === 1 ? '' : 's'}, and no direct user-input source does. Lower trust: this is ` +
            'exploitable only if an attacker can write that storage key (another flow of this app, a ' +
            'same-origin script). Not counted as confirmed.',
        };
      }
    }

    // Built-in DOM-XSS (web): user input (client OR server-reflected) reaching a
    // DOM sink is XSS independent of any CVE'd package — a spec-less finding.
    let domXss: TaintFindingInfo | undefined;
    if (input.platform === 'web' && detected.domXssHits.length > 0) {
      const { vars: allSources, labels: allLabels } = resolveSourceVars(graph, detected.hits, []);
      const domSinks = resolveDomXssSites(graph, detected.domXssHits);
      if (allSources.length > 0 && domSinks.length > 0) {
        const chainsBefore = flowChains.length;
        const sinks = taintToAllSinks(
          graph,
          allSources,
          domSinks,
          input.projectPath,
          undefined,
          input.flowGraph ? flowChains : undefined,
          input.flowGraph ? flowSinkArgs : undefined,
        );
        if (input.flowGraph) {
          zipChains('MARABOU-DOM-XSS', chainsBefore, sinks);
          recordFlowSinks(domSinks);
          recordFlowSources(allSources, [], allLabels);
        }
        if (sinks.length > 0) {
          await attachEnclosingCalls(sinks, input.projectPath, callsCache);
          domXss = {
            status: 'reaches',
            sources: allLabels,
            sinks,
            path: sinks[0]!.path,
            reason:
              `User input reaches ${sinks.length} DOM-XSS sink` +
              `${sinks.length === 1 ? '' : 's'} (innerHTML / dangerouslySetInnerHTML / eval / ` +
              `document.write). Over-approximate: no sanitizer model, so review whether the value ` +
              `is escaped (e.g. via DOMPurify) before it is written.`,
          };
        }
      }
    }

    // DOM sinks only stored data reaches, beside a DOM-XSS finding ordinary sources produce.
    if (domXss && input.platform === 'web' && stored && stored.vars.length > 0) {
      const extra = storedOnlySinks(resolveDomXssSites(graph, detected.domXssHits), domXss.sinks ?? []);
      if (extra.length > 0) {
        await attachEnclosingCalls(extra, input.projectPath, callsCache);
        domXss.reviewSinks = extra;
        domXss.reviewSources = stored.labels;
      }
    }
    // The stored tier for DOM-XSS, under the same rule as for advisories: only
    // when NO ordinary source reaches a DOM sink, and marked `trust: 'stored'`.
    if (!domXss && input.platform === 'web' && detected.domXssHits.length > 0 && stored && stored.vars.length > 0) {
      const domSinks = resolveDomXssSites(graph, detected.domXssHits);
      if (domSinks.length > 0) {
        const chainsBefore = flowChains.length;
        const sinks = taintToAllSinks(
          graph,
          stored.vars,
          domSinks,
          input.projectPath,
          undefined,
          input.flowGraph ? flowChains : undefined,
          input.flowGraph ? flowSinkArgs : undefined,
        );
        if (input.flowGraph) {
          zipChains('MARABOU-DOM-XSS', chainsBefore, sinks);
          recordFlowSinks(domSinks);
          recordFlowSources(stored.vars, stored.taxonomies, stored.labels);
        }
        if (sinks.length > 0) {
          await attachEnclosingCalls(sinks, input.projectPath, callsCache);
          domXss = {
            status: 'reaches',
            trust: 'stored',
            sources: stored.labels,
            sinks,
            path: sinks[0]!.path,
            reason:
              `STORED data (localStorage / sessionStorage) reaches ${sinks.length} DOM-XSS sink` +
              `${sinks.length === 1 ? '' : 's'}, and no direct user-input source does. Lower trust: exploitable ` +
              'only if an attacker can write that storage key. Review level — not counted as confirmed.',
          };
        }
      }
    }

    // Built-in RN sinks (spec-less): user input reaching a WebView JS injection or
    // an untrusted URL open — the RN analog of the DOM-XSS check. One synthetic
    // finding per reaching sink CLASS.
    let rnSinks: RnSinkFinding[] | undefined;
    // (web navigation sinks ride the same mechanism: hits exist only for the platform that produced them)
    if (detected.rnSinkHits.length > 0) {
      const { vars: allSources, labels: allLabels } = resolveSourceVars(graph, detected.hits, []);
      if (allSources.length > 0) {
        const out: RnSinkFinding[] = [];
        for (const kind of ['webview-inject', 'open-url', 'web-navigation'] as const) {
          // Navigation to user input is often intended, and a reaching finding is
          // CONFIRMED by the cut's rule — so this class is opt-in.
          if (kind === 'web-navigation' && !input.navigationSinks) continue;
          const kindHits = detected.rnSinkHits.filter((h) => h.kind === kind);
          if (kindHits.length === 0) continue;
          const sinkSites = resolveDomXssSites(graph, kindHits);
          if (sinkSites.length === 0) continue;
          const chainsBefore = flowChains.length;
          const sinks = taintToAllSinks(
            graph,
            allSources,
            sinkSites,
            input.projectPath,
            undefined,
            input.flowGraph ? flowChains : undefined,
            input.flowGraph ? flowSinkArgs : undefined,
          );
          if (input.flowGraph) {
            zipChains(RN_SINK_ADVISORY[kind], chainsBefore, sinks);
            recordFlowSinks(sinkSites);
            recordFlowSources(allSources, [], allLabels);
          }
          if (sinks.length === 0) continue;
          await attachEnclosingCalls(sinks, input.projectPath, callsCache);
          out.push({
            kind,
            info: { status: 'reaches', sources: allLabels, sinks, path: sinks[0]!.path, reason: RN_SINK_REASON[kind](sinks.length) },
          });
        }
        if (out.length > 0) rnSinks = out;
      }
    }

    // ONE layer per run over the union of every advisory's chains — the same
    // arrangement the call graph already uses, where `subgraphTargets` unions
    // across findings and the subgraph is serialized once.
    const techniques: Record<string, TechniqueDescriptor> = {};
    // The in-house engine builds EVERY edge itself from a Babel def-use walk:
    // Jelly solved nothing, so there is no `subset` relation to attribute an
    // edge to and no Jelly-vs-Marabou distinction to draw. Serializing it anyway
    // would label Marabou's own edges `vf.jelly.subset` — the exact
    // mis-attribution this graph exists to prevent — so the layer is omitted
    // WITH ITS REASON instead, and the page explains it.
    const flowLayer = !input.flowGraph
      ? undefined
      : backend === 'inhouse'
        ? ({
            kind: 'value',
            nodes: [],
            edges: [],
            budget: {
              nodeCap: 0,
              edgeCap: 0,
              hops: 0,
              truncated: false,
              omitted: { capped: 0, unlocated: 0, danglingEdges: 0, cappedEdges: 0 },
            },
            backend,
            omittedReason: 'backend-has-no-edge-provenance',
          } satisfies ValueFlowLayer)
        : buildValueLayer(graph, flowChains, input.projectPath, techniques, {
            backend,
            sinkVars: flowSinkVars,
            sourceVars: flowSourceVars,
          });
    // The hops already carry the call each value is submitted to (resolved from
    // source above); give the graph's nodes the same text so a box reads
    // `setRawConfig(e.target.value)` instead of `CallExpression`.
    if (flowLayer && flowLayer.nodes.length > 0) {
      const hops = Object.values(perAdvisory).flatMap((info) =>
        (info.sinks ?? (info.path ? [{ path: info.path }] : [])).flatMap((s) => s.path),
      );
      attachHopCalls(flowLayer, hops);
    }
    // The DEFINITION layer: the same traces re-read from the program text. Built on
    // EVERY backend — it is derived from the AST, so the in-house engine's lack of
    // Jelly edge provenance does not apply (its own edges are attributed to it).
    const definitionLayer = !input.flowGraph
      ? undefined
      : buildDefinitionLayer(graph, flowTraces, input.projectPath, techniques, {
          backend,
          sinkVars: flowSinkVars,
          sourceVars: flowSourceVars,
        });
    if (definitionLayer) pt.mark(`definition layer (${definitionLayer.nodes.length} nodes, ${definitionLayer.edges.length} edges)`);

    return {
      perAdvisory,
      ...(flowLayer ? { flowLayer, techniques } : {}),
      ...(definitionLayer ? { definitionLayer, techniques } : {}),
      ...(domXss ? { domXss } : {}),
      ...(rnSinks ? { rnSinks } : {}),
      sourcesDetected: detected.hits,
      sourcesUnresolved,
      filesSkipped: detected.skippedFiles.length,
      ...(truncated ? { truncated: true } : {}),
      backend: backend as TaintBackend,
    };
  } catch (err) {
    return {
      perAdvisory: {},
      sourcesDetected: [],
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
