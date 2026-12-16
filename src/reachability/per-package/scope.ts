import { promises as fs } from 'node:fs';
import path from 'node:path';
import { APP_PACKAGE_SENTINEL, type InventoryReport } from '../../core/index.js';
import { callerPackages, type ReverseDepEdges } from '../dep-graph.js';
import { isApplicable, type ReachabilityReport, type VulnerableFunctionSpec } from '../index.js';
import { notLoadedByClosureReason } from '../analysis/verdict.js';

/**
 * How precisely a package can be analyzed:
 *  - `function`: a curated VulnerableFunctionSpec pinpoints the vulnerable API.
 *  - `package`:  no curated spec, so Marabou synthesizes a package-level pattern
 *               (`import <pkg>`) and reports whether the *vulnerable package* is
 *               reachable — a coarser but still useful signal.
 */
export type AnalysisPrecision = 'function' | 'package';

/**
 * A package is "dev-only" when every one of its OSV-flagged entries is reachable
 * only through devDependencies. Such packages are not in the app's runtime
 * bundle, so their vulnerable code cannot run at runtime. Requires OSV data
 * (filters on flagged vulnerabilities) — the server has it.
 */
export function packageScope(inventory: InventoryReport, pkg: string): 'prod' | 'dev' {
  const entries = inventory.dependencies.filter((d) => d.name === pkg && d.vulnerabilities.length > 0);
  return entries.length > 0 && entries.every((d) => d.scope === 'dev') ? 'dev' : 'prod';
}

/**
 * Dev-only classification WITHOUT OSV data: dev iff every graph entry for the
 * package is dev-scoped. Used by the CLI, which runs inventory with `skipOsv`
 * (no `vulnerabilities` to filter on) and drives analysis from the specs instead.
 */
export function packageScopeByName(inventory: InventoryReport, pkg: string): 'prod' | 'dev' {
  const entries = inventory.dependencies.filter((d) => d.name === pkg);
  return entries.length > 0 && entries.every((d) => d.scope === 'dev') ? 'dev' : 'prod';
}

/**
 * The minimal set of packages to analyze to trace a package's RUNTIME
 * reachability: every package on a prod (runtime) dependency path to it, plus
 * the package itself. This is what "deep analyze" descends into — bounded per
 * package (one path at a time), which is the strategy that avoids the OOM of
 * full-mode analyzing the whole tree at once. Dev-only intermediates are
 * excluded (they aren't in the runtime bundle).
 */
export function prodPathPackages(inventory: InventoryReport, pkg: string): string[] {
  const set = new Set<string>();
  for (const d of inventory.dependencies) {
    if (d.name === pkg && d.scope === 'prod') {
      for (const p of d.pathInTree) if (p !== APP_PACKAGE_SENTINEL) set.add(p);
    }
  }
  set.add(pkg);
  return [...set];
}

/**
 * The analysis scope for a package: its prod path(s) UNION its potential callers.
 *
 * `prodPathPackages` alone is incomplete because `pathInTree` keeps only ONE path
 * per `name@version` — see `dep-graph.ts` for the `form-data`/`axios` case where
 * the real caller is dropped and the verdict falls from `reachable` to
 * `used-in-app`. The caller closure restores those parents.
 *
 * Dev-only packages are excluded from the caller side, matching the prod-only
 * filter on the path side: they are not in the runtime bundle, so analyzing them
 * spends memory (the binding constraint) with no reachable code to find.
 *
 * `rev` is optional so callers that cannot build it (no `node_modules`) degrade to
 * exactly today's behaviour rather than failing.
 */
export function analysisScopePackages(
  inventory: InventoryReport,
  rev: ReverseDepEdges | undefined,
  pkg: string,
): string[] {
  return analysisScope(inventory, rev, pkg, {}).packages;
}

/** What `analysisScope` decided for one package, for the report and the log. */
export interface ScopeDecision {
  /** The packages Jelly descends into: prod path ∪ kept callers. */
  packages: string[];
  /** The package's own prod dependency path(s), never pruned or capped. */
  prodPath: string[];
  /** Callers the reverse-dependency closure found, before pruning and the cap. */
  callers: string[];
  /** Callers the app provably cannot load (bounded load closure omits them, no config names them). */
  prunedByClosure: string[];
  /** Callers outside the closure kept because a config file names them (build-time tooling: a loader, a Babel/PostCSS plugin). */
  keptByConfig: string[];
  /** The cap applied (undefined = none). */
  cap?: number;
  /** True when the cap dropped callers — the analysis is then REDUCED, never a proof of `not-reachable`. */
  capped: boolean;
  /** Callers the cap dropped, farthest from the app first. */
  dropped: string[];
}

export interface ScopeOptions {
  /** The app's static load closure, when bounded: a caller it omits cannot run, so it cannot be the caller that matters. */
  loadClosure?: { bounded: boolean; loadedPackages: ReadonlySet<string> } | null;
  /** Packages a config file names by string (`configNamedPackages`); kept as callers even outside the closure. */
  configNamed?: ReadonlySet<string>;
  /** Maximum number of packages in the scope (prod path always kept); undefined or 0 = no cap. */
  cap?: number;
}

/**
 * The analysis scope for a package, decided in three steps that the report can
 * show:
 *
 *  1. prod path ∪ caller closure, as before (`callerPackages`; dev-only excluded);
 *  2. PRUNE a caller the app provably cannot load: the load closure is bounded and
 *     omits it, and no config file names it. A package nothing can load adds no
 *     call-graph edge the entries can reach, so leaving it out loses nothing;
 *     a config-named package (a webpack loader, a Babel or PostCSS plugin) is
 *     build-time tooling the closure does not walk, and is kept to stay safe;
 *  3. CAP the remainder: callers ranked by their distance from the app (shortest
 *     `pathInTree`, then name) and cut at `cap` — the prod path is never cut. A
 *     hoisted utility's caller closure is its whole dependent family (lodash on
 *     the 2026-12-02 audit project: 29 chart packages, >8 GB in Jelly on either
 *     surface); the cap is what keeps one such package from taking the run with
 *     it. A capped scope is a REDUCED analysis: the caller that matters may be
 *     among the dropped, so "no path" reads `unknown`, never `not-reachable`.
 */
export function analysisScope(
  inventory: InventoryReport,
  rev: ReverseDepEdges | undefined,
  pkg: string,
  opts: ScopeOptions,
): ScopeDecision {
  const prodPath = prodPathPackages(inventory, pkg);
  const prodSet = new Set(prodPath);
  let callers: string[] = [];
  if (rev) {
    const isDevOnly = (name: string): boolean => packageScopeByName(inventory, name) === 'dev';
    callers = [...callerPackages(rev, pkg, isDevOnly)].filter((c) => !prodSet.has(c));
  }
  const prunedByClosure: string[] = [];
  const keptByConfig: string[] = [];
  let kept = callers;
  if (opts.loadClosure?.bounded) {
    const loaded = opts.loadClosure.loadedPackages;
    kept = [];
    for (const c of callers) {
      if (loaded.has(c)) kept.push(c);
      else if (opts.configNamed?.has(c)) {
        kept.push(c);
        keptByConfig.push(c);
      } else prunedByClosure.push(c);
    }
  }
  // Rank by distance from the app: the package the app imports directly is the
  // likeliest real caller; a leaf of a dependent family the least.
  const depth = new Map<string, number>();
  for (const d of inventory.dependencies) {
    const n = d.pathInTree.length;
    const cur = depth.get(d.name);
    if (cur === undefined || n < cur) depth.set(d.name, n);
  }
  kept.sort((a, b) => (depth.get(a) ?? Infinity) - (depth.get(b) ?? Infinity) || a.localeCompare(b));
  let dropped: string[] = [];
  const cap = opts.cap && opts.cap > 0 ? opts.cap : undefined;
  if (cap !== undefined) {
    const room = Math.max(0, cap - prodPath.length);
    if (kept.length > room) {
      dropped = kept.slice(room).reverse();
      kept = kept.slice(0, room);
    }
  }
  return {
    packages: [...new Set([...prodPath, ...kept])],
    prodPath,
    callers,
    prunedByClosure,
    keptByConfig,
    ...(cap !== undefined ? { cap } : {}),
    capped: dropped.length > 0,
    dropped,
  };
}

const CONFIG_FILES = [
  'next.config.js', 'next.config.mjs', 'next.config.cjs', 'next.config.ts',
  'babel.config.js', 'babel.config.cjs', 'babel.config.mjs', 'babel.config.json',
  '.babelrc', '.babelrc.js', '.babelrc.cjs', '.babelrc.json',
  'postcss.config.js', 'postcss.config.cjs', 'postcss.config.mjs', 'postcss.config.json',
  'webpack.config.js', 'webpack.config.cjs', 'webpack.config.mjs', 'webpack.config.ts',
  'tailwind.config.js', 'tailwind.config.cjs', 'tailwind.config.mjs', 'tailwind.config.ts',
];
const PKG_NAME_RE = /['"`]((?:@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*)(?:\/[^'"`]*)?['"`]/g;

/**
 * Packages the project's build configs name by STRING — a webpack loader
 * (`'html-loader'`), a Babel preset/plugin, a PostCSS/Tailwind plugin — which the
 * load closure does not walk (it follows imports, and these are loaded by the
 * toolchain by name). Scanned as text, never executed; only names present in the
 * inventory count. Used to keep such a package as a caller even when the closure
 * omits it.
 */
export async function configNamedPackages(
  projectRoot: string,
  inventory: InventoryReport,
): Promise<Set<string>> {
  const installed = new Set(inventory.dependencies.map((d) => d.name));
  const out = new Set<string>();
  const texts: string[] = [];
  for (const f of CONFIG_FILES) {
    try {
      texts.push(await fs.readFile(path.join(projectRoot, f), 'utf8'));
    } catch {
      /* absent */
    }
  }
  try {
    const manifest = JSON.parse(await fs.readFile(path.join(projectRoot, 'package.json'), 'utf8'));
    for (const key of ['babel', 'postcss', 'browserslist']) if (manifest[key]) texts.push(JSON.stringify(manifest[key]));
  } catch {
    /* no manifest */
  }
  for (const text of texts) {
    for (const m of text.matchAll(PKG_NAME_RE)) {
      const name = m[1]!;
      if (installed.has(name)) out.add(name);
    }
  }
  return out;
}

/**
 * Build a definitive not-reachable report for a package WITHOUT running Jelly —
 * one finding per advisory, all `not-reachable`. Shared by the Jelly-less
 * fast-paths (dev-only scope, static load-closure proof); both rest on a sound
 * Stage-1/static fact, so `analysisReduced` is false (not subject to downgrade).
 */
function packageNotReachableReport(
  pkg: string,
  projectPath: string,
  advisories: { advisoryId: string; aliases: string[] }[],
  installedVersions: string[],
  reason: string,
): ReachabilityReport {
  const findings = advisories.map((v) => ({
    advisoryId: v.advisoryId,
    package: pkg,
    verdict: 'not-reachable' as const,
    reason,
    targets: [],
    aliases: v.aliases,
    versionRange: '',
    installedVersions,
    // Not reachable ⇒ never confirmed.
    confirmed: false,
    // A package-presence conclusion (dev-only / load-closure), not a matched call.
    informational: true,
  }));
  return {
    project: projectPath,
    generatedAt: new Date().toISOString(),
    entryPoints: [],
    scopeMode: 'include-packages',
    analysisReduced: false,
    includedPackages: [pkg],
    jelly: { analysisErrors: 0, analysisWarnings: 0, reachablePackages: 0, reachableUnresolvedCalls: 0, truncated: false, approx: false, approxDropped: false },
    specCount: advisories.length,
    applicableSpecCount: advisories.length,
    summary: { reachable: 0, 'used-in-app': 0, unknown: 0, 'not-reachable': findings.length },
    confirmedCount: 0,
    findings,
  };
}

/** Reason string for a dev-only package's not-reachable report. */
function devOnlyReason(pkg: string): string {
  return (
    `"${pkg}" is a dev-only dependency (reachable only through devDependencies). It is not ` +
    `shipped in the app's runtime bundle, so its code cannot run at runtime — not reachable.`
  );
}

/**
 * Build a definitive not-reachable report for a dev-only package WITHOUT running
 * Jelly (advisories from OSV data — the server path).
 */
export function devOnlyReport(
  inventory: InventoryReport,
  pkg: string,
  projectPath: string,
): ReachabilityReport {
  const dep = inventory.dependencies.find((d) => d.name === pkg && d.vulnerabilities.length > 0);
  const advisories = (dep?.vulnerabilities ?? []).map((v) => ({
    advisoryId: v.osvId,
    aliases: v.aliases,
  }));
  const installedVersions = [
    ...new Set(inventory.dependencies.filter((d) => d.name === pkg).map((d) => d.version)),
  ];
  return packageNotReachableReport(pkg, projectPath, advisories, installedVersions, devOnlyReason(pkg));
}

/**
 * Dev-only not-reachable report driven by the SPECS (no OSV needed) — the CLI
 * path. Mirrors `devOnlyReport` but derives advisories from the specs, so it
 * works with a `skipOsv` inventory.
 */
export function devOnlyReportFromSpecs(
  pkg: string,
  projectPath: string,
  specs: VulnerableFunctionSpec[],
  installedVersions: string[],
): ReachabilityReport {
  const advisories = specs.map((s) => ({ advisoryId: s.advisoryId, aliases: s.aliases ?? [] }));
  return packageNotReachableReport(pkg, projectPath, advisories, installedVersions, devOnlyReason(pkg));
}

/**
 * Build a definitive not-reachable report for a package the app's static
 * import/require closure proves it CANNOT LOAD — WITHOUT the expensive Jelly
 * descent into the package's (often build-tooling) dependency path. The
 * fast-path counterpart of the in-engine `staticLoadProof`.
 */
export function staticLoadNotReachableReport(
  pkg: string,
  projectPath: string,
  specs: VulnerableFunctionSpec[],
  installedVersions: string[],
  boundedNote?: string,
): ReachabilityReport {
  const advisories = specs.map((s) => ({ advisoryId: s.advisoryId, aliases: s.aliases ?? [] }));
  const report = packageNotReachableReport(
    pkg,
    projectPath,
    advisories,
    installedVersions,
    notLoadedByClosureReason(pkg, boundedNote),
  );
  // The same proof the engine names when IT decides the package (`provedBy`): the
  // fast path is that proof taken early, so its findings say so too.
  for (const f of report.findings) f.provedBy = 'static-load';
  return report;
}

/**
 * A spec is "function-level" when any of its patterns targets a member of the
 * package (e.g. `call <lodash>.template`) rather than the bare package (e.g.
 * `import <lodash>`). Function-level specs pinpoint the vulnerable API.
 */
export function isFunctionLevel(spec: VulnerableFunctionSpec): boolean {
  const patterns = Array.isArray(spec.apiPattern) ? spec.apiPattern : [spec.apiPattern];
  return patterns.some((p) => />\s*\./.test(p));
}

/**
 * Every spec a user can CHOOSE to run for a package: curated in-range specs (one
 * per advisory). Only CURATED (uploaded/generated) in-range specs make a package
 * analyzable — there is no synthesized package-level fallback.
 */
export function choosableSpecsForPackage(
  projectSpecs: VulnerableFunctionSpec[],
  pkg: string,
  installed: string[],
): { spec: VulnerableFunctionSpec; source: 'curated' }[] {
  return projectSpecs
    .filter((s) => s.package === pkg && isApplicable(s, installed))
    .map((spec) => ({ spec, source: 'curated' as const }));
}

/**
 * Resolve the specs to actually run for a package. By default runs every in-range
 * advisory, preferring the function-level spec where an advisory has both;
 * `advisoryIds` runs exactly the selected specs.
 * Returns no specs when the package has no associated spec — the caller must then
 * refuse to analyze it (deep analyze requires a spec).
 */
export function resolveSpecsForPackage(
  projectSpecs: VulnerableFunctionSpec[],
  pkg: string,
  installed: string[],
  advisoryIds?: string[],
): { specs: VulnerableFunctionSpec[]; precision: AnalysisPrecision } {
  const choosable = choosableSpecsForPackage(projectSpecs, pkg, installed);
  let picked = choosable;
  if (advisoryIds && advisoryIds.length > 0) {
    const want = new Set(advisoryIds);
    picked = choosable.filter((c) => want.has(c.spec.advisoryId));
  } else {
    // Default auto-selection, PER ADVISORY: a function-level spec pinpoints the
    // vulnerable API and wins over a package-level one for the SAME advisory, but
    // it must never drop another advisory's only spec — one function-level `next`
    // spec used to suppress 23 import-level `next` advisories (1 finding instead
    // of 24), a silent false negative on the project page.
    const byAdvisory = new Map<string, typeof choosable>();
    for (const c of choosable) {
      const group = byAdvisory.get(c.spec.advisoryId);
      if (group) group.push(c);
      else byAdvisory.set(c.spec.advisoryId, [c]);
    }
    picked = [];
    for (const group of byAdvisory.values()) {
      const fn = group.filter((c) => isFunctionLevel(c.spec));
      picked.push(...(fn.length > 0 ? fn : group));
    }
  }
  const specs = picked.map((c) => c.spec);
  return { specs, precision: specs.some(isFunctionLevel) ? 'function' : 'package' };
}
