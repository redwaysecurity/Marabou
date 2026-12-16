import {
  APP_PACKAGE_SENTINEL,
  type FunctionIdentity,
  type ReachabilityFinding,
  type UnknownCause,
  type UnknownReason,
} from '../../core/index.js';
import { specPatterns, type VulnerableFunctionSpec } from '../spec/schema.js';
import type { JellyMatches } from '../jelly/types.js';
import { parseLoc, type CallGraphModel, type ParsedLoc } from './callgraph.js';
import { proveApiAbsent } from './api-absence.js';
import type { ApiUsageIndex } from './api-usage-probe.js';

/** A location's span size (lines dominate columns); narrower = the call expression. */
function locSpan(p: ParsedLoc): number {
  const lines = (p.endLine ?? p.startLine ?? 0) - (p.startLine ?? 0);
  const cols = (p.endCol ?? p.startCol ?? 0) - (p.startCol ?? 0);
  return lines * 100000 + cols;
}

/**
 * The ACTUAL vulnerable-call location within `fn`: the narrowest match span
 * enclosed by it (the call expression, not the function's own definition span).
 * Reuses `fn`'s display file (the match is in the same file). Undefined when no
 * enclosed match has a resolvable line.
 */
/**
 * The match site a finding's evidence leads to, chosen so that it does NOT depend
 * on the order Jelly listed the matches in. That order follows the pattern list,
 * i.e. the spec order — the CLI's file order, the web's library row order — and
 * the 2026-12-02 CLI-vs-web audit found 190 findings whose evidence path, call
 * site and reason differed for that reason alone. Shortest entry→site path first
 * (fewest hops, the most direct evidence), then (file, line) of the target
 * function, then the index as a last stable resort.
 */
export function chooseTarget(
  candidates: number[],
  model: CallGraphModel,
  parent: Map<number, number>,
): number {
  let best = candidates[0]!;
  let bestKey: [number, string, number, number] | undefined;
  for (const i of candidates) {
    const id = model.identityOf(i);
    const key: [number, string, number, number] = [model.pathIndicesTo(i, parent).length, id.file, id.line, i];
    if (
      bestKey === undefined ||
      key[0] < bestKey[0] ||
      (key[0] === bestKey[0] && (key[1] < bestKey[1] || (key[1] === bestKey[1] && (key[2] < bestKey[2] || (key[2] === bestKey[2] && key[3] < bestKey[3])))))
    ) {
      best = i;
      bestKey = key;
    }
  }
  return best;
}

function callSiteFor(
  model: CallGraphModel,
  matchLocs: string[],
  fn: number,
): { file: string; line: number } | undefined {
  let best: ParsedLoc | undefined;
  for (const loc of matchLocs) {
    if (model.enclosingFunctionForLocString(loc) !== fn) continue;
    const p = parseLoc(loc);
    if (!p || p.startLine == null) continue;
    if (!best || locSpan(p) < locSpan(best)) best = p;
  }
  if (!best || best.startLine == null) return undefined;
  return { file: model.identityOf(fn).file, line: best.startLine };
}

/**
 * The spec's API patterns, in a form that fits in a sentence.
 *
 * A real spec can carry a dozen (`axios` has 11), and joining them all produced a
 * 429-character reason in which the actual finding was invisible. The first few
 * identify the API; the count carries the rest.
 */
function capitalize(s: string): string {
  return s.charAt(0).toUpperCase() + s.slice(1);
}

function describePatterns(patterns: string[]): string {
  const MAX = 3;
  if (patterns.length <= MAX) return patterns.join(', ');
  return `${patterns.slice(0, MAX).join(', ')}, +${patterns.length - MAX} more`;
}

/**
 * Name what stopped the static load closure from proving non-loadability.
 *
 * Deliberately SEPARATE from `ambiguity()` below, which counts Jelly's
 * unresolved load sites. They are different mechanisms with different inputs —
 * the closure is Marabou's own import walk and never consults Jelly — and
 * reporting one number while the other is the real blocker sent a reader looking
 * in the wrong place. Measured case: the message cited 3 Jelly sites while a
 * single `require()` in `svgo/lib/svgo-node.js` was what actually held nine
 * packages at `unknown`.
 */
function closureBlocker(proof: VerdictContext['staticLoadProof']): string | undefined {
  if (!proof || proof.bounded) return undefined;
  const blockers = proof.dynamicLoadBlockers ?? [];
  const unresolved = proof.unresolved ?? [];
  const shorten = (f: string): string => {
    const i = f.lastIndexOf('node_modules/');
    return i === -1 ? f : f.slice(i + 'node_modules/'.length);
  };
  if (blockers.length > 0) {
    const first = shorten(blockers[0]!);
    const more = blockers.length > 1 ? ` (and ${blockers.length - 1} more)` : '';
    const bundle = proof.bundleRuleOff ? `; the browser-bundle rule does not apply because ${proof.bundleRuleOff}` : '';
    return `a dynamic require/import in ${first}${more}${bundle}`;
  }
  const pkgs = proof.unresolvedPackages ?? [];
  if (pkgs.length > 0) {
    const first = pkgs[0]!;
    const more = pkgs.length > 1 ? ` (and ${pkgs.length - 1} more package(s))` : '';
    // Naming the package and the file it expected turns a count into a command:
    // an INSTALLED package with no entry point is usually an unbuilt workspace.
    return (
      `"${first.pkg}" is installed but nothing resolved` +
      (first.expected ? ` (expected ${first.expected})` : '') +
      `${more} — usually a monorepo workspace that was never built`
    );
  }
  if (unresolved.length > 0) {
    return `${unresolved.length} import(s) the load walk could not resolve`;
  }
  return undefined;
}

/** Phrase the module-load ambiguity signal (external-capable dynamic requires). */
function ambiguity(count: number): string {
  if (count === Number.MAX_SAFE_INTEGER) return 'no usable entry point';
  return `${count} dynamic require/import site(s) that could load an external package`;
}

export interface VerdictContext {
  model: CallGraphModel;
  matches: JellyMatches;
  reachableSet: Set<number>;
  parent: Map<number, number>;
  /**
   * Over-approximation gate for PACKAGE-loading: the count of dynamic
   * `require`/`import` sites whose specifier could resolve an external package
   * (see analysis/dynamic-requires.ts). Dynamic property/method access — the bulk
   * of Jelly's unsupported-feature warnings — is deliberately excluded because it
   * cannot load a package. `Number.MAX_SAFE_INTEGER` means "no usable entry point".
   */
  ambiguityCount: number;
  /** Package names Jelly observed as loaded/reachable. */
  reachablePackages: Set<string>;
  /**
   * A SOUND static proof of which packages the app can load (see
   * analysis/load-closure.ts). Present only under a reduced analysis, where it
   * lets a `not-reachable` survive the reduced-collapse: if the closure is
   * `bounded` and does NOT contain a package, nothing reachable can load it, so
   * its vulnerable code cannot run — genuinely not-reachable. `null` when no proof
   * was computed (full mode, or the app entry closure was empty).
   */
  staticLoadProof: {
    bounded: boolean;
    loadedPackages: Set<string>;
    /** Files whose dynamic `require`/`import` left the closure unbounded. */
    dynamicLoadBlockers?: string[];
    /** Why the browser-bundle rule did not discount those loads (`LoadClosure.bundleRuleOff`). */
    bundleRuleOff?: string;
    /** What a bounded closure rests on beyond the imports it read (`LoadClosure.boundedNote`). */
    boundedNote?: string;
    unresolved?: string[];
    /** Installed packages whose entry point resolved to nothing, grouped. */
    unresolvedPackages?: { pkg: string; count: number; expected?: string }[];
    /**
     * Packages force-added to `loadedPackages` because the app's FRAMEWORK loads
     * them at runtime even though no app file imports them (e.g. `next`). Used to
     * tell a `framework-internal` unknown (a wider scope won't help) from a plain
     * `reduced-scope` one (it might).
     */
    frameworkRuntime?: Set<string>;
    /** Why each `frameworkRuntime` package was force-added — appended to the reason. */
    frameworkRuntimeWhy?: Record<string, string>;
    /**
     * Where the specs' terminal member names are spelled across the closure
     * (see analysis/api-usage-probe.ts) — the evidence for the API-absence
     * proof, the one way a LOADED package's advisory can still reach
     * `not-reachable`. Absent when the closure was computed without a probe.
     */
    apiUsage?: ApiUsageIndex;
  } | null;
  /**
   * True when the analysis was deliberately reduced (the default app-only scope
   * or --analyze-packages, bounded via --max-indirections, or truncated by
   * timeout). A reduced analysis only REMOVES edges, so a found
   * path is still real (`reachable` stays valid) but "no path" can no longer be
   * trusted — every `not-reachable` is downgraded to `unknown`.
   */
  reducedAnalysis: boolean;
}

/** The concise, imperative next action shown per unknown cause. */
const UNKNOWN_NEXT_STEP: Record<UnknownCause, string> = {
  'no-entry-points':
    'No entry point was detected, so the whole analysis is blind — every verdict ' +
    'degrades to unknown. Check entry detection or pass --entry (web: set the ' +
    "project's entry) and re-run.",
  'called-in-dependency':
    'Triage the dynamic load site(s): if none of them can load this package, the ' +
    'call sits in dead code (not-reachable).',
  'dynamic-load-possible':
    'Judge whether the dynamic load site can reach this package at runtime — ' +
    'build-time tooling that never ships in the bundle cannot.',
  'loaded-no-match':
    "Check the spec's apiPattern against the advisory's real API and search the " +
    'code for that call — an alias, re-export or dynamic dispatch can hide it.',
  'reduced-scope':
    'A wider scope (--analyze-packages, or a deeper taint scope) may prove ' +
    'not-reachable; otherwise the static load-closure already bounds the risk.',
  'framework-internal':
    'The vulnerable code lives inside the app framework runtime (e.g. next), which ' +
    'the app never calls directly — a wider scope will NOT help; only server-side ' +
    'framework modelling could confirm it. Assess exposure by the installed version ' +
    'and configuration.',
};

const unknownReason = (cause: UnknownCause): UnknownReason => ({
  cause,
  nextStep: UNKNOWN_NEXT_STEP[cause],
});

/** The `unknownReason` for a cause, with its standard next step — for reports built outside the verdict engine. */
export function unknownReasonFor(cause: UnknownCause): UnknownReason {
  return unknownReason(cause);
}

/**
 * The unknown cause for a `not-reachable` withheld ONLY because the analysis was
 * reduced. If the package is the app's framework runtime (force-added to the load
 * closure), a wider scope will not help — its vulnerable code is framework-internal;
 * otherwise a wider scope might settle it.
 */
const reducedUnknown = (ctx: VerdictContext, pkg: string): UnknownReason =>
  unknownReason(
    ctx.staticLoadProof?.frameworkRuntime?.has(pkg) ? 'framework-internal' : 'reduced-scope',
  );

/**
 * Why a force-loaded package is in the closure, as a sentence for the reason:
 * the load it describes is one no app import shows, so without it a reader
 * would contradict the verdict with a grep.
 */
const runtimeNote = (ctx: VerdictContext, pkg: string): string => {
  const why = ctx.staticLoadProof?.frameworkRuntimeWhy?.[pkg];
  return why ? ` "${pkg}" is loaded by the framework or build toolchain rather than by an app import: ${why}.` : '';
};

/** Suffix appended to a downgraded reason when the analysis was reduced. */
const REDUCED_NOTE =
  ' The analysis was scope-limited/bounded, so unanalyzed code could still ' +
  'reach it — reported as unknown rather than not-reachable.';

/**
 * The reason a package is `not-reachable` because the static load-closure proves
 * nothing reachable can load it. Shared so the verdict engine and the server's
 * package-level shortcut (candidates.ts) stay in lockstep.
 */
export function notLoadedByClosureReason(pkg: string, boundedNote?: string): string {
  return (
    `Package "${pkg}" is never loaded from the app's entry points: a full static import/require ` +
    `closure of the app confirms nothing reachable imports it (and the closure has no dynamic or ` +
    `unresolved load that could) — not reachable.` +
    (boundedNote ? ` ${boundedNote}` : '')
  );
}

/**
 * Decide a reachability verdict for one (version-applicable) spec.
 *
 * OVER-APPROXIMATION CONTRACT — a false negative is the worst error:
 *  - `reachable`     : the vulnerable API is used in a function reachable from an entry point.
 *  - `unknown`       : ambiguity (dynamic dispatch/require, unresolved code, JS↔native), OR
 *                      the package is loaded but the pattern did not match (usage may be
 *                      dynamic/aliased / the spec pattern may be incomplete).
 *  - `not-reachable` : ONLY when the analysis fully resolved the relevant region and the
 *                      vulnerable API is provably not reached. Note this rests on Jelly's
 *                      (intentionally unsound) call graph; see README caveats.
 */
export function verdictForSpec(
  jellyId: string,
  spec: VulnerableFunctionSpec,
  ctx: VerdictContext,
): ReachabilityFinding {
  const patternsDesc = describePatterns(specPatterns(spec));
  const matchLocs = ctx.matches[jellyId] ?? [];

  // Map every match location to its enclosing function; collect unique indices.
  const matchFns = new Set<number>();
  for (const loc of matchLocs) {
    const fn = ctx.model.enclosingFunctionForLocString(loc);
    if (fn !== undefined) matchFns.add(fn);
  }
  const targets: FunctionIdentity[] = [...matchFns].map((i) => ctx.model.identityOf(i));

  const reachableMatchFns = [...matchFns].filter((i) => ctx.reachableSet.has(i));

  const base = { advisoryId: spec.advisoryId, package: spec.package };

  if (reachableMatchFns.length > 0) {
    const target = chooseTarget(reachableMatchFns, ctx.model, ctx.parent);
    const evidencePath = ctx.model.pathTo(target, ctx.parent);
    const callSite = callSiteFor(ctx.model, matchLocs, target);
    // Say so when part of the path rests on a FRAMEWORK MODEL rather than on a
    // call Jelly observed. The edge is sound (the framework's own contract
    // guarantees the invocation), but an analyst reading the evidence must be
    // able to tell a traced JS call from a modelled one.
    const viaFramework = ctx.model.pathUsesFrameworkEdge(
      ctx.model.pathIndicesTo(target, ctx.parent),
    );
    return {
      ...base,
      verdict: 'reachable',
      targets,
      evidencePath,
      ...(callSite ? { callSite } : {}),
      reason:
        `Vulnerable API (${patternsDesc}) is used in code reachable from an entry point.` +
        (viaFramework
          ? ' Part of the path is a framework-mediated invocation (e.g. a React Native ' +
            'handler the runtime calls): the edge comes from a documented framework ' +
            'guarantee, not from a call observed in the JavaScript.'
          : ''),
    };
  }

  // The vulnerable API is called in the APP's own source, but no path from the
  // entry could be traced. In React Native the framework invokes the code (e.g.
  // an onPress handler / render) which the static analysis cannot follow, so the
  // enclosing function has no traced caller. The code still ships and runs when
  // the framework calls it → high-confidence usage, inferred reachability.
  // This holds even under a reduced analysis (it rests on a real match).
  const appMatchFns = [...matchFns].filter(
    (i) => ctx.model.identityOf(i).package === APP_PACKAGE_SENTINEL,
  );
  if (appMatchFns.length > 0) {
    const chosen = chooseTarget(appMatchFns, ctx.model, ctx.parent);
    const site = ctx.model.identityOf(chosen);
    const callSite = callSiteFor(ctx.model, matchLocs, chosen);
    return {
      ...base,
      verdict: 'used-in-app',
      targets,
      evidencePath: [site],
      ...(callSite ? { callSite } : {}),
      reason:
        `The application's own code calls the vulnerable API (${patternsDesc}) at ` +
        `${site.file}:${site.line >= 0 ? site.line : '?'}, but the path from the entry point could ` +
        `not be traced (likely framework-mediated invocation, e.g. a React event handler/render). ` +
        `The code ships in the bundle and runs when the framework invokes it.`,
    };
  }

  // SOUND static proof of non-loadability. If the app's full static import/require
  // closure is bounded (no dynamic-external or unresolved load that could hide a
  // path) and does NOT contain this package, then nothing reachable can load it —
  // its vulnerable code (whether matched in dead dependency code or never matched)
  // cannot run. This survives the reduced-analysis collapse and even overrides the
  // ambiguity gate, because the closure itself accounts for every load site.
  const provenNotLoaded =
    ctx.staticLoadProof?.bounded === true && !ctx.staticLoadProof.loadedPackages.has(spec.package);
  if (provenNotLoaded) {
    return {
      ...base,
      verdict: 'not-reachable',
      targets,
      reason: notLoadedByClosureReason(spec.package, ctx.staticLoadProof?.boundedNote),
      provedBy: 'static-load',
    };
  }

  if (matchFns.size > 0) {
    // The API is used, but only inside DEPENDENCY code not reachable from the
    // entries (app-code matches were handled above).
    if (ctx.ambiguityCount > 0) {
      const noEntry = ctx.ambiguityCount === Number.MAX_SAFE_INTEGER;
      return {
        ...base,
        verdict: 'unknown',
        targets,
        reason:
          `The vulnerable API (${patternsDesc}) IS called, but only inside dependency code with ` +
          `no traced path from an entry point. ${capitalize(ambiguity(ctx.ambiguityCount))} could ` +
          `still open one, so it cannot be ruled out. To settle it: check whether any of those ` +
          `sites can load this package — if none can, the call is dead code.`,
        unknownReason: unknownReason(noEntry ? 'no-entry-points' : 'called-in-dependency'),
      };
    }
    return {
      ...base,
      verdict: ctx.reducedAnalysis ? 'unknown' : 'not-reachable',
      targets,
      reason:
        `Vulnerable API (${patternsDesc}) is used only in code not reachable from the configured ` +
        `entry points (no dynamic ambiguity detected in reachable code).` +
        (ctx.reducedAnalysis ? REDUCED_NOTE + runtimeNote(ctx, spec.package) : ''),
      ...(ctx.reducedAnalysis ? { unknownReason: reducedUnknown(ctx, spec.package) } : {}),
    };
  }

  // No pattern match anywhere.
  const packageReachable =
    ctx.reachablePackages.has(spec.package) || ctx.model.packageAppearsInFiles(spec.package);

  if (!packageReachable) {
    if (ctx.ambiguityCount > 0) {
      // Name the CLOSURE's blocker when there is one: that is what actually
      // withheld `not-reachable` here, and it is the thing a reader can act on.
      const blocker = closureBlocker(ctx.staticLoadProof);
      const noEntry = ctx.ambiguityCount === Number.MAX_SAFE_INTEGER;
      return {
        ...base,
        verdict: 'unknown',
        targets: [],
        reason:
          `Nothing in the app was seen loading "${spec.package}", and its vulnerable API is not ` +
          `called anywhere analysed — but it is not reported safe, because ` +
          `${blocker ?? ambiguity(ctx.ambiguityCount)} could load anything, so "never loaded" ` +
          `cannot be proven. To settle it: judge whether that site can reach "${spec.package}" ` +
          `at runtime (build-time tooling that never ships cannot). One such site usually holds ` +
          `several packages at "unknown".`,
        unknownReason: unknownReason(noEntry ? 'no-entry-points' : 'dynamic-load-possible'),
      };
    }
    return {
      ...base,
      verdict: ctx.reducedAnalysis ? 'unknown' : 'not-reachable',
      targets: [],
      reason:
        `Package "${spec.package}" is never loaded from the configured entry points.` +
        (ctx.reducedAnalysis ? REDUCED_NOTE + runtimeNote(ctx, spec.package) : ''),
      ...(ctx.reducedAnalysis ? { unknownReason: reducedUnknown(ctx, spec.package) } : {}),
    };
  }

  // Package is loaded but the vulnerable API pattern did not match. Before
  // settling for `unknown`, the API-ABSENCE proof (analysis/api-absence.ts): a
  // method is called by NAME, and if the name is spelled in none of the files
  // the bounded closure can load outside the package itself, nothing can call
  // it. Sound for the same reason the load-closure proof is — the closure is a
  // superset of what runs — and it also overrides the ambiguity gate, because
  // a dynamic LOAD cannot conjure a method name the text does not contain.
  // A framework/build-injected package is called by ITS OWN code (the Next server,
  // the compiled output) — inside the package, which the name scan excludes — so
  // "spelled nowhere outside the package" proves nothing about it.
  const injected = ctx.staticLoadProof?.frameworkRuntime?.has(spec.package) === true;
  const absence = injected
    ? {
        kind: 'blocked' as const,
        names: [] as string[],
        blocker: `"${spec.package}" is loaded by the framework or build toolchain, whose own code inside the package can call the API without the app ever spelling its name`,
      }
    : proveApiAbsent(spec, ctx.staticLoadProof?.apiUsage, ctx.staticLoadProof?.bounded === true);
  if (absence.kind === 'proven' && absence.by === 'binding-absence') {
    const names = absence.names.map((n) => `\`${n}\``).join(', ');
    return {
      ...base,
      verdict: 'not-reachable',
      targets: [],
      reason:
        `"${spec.package}" is loaded by the app, but its vulnerable API (${patternsDesc}) cannot be ` +
        `reached: following every binding of the module in the app's own files and in the files that ` +
        `import it, among the ${absence.filesScanned} files the app can statically load, none is ` +
        `${absence.bindings.join('; ')}` +
        (absence.names.length ? `, and the member name${absence.names.length === 1 ? '' : 's'} ${names} ${absence.names.length === 1 ? 'is' : 'are'} spelled nowhere that could call ${absence.names.length === 1 ? 'it' : 'them'}` : '') +
        `. No binding escapes as a plain value, the package is not re-exported, no importer carries a ` +
        `bundler runtime or dispatches by a computed name (binding-absence proof).`,
      apiAbsenceProof: { names: absence.names, filesScanned: absence.filesScanned, bindings: absence.bindings },
      provedBy: 'binding-absence',
    };
  }
  if (absence.kind === 'proven') {
    const names = absence.names.map((n) => `\`${n}\``).join(', ');
    return {
      ...base,
      verdict: 'not-reachable',
      targets: [],
      reason:
        `"${spec.package}" is loaded by the app, but its vulnerable API (${patternsDesc}) cannot be ` +
        `called: the member name${absence.names.length === 1 ? '' : 's'} ${names} ` +
        `${absence.names.length === 1 ? 'is' : 'are'} spelled nowhere — as a property, a key, an import ` +
        `or a string — in the app's own files or in any file that imports "${spec.package}" among the ` +
        `${absence.filesScanned} files the app can statically load (a member reached through a call result ` +
        `is checked in all of them), and no file importing the package dispatches methods by a ` +
        `computed name. A method nothing names cannot be invoked.`,
      apiAbsenceProof: { names: absence.names, filesScanned: absence.filesScanned },
      provedBy: 'api-absence',
    };
  }
  const blocked = absence.kind === 'blocked' ? ` The static name scan could not rule the call out: ${absence.blocker}.` : '';
  return {
    ...base,
    verdict: 'unknown',
    targets: [],
    reason:
      `"${spec.package}" IS loaded by the app, but its vulnerable API (${patternsDesc}) was not ` +
      `seen being called. Not reported safe because a call can be invisible to static analysis: ` +
      `reached through an alias or a re-export, invoked dynamically, or simply not covered by ` +
      `this spec's pattern.${blocked}${runtimeNote(ctx, spec.package)} To settle it: check the pattern against the advisory's real API, ` +
      `then search the code for that call.`,
    unknownReason: unknownReason('loaded-no-match'),
  };
}
