import type { FunctionIdentity } from './function-identity.js';
import type { TechniqueDescriptor } from './flow-graph.js';

/**
 * Reachability verdict per vulnerability, on a confidence ladder:
 *
 *  - `reachable`    — a complete static call path from an entry point to the
 *                     vulnerable call site was traced (proven; has evidencePath).
 *  - `used-in-app`  — the vulnerable API is called from the application's OWN
 *                     source, but no path from the entry could be traced. This is
 *                     the React-Native blind spot: the framework invokes the code
 *                     (e.g. an `onPress` handler / render), which the static
 *                     analysis cannot follow. The code ships in the bundle and
 *                     runs when the framework calls it — high-confidence usage,
 *                     inferred (not proven) reachability.
 *  - `unknown`      — ambiguity (dynamic dispatch/require, eval, JS↔native), or
 *                     the package is loaded but the pattern did not match.
 *  - `not-reachable`— the vulnerable API is not called anywhere analyzed (or the
 *                     package is never loaded), with no ambiguity.
 *
 * OVER-APPROXIMATION CONTRACT (security tool): a false negative — calling
 * something `not-reachable` when it actually is — is the worst possible error.
 * `not-reachable` may only be emitted when the analysis fully resolved the
 * relevant region and found no use. Any ambiguity must downgrade to `unknown`
 * (or a stronger verdict), never silently to `not-reachable`.
 */
export type Verdict = 'reachable' | 'used-in-app' | 'unknown' | 'not-reachable';

/**
 * WHY a verdict is `unknown`, as a machine-readable category so a reader can group,
 * filter and act on the many distinct reasons the single word `unknown` conflates.
 * Each maps 1:1 to a branch in `verdictForSpec`; the `nextStep` on {@link UnknownReason}
 * is the concise action for that cause.
 *
 *  - `no-entry-points`      — no entry point was detected, so NOTHING could be traced
 *                             and every verdict is blind. The dominant fix is upstream
 *                             (entry detection / `--entry`), not per-finding triage.
 *  - `called-in-dependency` — the vulnerable API IS called, but only inside dependency
 *                             code with no traced path from an entry; a dynamic load
 *                             site keeps a path open, so it can't be ruled out.
 *  - `dynamic-load-possible`— the package was not seen loading and its API is not called
 *                             anywhere analysed, but a dynamic load site could still pull
 *                             it in, so "never loaded" can't be proven.
 *  - `loaded-no-match`      — the package IS loaded but the vulnerable pattern did not
 *                             match (alias / re-export / dynamic call / incomplete spec).
 *  - `reduced-scope`        — would be `not-reachable`, but the analysis was narrowed
 *                             (app-only / bounded fixpoint / timeout); a wider scope
 *                             could settle it.
 *  - `framework-internal`   — the vulnerable code lives inside the app's FRAMEWORK
 *                             runtime (e.g. Next.js), which the app never calls directly;
 *                             a wider scope will NOT help — only server-side framework
 *                             modelling would, so it is inherently unconfirmable here.
 */
export type UnknownCause =
  | 'no-entry-points'
  | 'called-in-dependency'
  | 'dynamic-load-possible'
  | 'loaded-no-match'
  | 'reduced-scope'
  | 'framework-internal';

export interface UnknownReason {
  cause: UnknownCause;
  /** One concise, imperative next action for the analyst working this finding. */
  nextStep: string;
}

/**
 * One hop of an evidence path: the enclosing function, PLUS where inside it the
 * call to the next hop happens.
 *
 * It extends `FunctionIdentity` rather than modifying it, deliberately. That
 * type's `line` is the function's DECLARATION line and is part of `functionKey`,
 * the identity the runtime tracer overlays on — repurposing it for a call site
 * would silently break that join. So the call position rides alongside.
 */
export interface EvidenceStep extends FunctionIdentity {
  /**
   * 1-based line in `file` where this function calls the NEXT step. Absent on the
   * terminal step (which has no next hop — `callSite` below is its real position)
   * and whenever the edge's call site could not be resolved; consumers fall back
   * to `line`, the function's declaration.
   */
  callLine?: number;
  /**
   * How many distinct sites in this function call the next step, when more than
   * one. The BFS proves THAT the edge exists, not which of several call sites
   * carried it, so an ambiguous hop says so instead of presenting the first line
   * as though it were the only one.
   */
  callSites?: number;
  /**
   * This hop reaches the NEXT one through a framework-mediated invocation rather
   * than a call observed in the JavaScript — with the contract(s) that assert it.
   *
   * Until now the whole path carried a single boolean (`pathUsesFrameworkEdge`),
   * rendered as one fixed sentence on the verdict `reason`: it said that SOME
   * hop was modelled without saying which, by which framework, or on what
   * documented grounds. A reader could not check the claim.
   *
   * An ARRAY because several contracts can justify one edge. Absent on an
   * ordinary traced hop, and absent on a hop whose edge Jelly also observed —
   * corroboration is not mediation.
   */
  via?: TechniqueDescriptor[];
}

export interface ReachabilityFinding {
  advisoryId: string;
  package: string;
  verdict: Verdict;
  /** Vulnerable functions located in the analyzed code. */
  targets: FunctionIdentity[];
  /** Entry-point → target path, when reachable. */
  evidencePath?: EvidenceStep[];
  /**
   * The ACTUAL vulnerable-call location (narrowest match span), as opposed to the
   * enclosing function that `evidencePath`/`targets` carry (whose line is the
   * function's definition — often line 1 for module-level or import-bound uses).
   * For display of the trace terminal / "call site". Absent when no match had a
   * resolvable span.
   */
  callSite?: { file: string; line: number };
  /** Why this verdict was reached (records over-approximation causes). */
  reason: string;
  /**
   * Structured cause + next action, present ONLY when `verdict === 'unknown'`. The
   * prose `reason` above stays the human explanation; this makes the CATEGORY
   * machine-readable so surfaces can badge, group and filter the unknowns an analyst
   * must work through. See {@link UnknownCause}.
   */
  unknownReason?: UnknownReason;
  /**
   * The evidence behind a `not-reachable` that rests on the API-ABSENCE proof
   * (see `reachability/analysis/api-absence.ts`): the member names the spec's
   * patterns end in, spelled in none of the `filesScanned` files the app can
   * load outside the package itself. Absent for every other verdict, including
   * a `not-reachable` from the load-closure proof (the package cannot load).
   */
  apiAbsenceProof?: { names: string[]; filesScanned: number; bindings?: string[] };
  /**
   * Which STATIC proof decided a `not-reachable`, when one did: the load closure
   * (`static-load`: the app cannot load the package at all) or the API-absence
   * proof (`api-absence`: it loads, but nothing names the vulnerable member) or
   * the binding-absence proof (`binding-absence`: it loads, but no binding of
   * the module is called/rendered the way a pattern with no member name says).
   * Absent on every other verdict. A static-load conclusion is a package-presence
   * fact, not a matched call: both surfaces mark it `informational` and do not
   * count the run as reduced on its account.
   */
  provedBy?: 'static-load' | 'api-absence' | 'binding-absence';
}
