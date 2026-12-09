import path from 'node:path';
import type { ReachabilityReport } from '../index.js';
import type { ForkRunner } from '../per-package/fork-runner.js';
import type { PackageAnalysisParams } from '../per-package/protocol.js';
import type { VulnerableFunctionSpec } from '../spec/schema.js';
import { SCRIPT_SOURCE_TRUST, type ScriptTaxonomy } from '../taint/script-sources.js';
import { noopProgress } from '../../util/progress.js';
import { contextVerdict, type FindingContext, type ScriptAnalysis } from './contexts.js';

/**
 * Script contexts, PHASE B: a full Jelly pass rooted at a script's entry, for
 * each (script, vulnerable package) pair whose phase-A verdict says the script
 * LOADS the package. It turns "loaded, not analysed" into a call-graph answer
 * (`reachable` with a path from the script's entry) and a data-flow answer from
 * the script's own inputs (argv, env, file reads, stdin).
 *
 * Opt-in (`--scripts analyze`, a project setting) — off by default, phase A
 * stays the default. Not run for a tool running the vulnerable package's OWN
 * command (`next build` for a next advisory): that is the package's internals,
 * the most expensive pass and the least informative; it is reported as
 * "not analysed: the package's own command", never dropped. Each pass is a
 * forked worker, so a pass that dies is that context's `unknown`, not the run's.
 * Nothing here changes an app-runtime verdict.
 */

export const DEFAULT_SCRIPT_APPROX_TIMEOUT_SEC = 30;

export interface PhaseBOptions {
  forkRunner: ForkRunner;
  /** Approx budget per script pass (seconds). Scripts do I/O at top level, so the default is short. */
  approxTimeoutSec?: number;
  approx?: boolean;
  maxIndirections?: number;
  concurrency?: number;
  /** Restrict to these packages (the server runs one package per job). */
  onlyPackages?: Set<string>;
  onPass?: (info: { context: string; package: string; ms: number; failed?: string }) => void;
  signal?: AbortSignal;
}

export interface PhaseBPass {
  context: string;
  package: string;
  ms: number;
  failed?: string;
  report?: ReachabilityReport;
}

/** The (context, package) pairs phase B analyses: the script loads the package and it is not the tool's own. */
export function phaseBPairs(a: ScriptAnalysis, specs: VulnerableFunctionSpec[], onlyPackages?: Set<string>): { entry: ScriptAnalysis['contexts'][number]; pkg: string; specs: VulnerableFunctionSpec[] }[] {
  const byPkg = new Map<string, VulnerableFunctionSpec[]>();
  for (const s of specs) (byPkg.get(s.package) ?? byPkg.set(s.package, []).get(s.package)!).push(s);
  const out: ReturnType<typeof phaseBPairs> = [];
  for (const entry of a.contexts) {
    if (!entry.closure || entry.ctx.entries.length === 0) continue;
    for (const [pkg, list] of byPkg) {
      if (onlyPackages && !onlyPackages.has(pkg)) continue;
      if (entry.ctx.binPackage === pkg) continue; // the package's own command: not analysed (reported)
      const loaded = entry.closure.loadedPackages.has(pkg) || entry.ctx.configNamed?.includes(pkg) === true;
      if (loaded) out.push({ entry, pkg, specs: list });
    }
  }
  return out;
}

/** Run the passes (bounded concurrency). A failed pass is recorded, never thrown. */
export async function runScriptPhaseB(a: ScriptAnalysis, specs: VulnerableFunctionSpec[], opts: PhaseBOptions): Promise<PhaseBPass[]> {
  const pairs = phaseBPairs(a, specs, opts.onlyPackages);
  const results: PhaseBPass[] = new Array(pairs.length);
  let next = 0;
  const worker = async (): Promise<void> => {
    for (;;) {
      const i = next++;
      if (i >= pairs.length) return;
      const { entry, pkg, specs: pkgSpecs } = pairs[i]!;
      const context = `script:${entry.ctx.name}`;
      const params: PackageAnalysisParams = {
        projectPath: a.projectRoot,
        package: pkg,
        // The package itself plus what the tool's config names: bounded like any per-package pass.
        includePackages: [...new Set([pkg, ...(entry.ctx.binPackage ? [entry.ctx.binPackage] : [])])],
        specs: pkgSpecs,
        entryPoints: entry.ctx.entries,
        platform: 'web',
        approx: opts.approx ?? true,
        approxTimeoutSec: opts.approxTimeoutSec ?? DEFAULT_SCRIPT_APPROX_TIMEOUT_SEC,
        ...(opts.maxIndirections !== undefined ? { maxIndirections: opts.maxIndirections } : {}),
        taint: true,
        dataflowTaint: true,
        networkSources: true,
        scriptSources: true,
      };
      const t0 = Date.now();
      try {
        const report = await opts.forkRunner(params, noopProgress, opts.signal);
        results[i] = { context, package: pkg, ms: Date.now() - t0, report };
      } catch (err) {
        results[i] = { context, package: pkg, ms: Date.now() - t0, failed: (err as Error).message };
      }
      opts.onPass?.({ context, package: pkg, ms: results[i]!.ms, ...(results[i]!.failed ? { failed: results[i]!.failed } : {}) });
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(opts.concurrency ?? 2, pairs.length)) }, worker));
  return results;
}

function sourceKinds(labels: string[]): ScriptTaxonomy[] {
  const out = new Set<ScriptTaxonomy>();
  for (const l of labels) {
    if (/process\.argv|command line/.test(l)) out.add('cli:argv');
    else if (/process\.env/.test(l)) out.add('env');
    else if (/file contents|callback data/.test(l)) out.add('fs:read');
    else if (/stdin/.test(l)) out.add('stdin');
  }
  return [...out];
}

/** The phase-B verdict of one advisory in one context, from that pass's report. */
export function phaseBContext(base: FindingContext, pass: PhaseBPass, advisoryId: string, root: string): FindingContext {
  if (pass.failed || !pass.report) {
    return {
      ...base,
      phase: 'B',
      verdict: 'unknown',
      reason: `${base.reason} The script analysis did not finish: ${pass.failed ?? 'no result'} — reported unknown, not a crash.`,
      unknownReason: { cause: 'reduced-scope', nextStep: 'Re-run with a larger heap or without --scripts analyze; the phase-A answer above still holds.' },
    };
  }
  const f = pass.report.findings.find((x) => x.advisoryId === advisoryId);
  if (!f) return base;
  const label = `\`npm run ${base.context.replace(/^script:/, '')}\``;
  const rel = (p: string) => (path.isAbsolute(p) ? path.relative(root, p) : p);
  const taint = f.taint
    ? (() => {
        const kinds = sourceKinds(f.taint!.status === 'reaches' ? [...(f.taint!.path?.[0]?.label ? [f.taint!.path[0].label] : []), ...(f.taint!.sources ?? [])] : []);
        return {
          status: f.taint!.status,
          ...(kinds.length ? { sourceKinds: kinds, trust: kinds.map((k) => `${k}: controlled by ${SCRIPT_SOURCE_TRUST[k]}`) } : {}),
        };
      })()
    : undefined;
  const common = { ...base, phase: 'B' as const, ...(taint ? { taint } : {}) };
  delete (common as { provedBy?: unknown }).provedBy;
  delete (common as { unknownReason?: unknown }).unknownReason;
  if (f.verdict === 'reachable') {
    const steps = (f.evidencePath ?? []).map((s) => ({ file: rel(s.file), line: s.callLine ?? s.line, name: s.functionName }));
    return {
      ...common,
      verdict: 'reachable',
      reason:
        `${label}: the vulnerable API is called on a path from the script's entry` +
        (f.callSite ? ` (${rel(f.callSite.file)}:${f.callSite.line})` : '') +
        (taint?.status === 'reaches' ? `; script input reaches the vulnerable argument${taint.sourceKinds ? ` (${taint.sourceKinds.join(', ')})` : ''}.` : taint ? `; data flow: ${taint.status}.` : '.'),
      ...(steps.length ? { evidencePath: steps } : {}),
    };
  }
  if (f.verdict === 'not-reachable' && (f.provedBy === 'static-load' || f.provedBy === 'api-absence' || f.provedBy === 'binding-absence')) {
    return { ...common, verdict: 'not-reachable', provedBy: f.provedBy, reason: `${label}: ${f.reason}` };
  }
  // used-in-app (called in the script's code, no traced path) and unknown both stay unknown: precision first.
  return {
    ...common,
    verdict: 'unknown',
    reason: `${label}: ${f.verdict === 'used-in-app' ? "the script's code calls the vulnerable API, but no path from its entry was traced. " : ''}${f.reason}`,
    unknownReason: f.unknownReason ?? { cause: 'loaded-no-match', nextStep: 'Read the script for calls of the vulnerable API.' },
  };
}

/** Merge the passes into the findings' contexts, in place. Returns how many contexts were upgraded. */
export function applyPhaseB(
  report: { findings: { package: string; advisoryId: string; contexts?: FindingContext[] }[] },
  passes: PhaseBPass[],
  root: string,
): number {
  const byKey = new Map(passes.map((p) => [`${p.context}\u0000${p.package}`, p]));
  let n = 0;
  for (const f of report.findings) {
    if (!f.contexts) continue;
    f.contexts = f.contexts.map((c) => {
      const pass = byKey.get(`${c.context}\u0000${f.package}`);
      if (!pass) return c;
      n++;
      return phaseBContext(c, pass, f.advisoryId, root);
    });
  }
  return n;
}

export { contextVerdict };
