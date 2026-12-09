import { applyTaintPass, type ReachabilityFindingFull, type ReachabilityReport } from './index.js';
import { confirmedCount, isConfirmed } from './confirmed.js';
import type { Platform } from './platform.js';
import type { Verdict } from '../core/index.js';

/**
 * The BUILT-IN sink checks on their own (DOM-XSS, the React Native sinks).
 *
 * They are spec-less: they concern the app's own code, not a package. Normally
 * they ride on a package's taint pass. When NO package gets one — nothing
 * applicable, or every package dev-only / proven never loaded — they used to be
 * skipped altogether, so an app with a plain DOM-XSS and a clean dependency tree
 * reported nothing. Then they run here, once, over the app files alone
 * (`taintScope: 'app-only'`: the in-house engine, no Jelly).
 *
 * ONE function for both surfaces: the CLI orchestrator calls it when no fork ran,
 * the server when a package is decided statically (`routes/analyze.ts`).
 */
export interface BuiltinCheckOptions {
  projectPath: string;
  /** The app's source files (the resolved module closure). */
  appFiles: string[];
  platform: Platform;
  networkSources?: boolean;
  storageSources?: boolean;
  navigationSinks?: boolean;
  contextLines?: number;
}

export interface BuiltinCheckResult {
  findings: ReachabilityFindingFull[];
  taint: ReachabilityReport['taint'];
}

export async function runBuiltinChecks(opts: BuiltinCheckOptions): Promise<BuiltinCheckResult> {
  const findings: ReachabilityFindingFull[] = [];
  const summary: Record<Verdict, number> = { reachable: 0, 'used-in-app': 0, unknown: 0, 'not-reachable': 0 };
  if (opts.appFiles.length === 0) return { findings, taint: undefined };
  const taint = await applyTaintPass(findings, [], summary, {
    projectPath: opts.projectPath,
    appFiles: opts.appFiles,
    platform: opts.platform,
    networkSources: opts.networkSources ?? false,
    ...(opts.navigationSinks ? { navigationSinks: true } : {}),
    ...(opts.storageSources ? { storageSources: true } : {}),
    taintTimeoutSec: 0,
    contextLines: opts.contextLines ?? 7,
    taintScope: 'app-only',
  });
  for (const f of findings) f.confirmed = isConfirmed(f);
  return { findings, taint };
}

/** Add a built-in result to a report that has no taint pass of its own. Additive: existing findings are untouched. */
export function appendBuiltinFindings(report: ReachabilityReport, result: BuiltinCheckResult): void {
  const have = new Set(report.findings.map((f) => `${f.package}\u0000${f.advisoryId}`));
  for (const f of result.findings) {
    if (have.has(`${f.package}\u0000${f.advisoryId}`)) continue;
    report.findings.push(f);
    report.summary[f.verdict]++;
  }
  if (!report.taint && result.taint) report.taint = result.taint;
  report.confirmedCount = confirmedCount(report.findings);
}
