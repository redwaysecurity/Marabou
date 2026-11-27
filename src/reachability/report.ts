import path from 'node:path';
import {
  APP_PACKAGE_SENTINEL,
  type EvidenceStep,
  type FunctionIdentity,
  type UnknownCause,
  type Verdict,
} from '../core/index.js';
import { c } from '../util/colors.js';
import type { CodeSnippet, ReachabilityFindingFull, ReachabilityReport } from './index.js';
import type { TaintFindingInfo } from './taint/index.js';

/**
 * Human label per bridge FAMILY. A table, not a ternary: there are three
 * families and a two-branch conditional cannot cover them.
 */
const BRIDGE_LABEL: Record<'string-method' | 'react-state' | 'promise', string> = {
  'string-method': 'builtin op',
  'react-state': 'react state',
  promise: 'promise',
};

/** Short, human label per unknown cause for the compact CLI line. */
const UNKNOWN_CAUSE_LABEL: Record<UnknownCause, string> = {
  'no-entry-points': 'no entry point detected — analysis is blind',
  'called-in-dependency': 'called in dependency code, no traced path (a dynamic load keeps it open)',
  'dynamic-load-possible': 'not seen loaded, but a dynamic load could pull it in',
  'loaded-no-match': 'package loaded, but the vulnerable API pattern did not match',
  'reduced-scope': 'would be not-reachable, but the analysis scope was reduced',
  'framework-internal': 'vulnerable code is internal to the app framework runtime (e.g. next)',
};

/** Colored verdict badge. */
function badge(verdict: Verdict): string {
  switch (verdict) {
    case 'reachable':
      return c.bold(c.red('✗ REACHABLE'));
    case 'used-in-app':
      return c.bold(c.magenta('▲ USED-IN-APP'));
    case 'not-reachable':
      return c.green('✓ not-reachable');
    case 'unknown':
      return c.bold(c.yellow('? UNKNOWN'));
  }
}

/** Colored count for the verdict totals line. */
function count(n: number, verdict: Verdict): string {
  const s = `${n} ${verdict}`;
  if (n === 0) return c.dim(s);
  if (verdict === 'reachable') return c.bold(c.red(s));
  if (verdict === 'used-in-app') return c.bold(c.magenta(s));
  if (verdict === 'unknown') return c.yellow(s);
  return c.green(s);
}

/** Label for a single call-path node: `file:line`, prefixed by package for deps. */
function locLabel(fi: FunctionIdentity, callLine?: number): string {
  const isApp = fi.package === APP_PACKAGE_SENTINEL;
  const loc = isApp ? fi.file : `${c.magenta(fi.package)}${c.dim('/')}${fi.file}`;
  // Prefer the line where this frame calls the NEXT one — a stack-trace reads at
  // the call, not at the enclosing function's declaration (which is line 1 for
  // module-level code, i.e. the license header).
  const shown = callLine ?? fi.line;
  const line = shown >= 0 ? String(shown) : '?';
  return `${c.cyan(loc)}${c.dim(`:${line}`)}`;
}

/**
 * Render the evidence path as an indented hierarchy: each call frame is nested
 * one level deeper than its caller, from the entry point down to the app
 * function that invokes the vulnerable API. The final frame is annotated with
 * the vulnerable symbol.
 */
function formatCallPath(
  evidencePath: EvidenceStep[],
  symbol: string,
  siteCount: number,
  callSite?: { file: string; line: number },
): string[] {
  const lines: string[] = [];
  const hint = siteCount > 1 ? c.dim(' — to the first reachable of ' + siteCount + ' call sites') : '';
  lines.push(`   ${c.dim('call path (entry ▶ vulnerable API)')}${hint}${c.dim(':')}`);
  evidencePath.forEach((fi, i) => {
    const isLast = i === evidencePath.length - 1;
    const indent = '     ' + '  '.repeat(i);
    const connector = i === 0 ? c.dim('◆ ') : c.dim('└─▶ ');
    // The terminal node's label is the ENCLOSING function (line = its definition,
    // often line 1). Show the real call line from `callSite` when we have it; every
    // other frame shows where IT calls the next one (`callLine`).
    const label = isLast && callSite ? `${c.cyan(callSite.file)}${c.dim(`:${callSite.line}`)}` : locLabel(fi, fi.callLine);
    let line = `${indent}${connector}${label}`;
    // More than one site calls the next frame: the BFS proves the edge, not which
    // site carried it, so say so rather than implying the shown line is the only one.
    if (!isLast && fi.callSites && fi.callSites > 1) line += c.dim(`  (+${fi.callSites - 1} more call sites)`);
    if (isLast) line += `  ${c.bold(c.red(`● ${symbol}`))}`;
    lines.push(line);
  });
  return lines;
}

/**
 * Human-readable, colored summary of a reachability report.
 *
 * `report.findings` is expected to already be the presentation cut (the CLI
 * passes `confirmedView(...)`, which filters to confirmed findings unless
 * `--all`). `suppressedCount` (a view artifact) drives the "hidden" note.
 */
export function formatReachabilitySummary(
  report: ReachabilityReport & { suppressedCount?: number },
): string {
  const lines: string[] = [];
  lines.push(c.bold('Marabou · reachability report'));
  lines.push('');
  lines.push(`  ${c.dim('Project')}       ${report.project}`);
  lines.push(
    `  ${c.dim('Entry points')}  ${report.entryPoints.map((e) => path.basename(e)).join(', ') || c.dim('(none)')}`,
  );
  lines.push(
    `  ${c.dim('Specs')}         ${report.applicableSpecCount}/${report.specCount} applicable to installed versions`,
  );
  {
    const label =
      report.scopeMode === 'ignore-deps'
        ? `${c.cyan('app source only')} ${c.dim('(default; dependencies not analyzed)')}`
        : report.scopeMode === 'full'
          ? `${c.cyan('full')} ${c.dim('(all dependencies analyzed)')}`
          : `${c.cyan('scoped')} ${c.dim(`(${report.includedPackages?.length ?? 0} package(s))`)}`;
    lines.push(`  ${c.dim('Mode')}          ${label}`);
  }
  lines.push(
    `  ${c.dim('Jelly')}         ${report.jelly.reachablePackages} reachable packages · ` +
      `${report.jelly.analysisErrors} errors · ${report.jelly.analysisWarnings} warnings · ` +
      `${formatUnresolved(report.jelly.reachableUnresolvedCalls)} unresolved dynamic calls` +
      `${report.jelly.approx ? c.dim(' · approx on') : ''}` +
      `${report.jelly.approxDropped ? c.yellow(' · approx FAILED → fell back') : ''}` +
      `${report.jelly.truncated ? c.yellow(' · truncated (timeout)') : ''}`,
  );
  // Explicit, not inferred: `approx: false` alone cannot tell "not requested"
  // from "requested and crashed". The fallback is sound (approx only adds edges)
  // but recall on dynamic code is lower, so the analyst must see it.
  if (report.jelly.approxDropped) {
    const why = approxDropReason(report.jelly.approxDroppedReason);
    lines.push(
      `  ${c.yellow('!')}             ${c.yellow('--approx was requested but could not run')} ` +
        `${c.dim(`(${why}); the analysis fell back to a plain`)}`,
    );
    lines.push(
      `                ${c.dim('static run. Sound — approx only ADDS call-graph edges, so no path is')}`,
    );
    lines.push(
      `                ${c.dim('hidden — but recall on dynamic code (dynamic require/dispatch) is lower.')}`,
    );
    const fix = approxDropRemedy(report.jelly.approxDroppedReason);
    if (fix) lines.push(`                ${c.dim(fix)}`);
  }
  lines.push('');
  lines.push(
    `  ${c.dim('Verdicts')}      ${count(report.summary.reachable, 'reachable')}` +
      `  ${c.dim('·')}  ${count(report.summary['used-in-app'], 'used-in-app')}` +
      `  ${c.dim('·')}  ${count(report.summary.unknown, 'unknown')}` +
      `  ${c.dim('·')}  ${count(report.summary['not-reachable'], 'not-reachable')}`,
  );
  {
    const n = report.confirmedCount;
    const label =
      n > 0 ? c.bold(c.red(`${n} exploitable`)) : c.dim('0 exploitable');
    lines.push(
      `  ${c.dim('Confirmed')}     ${label}` +
        c.dim(' (user input reaches a vulnerable call in app code)'),
    );
  }
  if (report.analysisReduced) {
    lines.push(
      c.dim(
        `  reduced analysis → Jelly's "no path" shown as "unknown"; "not-reachable" only when a ` +
          `static load-closure proves the package cannot be loaded (no false "safe").`,
      ),
    );
  }
  if (report.taint) {
    const reaches =
      report.taint.reaches > 0
        ? c.bold(c.red(`${report.taint.reaches} reach user input`))
        : c.dim('0 reach user input');
    const err = report.taint.error ? c.yellow(` · pass error: ${report.taint.error}`) : '';
    lines.push(
      `  ${c.dim('Data flow')}     ${reaches}` +
        c.dim(` · ${report.taint.sourcesDetected} user-input source(s) detected`) +
        err,
    );
  }
  lines.push(c.dim('─'.repeat(60)));

  if (report.applicableSpecCount === 0) {
    lines.push(c.dim('No applicable vulnerable-function specs for this project.'));
    return lines.join('\n');
  }

  if (report.findings.length === 0 && (report.suppressedCount ?? 0) > 0) {
    lines.push(c.dim('No confirmed-exploitable findings to show.'));
  }
  report.findings.forEach((f, i) => {
    if (i > 0) lines.push(c.dim('─'.repeat(60)), '');
    lines.push(...formatFinding(f));
    lines.push('');
  });

  const suppressed = report.suppressedCount ?? 0;
  if (suppressed > 0) {
    lines.push(
      c.dim(
        `${suppressed} non-confirmed finding${suppressed === 1 ? '' : 's'} hidden ` +
          `(reachable-but-no-input-flow / used-in-app / unknown / not-reachable) — pass --all to show.`,
      ),
    );
    lines.push('');
  }

  const confirmed = report.confirmedCount;
  const reach = report.summary.reachable;
  const used = report.summary['used-in-app'];
  if (confirmed > 0) {
    lines.push(
      c.bold(
        c.red(
          `⚠  ${confirmed} confirmed-exploitable vulnerabilit${confirmed === 1 ? 'y' : 'ies'} ` +
            `(user input reaches a vulnerable call in your app code) — fix these first.`,
        ),
      ),
    );
  } else if (suppressed > 0) {
    lines.push(
      c.green(
        `No confirmed-exploitable findings. ${suppressed} other finding${suppressed === 1 ? '' : 's'} ` +
          `hidden — pass --all to review.`,
      ),
    );
  } else if (reach > 0) {
    const extra = used > 0 ? ` (+ ${used} used-in-app)` : '';
    lines.push(
      c.bold(c.red(`⚠  ${reach} reachable vulnerability${reach === 1 ? '' : 's'}${extra} — fix these first.`)),
    );
  } else if (used > 0) {
    lines.push(
      c.bold(
        c.magenta(
          `▲  ${used} vulnerable API${used === 1 ? '' : 's'} used in your app code (framework-invoked) — review.`,
        ),
      ),
    );
  } else if (report.summary.unknown > 0) {
    lines.push(
      c.yellow(`No reachable vulnerabilities, but ${report.summary.unknown} need manual review.`),
    );
  } else {
    lines.push(c.green('No reachable vulnerabilities found.'));
  }
  return lines.join('\n').trimEnd();
}

function formatFinding(f: ReachabilityFindingFull): string[] {
  const lines: string[] = [];
  const cve = f.aliases.find((a) => a.startsWith('CVE-'));
  const id = cve ? `${f.advisoryId} ${c.dim(`(${cve})`)}` : f.advisoryId;
  lines.push(`${badge(f.verdict)}  ${c.bold(f.package)}  ${id}`);
  if (f.vulnerableSymbol) lines.push(`   ${c.dim('symbol')}  ${f.vulnerableSymbol}`);
  if (f.description) {
    // Rich CVE prose from the spec — indent every line under a "details" label.
    const [first, ...rest] = f.description.trimEnd().split('\n');
    lines.push(`   ${c.dim('details')}  ${c.gray(first ?? '')}`);
    for (const l of rest) lines.push(`            ${c.gray(l)}`);
  }
  lines.push(`   ${c.dim('reason')}  ${c.gray(f.reason)}`);
  // For an `unknown`, name the CATEGORY and the concrete next action, so the
  // analyst is not left with a vague verdict and a paragraph of prose.
  if (f.verdict === 'unknown' && f.unknownReason) {
    lines.push(
      `   ${c.dim('why unknown')}  ${c.yellow(UNKNOWN_CAUSE_LABEL[f.unknownReason.cause])}`,
    );
    lines.push(`   ${c.dim('next step')}  ${c.gray(f.unknownReason.nextStep)}`);
  }
  const siteCount = f.codeContext?.length ?? 0;
  const taintReaches = f.taint?.status === 'reaches';

  // Call-graph evidence path only when we're NOT showing taint sinks (for taint
  // findings the per-sink taint paths below are the relevant evidence).
  if (f.verdict === 'reachable' && f.evidencePath && f.evidencePath.length > 0 && !taintReaches) {
    const symbol = f.vulnerableSymbol ?? f.package;
    lines.push(...formatCallPath(f.evidencePath, symbol, siteCount, f.callSite));
  } else if (f.verdict === 'used-in-app' && f.evidencePath && f.evidencePath.length > 0 && !f.codeContext) {
    const site = f.callSite ? `${c.cyan(f.callSite.file)}${c.dim(`:${f.callSite.line}`)}` : locLabel(f.evidencePath[0]!);
    lines.push(`   ${c.dim('call site')}  ${site}`);
  }

  if (taintReaches) {
    // Per-sink: taint path + the sink's own code snippet, interleaved.
    lines.push(...formatTaintReaches(f.taint!, f.codeContext ?? []));
  } else {
    if (f.taint) lines.push(...formatTaintStatus(f.taint));
    if (f.codeContext && f.codeContext.length > 0) {
      if (siteCount > 1) {
        lines.push(
          `   ${c.dim('call sites')}  ${c.bold(String(siteCount))} ${c.dim(
            'places call the vulnerable API (static matches — may include guarded/dead code):',
          )}`,
        );
      }
      lines.push(...formatCodeContext(f.codeContext));
    }
  }
  return lines;
}

/**
 * Render source snippets with line numbers, highlighting the vulnerable line.
 * `pad` sets the left indent (so per-sink snippets can nest under their sink);
 * `counter` shows a `(i/total)` label when there are several.
 */
function formatCodeContext(snippets: CodeSnippet[], pad = '   ', counter = true): string[] {
  const out: string[] = [];
  const total = snippets.length;
  snippets.forEach((s, idx) => {
    const which = counter && total > 1 ? c.dim(` (${idx + 1}/${total})`) : '';
    // A beautified snippet came from a minified bundle: its line numbers are
    // synthetic (relative to the pretty-printed fragment), so don't imply a file line.
    const locNote = s.beautified
      ? c.dim(' (beautified from minified source)')
      : c.dim(`:${s.focusLine}`);
    out.push(`${pad}${c.dim('code')}${which}  ${c.cyan(s.file)}${locNote}`);
    const width = String(s.startLine + s.lines.length - 1).length;
    s.lines.forEach((line, i) => {
      const ln = s.startLine + i;
      const focus = ln === s.focusLine;
      const num = String(ln).padStart(width);
      const marker = focus ? c.bold(c.red('❯')) : ' ';
      const gutterNum = focus ? c.bold(c.red(num)) : c.dim(num);
      const code = focus ? c.bold(line) : c.gray(line);
      out.push(`${pad}  ${marker} ${gutterNum} ${c.dim('│')} ${code}`);
    });
  });
  return out;
}

/** Max tainted sinks rendered per finding. */
const MAX_TAINT_SINKS = 4;

/** Render one taint path (indented). */
function formatTaintPath(path: TaintFindingInfo['path'] & object): string[] {
  const out: string[] = [];
  out.push(`     ${c.dim('taint path (user input ▶ sink argument):')}`);
  path.forEach((n, i) => {
    const indent = '       ' + '  '.repeat(Math.min(i, 12));
    const connector = i === 0 ? c.dim('◆ ') : c.dim('└▶ ');
    // Three families, so a two-branch ternary silently printed every `promise`
    // hop as `[react state]`.
    const bridge = n.bridge ? c.dim(`  [${BRIDGE_LABEL[n.bridge]}]`) : '';
    const loc = `${c.cyan(n.file)}${c.dim(`:${n.line >= 0 ? n.line : '?'}`)}`;
    // `line` is the variable's DECLARATION; `callLine` is where it is USED. Say
    // both when they differ, else the use's text would sit under the wrong line.
    const use =
      n.call && n.callLine != null && n.callLine !== n.line
        ? c.dim(`  → ${n.call} @ :${n.callLine}`)
        : '';
    out.push(`${indent}${connector}${n.label} ${c.dim('@')} ${loc}${use}${bridge}`);
  });
  return out;
}

/** Index of the code snippet matching a sink (same file, nearest to its line). */
function snippetForSink(
  codeContext: CodeSnippet[],
  sink: { file: string; line: number; path: TaintFindingInfo['path'] & object },
): number | undefined {
  const last = sink.path.length > 0 ? sink.path[sink.path.length - 1] : undefined;
  const fileRef = sink.file || last?.file || '';
  if (!fileRef) return undefined;
  const base = path.basename(fileRef);
  const line = sink.file ? sink.line : (last?.line ?? -1);
  let bestIdx = -1;
  let bestDist = Infinity;
  codeContext.forEach((s, i) => {
    if (path.basename(s.file) !== base) return;
    const d = Math.abs(s.focusLine - (line >= 0 ? line : s.focusLine));
    if (d < bestDist) {
      bestDist = d;
      bestIdx = i;
    }
  });
  return bestIdx >= 0 ? bestIdx : undefined;
}

/**
 * Render the `reaches` case: for EACH reached sink, its taint path immediately
 * followed by the code snippet at that sink, so each block reads top-to-bottom
 * "input → … → sink argument → the actual call". Snippets not tied to a sink
 * (e.g. `--all` static matches in untainted files) are listed afterwards.
 */
function formatTaintReaches(t: TaintFindingInfo, codeContext: CodeSnippet[]): string[] {
  const out: string[] = [];
  const sinks = t.sinks && t.sinks.length > 0
    ? t.sinks
    : t.path
      ? [{ file: '', line: -1, label: '', path: t.path }]
      : [];
  const n = sinks.length;
  out.push(
    `   ${c.dim('data flow')}  ` +
      c.bold(c.red(`⚠ user input REACHES ${n} vulnerable call site${n === 1 ? '' : 's'}`)) +
      `${t.sources.length > 0 ? c.dim(`  (source: ${t.sources.join('; ')})`) : ''}`,
  );

  const shown = sinks.slice(0, MAX_TAINT_SINKS);
  shown.forEach((s, i) => {
    out.push('');
    const loc = s.file ? `${c.cyan(s.file)}${c.dim(`:${s.line >= 0 ? s.line : '?'}`)}` : '';
    out.push(`   ${c.dim(`sink ${i + 1}/${n}`)}  ${c.bold(s.label || 'call')}${loc ? ` ${c.dim('@')} ${loc}` : ''}`);
    if (s.path && s.path.length > 0) out.push(...formatTaintPath(s.path));
    // Prefer the sink's OWN attached snippet; fall back to the matched static one.
    const idx = snippetForSink(codeContext, s);
    const snip = s.code ?? (idx !== undefined ? codeContext[idx] : undefined);
    if (snip) out.push(...formatCodeContext([snip], '     ', false));
  });
  if (n > shown.length) out.push(`   ${c.dim(`… and ${n - shown.length} more sink(s).`)}`);
  if (n > 1) {
    out.push('');
    out.push(
      `   ${c.dim(
        'multiple sinks reached — some paths may be guarded/sanitized (e.g. a size or ' +
          'scheme check); Marabou has no sanitizer model, so review each.',
      )}`,
    );
  }

  // NOTE: static matches not tied to a tainted sink (e.g. a vulnerable API used
  // internally by an *unrelated* dependency when descending into node_modules)
  // are intentionally NOT dumped here — they were noise in the summary. The full
  // `codeContext` is still in the JSON report for anyone who needs it.
  return out;
}

/** One-line taint status for the non-`reaches` cases. */
function formatTaintStatus(t: TaintFindingInfo): string[] {
  if (t.status === 'no-path') {
    return [
      `   ${c.dim('data flow')}  ${c.green('no path from a known user-input source')} ` +
        c.dim('(not a safety proof — flow-insensitive, app-only)'),
    ];
  }
  return [`   ${c.dim('data flow')}  ${c.yellow('undetermined')} ${c.dim(`— ${t.reason}`)}`];
}

function formatUnresolved(n: number): string {
  return n < 0 ? 'unknown' : String(n);
}

/** Why approx was dropped, in the summary's voice. */
function approxDropReason(kind: ReachabilityReport['jelly']['approxDroppedReason']): string {
  switch (kind) {
    case 'timeout':
      return 'it exceeded its time budget';
    case 'heap-pressure':
      return 'it hit its time budget while at its memory ceiling';
    case 'heap-cap':
      return 'it ran out of heap';
    case 'os-oom':
      return 'the OS out-of-memory killer took it';
    case 'native-abort':
      return 'it aborted in native code';
    case 'silent-exit':
      return 'it exited cleanly without producing anything';
    default:
      // Older reports (and the 'unknown' classification) carry no usable cause.
      return 'it crashed or exceeded its budget';
  }
}

/**
 * The concrete next step, which differs per cause — and for `os-oom` is the
 * OPPOSITE of the obvious one, so leaving the analyst to guess is a real trap.
 */
function approxDropRemedy(
  kind: ReachabilityReport['jelly']['approxDroppedReason'],
): string | undefined {
  switch (kind) {
    case 'timeout':
      return 'To keep approx: raise --approx-timeout (it bounds approx alone, not --timeout).';
    case 'heap-pressure':
      return 'It was thrashing GC, not merely slow — raise the heap cap or narrow the scope, not the timeout.';
    case 'heap-cap':
      return 'To keep approx: raise MARABOU_MAX_OLD_SPACE_MB, or narrow the scope.';
    case 'os-oom':
      return 'The HOST ran out of RAM — do NOT raise the heap cap; lower --concurrency instead.';
    case 'native-abort':
      return 'Not a memory problem: approx hit a native assertion in the library code it ran.';
    case 'silent-exit':
      return 'Jelly stopped part-way without reporting why — most likely the approx interpreter child died.';
    default:
      return undefined;
  }
}
