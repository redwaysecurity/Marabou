import type { CodeSpan, TaintPathNode, TaintStatus } from './types';

/**
 * Placeholder emitted by the taint engine (`engine.ts` `pathNode`) for a hop
 * whose value has no source location — a synthetic/native value (a bridged
 * builtin result, a native-model return) that never had a physical file.
 */
export const UNKNOWN_TAINT_FILE = '(unknown)';

/**
 * Whether a taint-path hop points at a real, openable source file. Synthetic
 * hops carry the `(unknown)` placeholder (or an empty file) and must NOT be
 * wired to the source viewer — opening one 404s ("Source file not found").
 */
export function isOpenableNode(n: Pick<TaintPathNode, 'file'>): boolean {
  return !!n.file && n.file !== UNKNOWN_TAINT_FILE;
}

/**
 * Taint (data-flow) presentation. Taint augments a verdict, never overrides it:
 * `reaches` means user input can flow to the vulnerable argument (raises
 * exploitability); `no-path` is NOT a safety proof (flow-insensitive, app-only);
 * `unknown` is never "safe". Colors mirror the verdict palette.
 */
export const TAINT_META: Record<
  TaintStatus,
  { label: string; short: string; color: string; title: string }
> = {
  reaches: {
    label: 'User input reaches sink',
    short: 'Input reaches',
    color: '#E5484D',
    title: 'A data-flow path connects a user-input source to the vulnerable argument.',
  },
  'no-path': {
    label: 'No input path',
    short: 'No input path',
    color: '#46A758',
    title:
      'No static data-flow path from a known user-input source. NOT a safety proof — ' +
      'flow-insensitive, app-only scope, no sanitizer model.',
  },
  unknown: {
    label: 'Input flow unknown',
    short: 'Flow unknown',
    color: '#B0831F',
    title: 'No source identified, the sink argument was unresolved, or the taint pass failed.',
  },
};

/**
 * The line to OPEN for a hop: where the value is used (`callLine`) when the
 * engine recorded it, else where its variable is declared (`line`). Jelly
 * anchors one variable per binding on the declaration, so a hop for `let cfg;`
 * (line 9) read by `load(cfg)` (line 16) has `line: 9`, `callLine: 16` — the
 * reader following the flow wants 16.
 */
export function useLine(n: Pick<TaintPathNode, 'line' | 'callLine'>): number | undefined {
  const l = n.callLine ?? n.line;
  return l >= 0 ? l : undefined;
}

/**
 * The exact token a hop points at, for the viewer to blink. A named hop with a
 * recorded use → its name inside the call (`col` is the call's start, so the
 * occurrence inside `JSON.parse(rawConfig)` wins over an earlier one); a named
 * hop without one → its declaration; an unnamed hop (a call result) → its own
 * position, which is where that call starts. The viewer resolves the span in
 * the open document and falls back to the line if nothing is there.
 */
export function hopSpan(
  n: Pick<TaintPathNode, 'label' | 'line' | 'col' | 'callLine' | 'callCol'>,
): CodeSpan | undefined {
  const name = /^'(.+)'$/.exec(n.label)?.[1];
  if (name) {
    if (n.callLine != null && n.callLine >= 1)
      return { line: n.callLine, col: n.callCol ?? 1, name, ...(n.line >= 1 ? { also: { line: n.line, col: n.col, name } } : {}) };
    return n.line >= 1 ? { line: n.line, col: n.col, name } : undefined;
  }
  return n.line >= 1 && n.col >= 1 ? { line: n.line, col: n.col } : undefined;
}

/** Whether a hop's use sits on a different line from its declaration. */
export function usedElsewhere(n: Pick<TaintPathNode, 'line' | 'callLine'>): boolean {
  return n.callLine != null && n.callLine !== n.line;
}

/** Label for a synthetic (modeled) taint bridge hop. */
export function bridgeLabel(bridge: 'string-method' | 'react-state' | 'promise'): string {
  if (bridge === 'string-method') return 'builtin op';
  if (bridge === 'promise') return 'promise';
  return 'react state';
}

/** A line to highlight in the source viewer, tagged by its role in the flow. */
export interface LineMark {
  line: number;
  role: 'source' | 'sink';
  label?: string;
}

/**
 * Endpoint marks for the currently open file: the taint SOURCE (where user input
 * is received) and the SINK (where it is submitted to the vulnerable call) for a
 * SINGLE flow — the "caller + callee" view. Only endpoints that live in
 * `openFile` are returned, so a source in another component file simply doesn't
 * appear here. The flow is picked by `focusLine` (the node the user opened);
 * failing that, the first path with a sink — then a source — in this file.
 */
export function endpointMarks(
  taint: { sinks?: { path: TaintPathNode[] }[]; path?: TaintPathNode[] },
  openFile: string,
  focusLine?: number,
): LineMark[] {
  const paths = taint.sinks?.map((s) => s.path).filter((p) => p.length > 0) ?? [];
  if (paths.length === 0 && taint.path && taint.path.length > 0) paths.push(taint.path);
  if (paths.length === 0) return [];

  const inFile = (n: TaintPathNode | undefined): n is TaintPathNode =>
    !!n && n.file === openFile && n.line >= 1;
  const onFocus = (p: TaintPathNode[]) =>
    focusLine != null && p.some((n) => n.file === openFile && n.line === focusLine);

  const chosen =
    paths.find(onFocus) ??
    paths.find((p) => inFile(p[p.length - 1])) ??
    paths.find((p) => inFile(p[0]));
  if (!chosen) return [];

  const src = chosen[0];
  const snk = chosen[chosen.length - 1];
  const marks: LineMark[] = [];
  if (inFile(snk)) marks.push({ line: snk.line, role: 'sink', label: snk.label });
  // Skip the source when it shares the sink's line (mark it once, as the sink).
  if (inFile(src) && !(inFile(snk) && src.line === snk.line))
    marks.push({ line: src.line, role: 'source', label: src.label });
  return marks;
}

/**
 * Names of the tainted *variables* recorded in this file, across all sink paths.
 * The taint graph collapses every use of a variable to its declaration line, so
 * the raw path can't tell us WHERE it is passed to a call — but the name lets the
 * viewer find those call sites in the syntax tree (`caption` → `handleUpload(caption)`).
 * The engine labels identifier nodes as `'name'`; anything else (CallExpression,
 * ObjectPropertyVar, …) is skipped.
 */
export function taintedNamesInFile(
  taint: { sinks?: { path: TaintPathNode[] }[]; path?: TaintPathNode[] },
  openFile: string,
): string[] {
  const paths = taint.sinks?.map((s) => s.path).filter((p) => p.length > 0) ?? [];
  if (paths.length === 0 && taint.path && taint.path.length > 0) paths.push(taint.path);
  const names = new Set<string>();
  for (const p of paths)
    for (const n of p) {
      if (n.file !== openFile) continue;
      const m = /^'(.+)'$/.exec(n.label);
      if (m?.[1]) names.add(m[1]);
    }
  return [...names];
}
