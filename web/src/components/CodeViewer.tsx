import { useEffect, useRef, useState } from 'react';
import CodeMirror from '@uiw/react-codemirror';
import { javascript } from '@codemirror/lang-javascript';
import { EditorView, Decoration, type DecorationSet } from '@codemirror/view';
import { StateEffect, StateField, type EditorState } from '@codemirror/state';
import { ensureSyntaxTree } from '@codemirror/language';
import { fetchFile } from '../api';
import type { LineMark } from '../taint';
import type { CodeSnippet } from '../types';

// --- line highlight extension ---------------------------------------------
/** One decorated line: a role class + an optional hover title. */
interface CmMark {
  line: number;
  cls: string;
  title?: string;
  /** When set, a MARK over this document range instead of a line decoration. */
  from?: number;
  to?: number;
}
const setMarks = StateEffect.define<CmMark[]>();
const highlightField = StateField.define<DecorationSet>({
  create: () => Decoration.none,
  update(deco, tr) {
    deco = deco.map(tr.changes);
    for (const e of tr.effects) {
      if (!e.is(setMarks)) continue;
      const ranges = [];
      for (const m of e.value) {
        if (m.from != null && m.to != null) {
          if (m.to > m.from && m.to <= tr.state.doc.length)
            ranges.push(Decoration.mark({ class: m.cls, ...(m.title ? { attributes: { title: m.title } } : {}) }).range(m.from, m.to));
          continue;
        }
        if (m.line < 1 || m.line > tr.state.doc.lines) continue;
        const line = tr.state.doc.line(m.line);
        ranges.push(
          Decoration.line({
            attributes: { class: m.cls, ...(m.title ? { title: m.title } : {}) },
          }).range(line.from),
        );
      }
      // Line and mark decorations mixed: let CodeMirror order them.
      deco = Decoration.set(ranges, true);
    }
    return deco;
  },
  provide: (f) => EditorView.decorations.from(f),
});

// --- attention pulse ------------------------------------------------------
// A short blink on the line a hop points at. Its own field, not a mark: the
// endpoint marks are STATE (what the file's roles are) and the pulse is an
// EVENT (the reader just clicked), and the two must not overwrite each other —
// a source, a use and a sink can all sit in one file with their own colours,
// and the blink has to land on top of whichever one was clicked.
/** What to blink: an exact document range (the hop's token), else a whole line. */
type PulseTarget = { from: number; to: number } | { line: number } | null;
const setPulse = StateEffect.define<PulseTarget>();
const pulseField = StateField.define<DecorationSet>({
  create: () => Decoration.none,
  update(deco, tr) {
    deco = deco.map(tr.changes);
    for (const e of tr.effects) {
      if (!e.is(setPulse)) continue;
      const v = e.value;
      if (v == null) {
        deco = Decoration.none;
      } else if ('from' in v) {
        deco =
          v.to > v.from && v.to <= tr.state.doc.length
            ? Decoration.set([Decoration.mark({ class: 'cm-pulse-span' }).range(v.from, v.to)])
            : Decoration.none;
      } else if (v.line >= 1 && v.line <= tr.state.doc.lines) {
        const line = tr.state.doc.line(v.line);
        deco = Decoration.set([Decoration.line({ attributes: { class: 'cm-pulse-line' } }).range(line.from)]);
      } else {
        deco = Decoration.none;
      }
    }
    return deco;
  },
  provide: (f) => EditorView.decorations.from(f),
});

/**
 * The exact span a hop points at, resolved in the OPEN document:
 *  - a NAMED hop (`'rawConfig'`) → the identifier `name` on `line`, the first
 *    occurrence at or after `col` (the enclosing call's start, so the use inside
 *    `JSON.parse(rawConfig)` is picked over an earlier mention on the line);
 *  - a hop with an exact END (`endLine`/`endCol`, a definition node's own span)
 *    → that range as given, so a compound sink argument such as `` `${r}/q` ``
 *    lights up alone, not the call around it;
 *  - an unnamed hop (a call result) → the call expression starting at `col`,
 *    via the syntax tree, so `JSON.parse(rawConfig)` lights up whole.
 * Two hops on one line — the argument and the result of the same call — thus
 * blink different text, which is what tells them apart. `undefined` ⇒ the
 * caller falls back to the whole line, never to a guess.
 */
function resolvePulseSpan(
  state: EditorState,
  span: { line: number; col: number; name?: string; endLine?: number; endCol?: number },
): { from: number; to: number } | undefined {
  if (span.line < 1 || span.line > state.doc.lines) return undefined;
  const line = state.doc.line(span.line);
  const col0 = Math.max(0, Math.min(span.col - 1, line.length));
  if (span.name) {
    const re = new RegExp(`(?<![\\w$])${span.name.replace(/[$]/g, '\\$')}(?![\\w$])`, 'g');
    // With an end, the name is looked up inside that range first (an operand
    // of a multi-line operation may sit on a later line), from `col` on, then
    // from the range's start.
    if (span.endLine != null && span.endCol != null && span.endLine >= span.line && span.endLine <= state.doc.lines) {
      const endLine = state.doc.line(span.endLine);
      const from = line.from + col0;
      const to = endLine.from + Math.max(0, Math.min(span.endCol - 1, endLine.length));
      if (to > line.from) {
        const rangeStart = line.from;
        const text = state.doc.sliceString(rangeStart, to);
        re.lastIndex = from - rangeStart;
        const m = re.exec(text) ?? ((re.lastIndex = 0), re.exec(text));
        if (m) return { from: rangeStart + m.index, to: rangeStart + m.index + m[0].length };
      }
    }
    const text = line.text;
    re.lastIndex = col0;
    const m = re.exec(text) ?? ((re.lastIndex = 0), re.exec(text));
    if (!m) return undefined;
    return { from: line.from + m.index, to: line.from + m.index + m[0].length };
  }
  if (span.endLine != null && span.endCol != null && span.endLine >= span.line && span.endLine <= state.doc.lines) {
    const endLine = state.doc.line(span.endLine);
    const from = line.from + col0;
    const to = endLine.from + Math.max(0, Math.min(span.endCol - 1, endLine.length));
    if (to > from) return { from, to };
  }
  const pos = line.from + col0;
  const tree = ensureSyntaxTree(state, state.doc.length, 150);
  if (!tree) return undefined;
  // The innermost node at the position, then up to the call/new expression that
  // STARTS there — the hop's variable is that expression's result.
  for (let n = tree.resolveInner(pos, 1); n; n = n.parent!) {
    if ((n.name === 'CallExpression' || n.name === 'NewExpression') && n.from === pos) {
      return { from: n.from, to: n.to };
    }
    if (n.from < pos && n.name !== 'MemberExpression' && n.name !== 'VariableName') break;
    if (!n.parent) break;
  }
  return undefined;
}
/** How long the blink runs — matches the `hop-blink` keyframes in styles.css. */
const PULSE_MS = 1800;

// --- search-term highlight extension (all occurrences) --------------------
const setSearch = StateEffect.define<string | null>();
const searchField = StateField.define<DecorationSet>({
  create: () => Decoration.none,
  update(deco, tr) {
    deco = deco.map(tr.changes);
    for (const e of tr.effects) {
      if (!e.is(setSearch)) continue;
      const q = e.value;
      if (!q) {
        deco = Decoration.none;
        continue;
      }
      const needle = q.toLowerCase();
      const hay = tr.state.doc.toString().toLowerCase();
      const ranges = [];
      let i = hay.indexOf(needle);
      while (i !== -1) {
        ranges.push(Decoration.mark({ class: 'cm-search-hit' }).range(i, i + needle.length));
        i = hay.indexOf(needle, i + needle.length);
      }
      deco = Decoration.set(ranges, true);
    }
    return deco;
  },
  provide: (f) => EditorView.decorations.from(f),
});

const highlightTheme = EditorView.baseTheme({
  '.cm-focus-line': { backgroundColor: 'rgba(229, 72, 77, 0.22)' },
  // The exact token a hop or graph node points at — the part of the line that
  // handles the data, not the whole statement around it.
  '.cm-focus-span': { backgroundColor: 'rgba(229, 72, 77, 0.38)', borderRadius: '3px', boxShadow: '0 0 0 1px rgba(229, 72, 77, 0.8)' },
  // The same variable's DECLARATION, when the focus is one of its uses: softer,
  // so the eye lands on the use and still finds where the name comes from.
  '.cm-focus-decl': { backgroundColor: 'rgba(229, 72, 77, 0.16)', borderRadius: '3px', boxShadow: '0 0 0 1px rgba(229, 72, 77, 0.45)' },
  // The rest of a selected function's body, under its (red) declaration line.
  '.cm-focus-body': { backgroundColor: 'rgba(229, 72, 77, 0.09)', boxShadow: 'inset 3px 0 0 rgba(229, 72, 77, 0.55)' },
  // Taint endpoints: where user input is received (source) vs. where it is
  // submitted to the vulnerable call (sink). A left rule distinguishes the role.
  '.cm-taint-sink': { backgroundColor: 'rgba(229, 72, 77, 0.22)', boxShadow: 'inset 3px 0 0 #E5484D' },
  '.cm-taint-source': { backgroundColor: 'rgba(19, 181, 166, 0.20)', boxShadow: 'inset 3px 0 0 #13B5A6' },
  // A call site in THIS file where the tainted value is passed/consumed.
  '.cm-taint-use': { backgroundColor: 'rgba(176, 131, 31, 0.18)', boxShadow: 'inset 3px 0 0 #B0831F' },
  '.cm-search-hit': { backgroundColor: 'rgba(19, 181, 166, 0.4)', borderRadius: '2px' },
});

/**
 * Lines in `state`'s document where one of `names` (tainted variables) is passed
 * to a call — as a call argument or as the receiver of a method call
 * (`handleUpload(caption)`, `caption.trim()`). Walks the editor's Lezer tree, so
 * it excludes non-call uses (the `const [caption] = …` declaration, `value={caption}`
 * JSX). Bounded upward walk keeps it cheap; returns 1-based line numbers.
 */
function callUsageLines(state: EditorState, names: Set<string>): number[] {
  if (names.size === 0) return [];
  const tree = ensureSyntaxTree(state, state.doc.length, 150);
  if (!tree) return []; // parse timed out — skip usage marks rather than guess
  const doc = state.doc;
  const lines = new Set<number>();
  tree.iterate({
    enter: (ref) => {
      if (ref.name !== 'VariableName') return;
      if (!names.has(doc.sliceString(ref.from, ref.to))) return;
      // Consumed by a call if an ancestor is an ArgList (argument) or a
      // CallExpression reached via the callee (receiver), before any statement.
      for (let p = ref.node.parent, hops = 0; p && hops < 8; p = p.parent, hops++) {
        if (p.name === 'ArgList' || p.name === 'CallExpression') {
          lines.add(doc.lineAt(ref.from).number);
          break;
        }
      }
    },
  });
  return [...lines];
}

interface Props {
  projectId: string;
  file: string | null;
  /** 1-based line to scroll to (also highlighted red when no `marks` are given). */
  focusLine?: number;
  /**
   * Last line of a range starting at `focusLine` — a whole function body. The
   * first line keeps the strong mark; the rest of the body gets a softer one.
   */
  focusEndLine?: number;
  /**
   * Taint endpoints in the open file (source + sink). When present these drive
   * the line highlights (role-colored); `focusLine` is then only the scroll target.
   */
  marks?: LineMark[];
  /**
   * Tainted variable names present in this file. Their call sites (arguments /
   * method receivers) are highlighted amber ("used here") via the syntax tree.
   */
  taintedNames?: string[];
  /** Search term to highlight (all occurrences) in the open file. */
  highlight?: string;
  /**
   * A snippet BEAUTIFIED from a minified bundle. When present it is rendered
   * DIRECTLY (no server fetch) — its lines don't map to the on-disk file — with
   * the vulnerable line highlighted. Takes precedence over `file`; taint marks
   * (real-file line numbers) don't apply to the fragment and are ignored.
   */
  beautified?: CodeSnippet | null;
  /**
   * The exact token the focus points at. When it resolves in the open document
   * it is marked on its own and the whole-line mark at `focusLine` is dropped,
   * so the reader sees the part of the line that handles the data rather than
   * the statement around it. Unresolvable ⇒ the line mark as before.
   */
  focusSpan?: { line: number; col: number; name?: string; also?: { line: number; col: number; name?: string } };
  /**
   * Blink the focus line. A NONCE, not a boolean: it changes on every hop click,
   * so clicking the same hop twice — or two hops on one line — blinks again,
   * which a boolean that is already `true` could not express.
   */
  pulse?: number;
  /**
   * What the pulse should land on, when the caller knows more than a line: the
   * hop's own token. 1-based `col`; `name` for a named variable. Absent ⇒ the
   * whole `focusLine` blinks.
   */
  pulseSpan?: { line: number; col: number; name?: string };
  /**
   * Fill the parent instead of capping at 60vh — for the maximized panel.
   *
   * This has to be a PROP, not CSS: `@uiw/react-codemirror` compiles height and
   * maxHeight into an `EditorView.theme` on `.cm-editor`, so a stylesheet rule
   * loses to it. The surrounding box is still CSS (`.card.maximized`); this only
   * switches which of the two sizing modes the editor itself is given.
   */
  fill?: boolean;
}

/**
 * Find the snippet's focus line inside the WHOLE de-minified file.
 *
 * Both sides were produced by js-beautify with the same options, so the text of
 * a line is identical — only its indentation can differ, because the window the
 * snippet came from starts at a different nesting depth. Matching on TRIMMED
 * text absorbs that.
 *
 * A single line is not enough to be sure: a bundle is full of `}` and `return r`.
 * So the match is anchored on a BLOCK — the focus line plus its neighbours — and
 * a block that appears more than once is rejected outright. Returning undefined
 * keeps the caller on the snippet, which is always correct if small.
 */
function locateSnippet(full: string, lines: string[], focusIn: number): number | undefined {
  const hay = full.split('\n');
  const trimmed = hay.map((l) => l.trim());
  const idx = focusIn - 1;
  if (idx < 0 || idx >= lines.length) return undefined;

  // Grow the anchor until it is distinctive, up to the snippet's own size.
  for (const span of [2, 4, 8]) {
    const from = Math.max(0, idx - span);
    const to = Math.min(lines.length, idx + span + 1);
    const block = lines.slice(from, to).map((l) => l.trim());
    if (block.every((l) => l.length === 0)) continue;

    const hits: number[] = [];
    for (let i = 0; i + block.length <= trimmed.length; i++) {
      let ok = true;
      for (let j = 0; j < block.length; j++) {
        if (trimmed[i + j] !== block[j]) {
          ok = false;
          break;
        }
      }
      if (ok) {
        hits.push(i);
        if (hits.length > 1) break; // ambiguous — try a longer anchor
      }
    }
    if (hits.length === 1) return hits[0]! + (idx - from) + 1; // 1-based
  }
  return undefined;
}

/** The focus line, plus the rest of the range down to `end` (a function body). */
function focusRange(start: number, end: number | undefined): CmMark[] {
  const out: CmMark[] = [{ line: start, cls: 'cm-focus-line' }];
  if (end != null) for (let l = start + 1; l <= end; l++) out.push({ line: l, cls: 'cm-focus-body' });
  return out;
}

/** Read-only source viewer with role-colored line highlights + search highlight. */
export function CodeViewer({
  projectId,
  file,
  focusLine,
  focusEndLine,
  marks,
  taintedNames,
  highlight,
  beautified,
  fill,
  pulse,
  pulseSpan,
  focusSpan,
}: Props) {
  const [content, setContent] = useState('');
  const [error, setError] = useState<string | null>(null);
  const viewRef = useRef<EditorView | null>(null);
  /** Focus line within the WHOLE de-minified file, once it is located there. */
  const [fullFocus, setFullFocus] = useState<number | undefined>();

  // The snippet's own lines, and the focus within them — the fallback when the
  // whole file cannot be de-minified or the call site cannot be relocated in it.
  const beautifiedContent = beautified ? beautified.lines.join('\n') : null;
  const snippetFocus = beautified ? beautified.focusLine - beautified.startLine + 1 : undefined;
  const beautifiedFocus = fullFocus ?? snippetFocus;

  useEffect(() => {
    if (beautified) {
      setError(null);
      setFullFocus(undefined);
      // Show the snippet immediately, then upgrade to the whole de-minified file.
      setContent(beautifiedContent ?? '');
      let live = true;
      fetchFile(projectId, beautified.file, true)
        .then((f) => {
          if (!live || !f.beautified) return;
          const at = locateSnippet(f.content, beautified.lines, snippetFocus ?? 1);
          // Only swap in the full file when the call site was actually FOUND in
          // it. Showing 1100 lines with the highlight on the wrong one would be
          // worse than showing 15 with it on the right one.
          if (at === undefined) return;
          setContent(f.content);
          setFullFocus(at);
        })
        .catch(() => {
          /* keep the snippet — it is the anchor and it always works */
        });
      return () => {
        live = false;
      };
    }
    if (!file) return;
    setError(null);
    setFullFocus(undefined);
    fetchFile(projectId, file)
      .then((f) => setContent(f.content))
      .catch((e) => setError((e as Error).message));
    return undefined;
  }, [projectId, file, beautified, beautifiedContent, snippetFocus]);

  // Apply line highlights + search highlight + scroll once content is ready.
  useEffect(() => {
    const view = viewRef.current;
    if (!view || !content) return;
    // Beautified fragment: real-file taint marks don't map — just highlight and
    // scroll to the vulnerable line within the fragment.
    if (beautified) {
      const marksB: CmMark[] = beautifiedFocus ? [{ line: beautifiedFocus, cls: 'cm-focus-line' }] : [];
      view.dispatch({ effects: [setMarks.of(marksB), setSearch.of(highlight ?? null)] });
      if (beautifiedFocus && beautifiedFocus >= 1 && beautifiedFocus <= view.state.doc.lines) {
        const pos = view.state.doc.line(beautifiedFocus).from;
        view.dispatch({ effects: EditorView.scrollIntoView(pos, { y: 'center' }) });
      }
      return;
    }
    // Role-colored endpoint marks (source/sink) + amber "used here" marks at the
    // call sites of the tainted variable in this file. Endpoint marks win per
    // line. Without any taint marks, fall back to a single red line at `focusLine`
    // (search/tree/call-graph navigation).
    const endpoint: CmMark[] = (marks ?? []).map((m) => ({
      line: m.line,
      cls: m.role === 'source' ? 'cm-taint-source' : 'cm-taint-sink',
      title: m.label,
    }));
    const endpointLines = new Set(endpoint.map((m) => m.line));
    const usage: CmMark[] = callUsageLines(view.state, new Set(taintedNames ?? []))
      .filter((ln) => !endpointLines.has(ln))
      .map((ln) => ({ line: ln, cls: 'cm-taint-use', title: 'tainted value used here' }));
    const taintMarks = [...endpoint, ...usage];
    let cmMarks: CmMark[] =
      taintMarks.length > 0
        ? taintMarks
        : focusLine
          ? focusRange(focusLine, focusEndLine)
          : [];
    // The exact token, when the caller named one: mark it alone and let the
    // line it sits on fall back to an ordinary line (endpoint marks stay —
    // they say what the line IS, the span says what to look at).
    const spanRange = focusSpan ? resolvePulseSpan(view.state, focusSpan) : undefined;
    if (spanRange) {
      cmMarks = cmMarks.filter((m) => !(m.cls === 'cm-focus-line' && m.line === focusSpan!.line));
      cmMarks.push({ line: focusSpan!.line, cls: 'cm-focus-span', from: spanRange.from, to: spanRange.to, title: 'used here' });
      const declRange = focusSpan!.also ? resolvePulseSpan(view.state, focusSpan!.also) : undefined;
      if (declRange && declRange.from !== spanRange.from)
        cmMarks.push({ line: focusSpan!.also!.line, cls: 'cm-focus-decl', from: declRange.from, to: declRange.to, title: 'declared here' });
    }
    view.dispatch({ effects: [setMarks.of(cmMarks), setSearch.of(highlight ?? null)] });
    const scrollLine = focusLine ?? marks?.[0]?.line;
    if (scrollLine && scrollLine >= 1 && scrollLine <= view.state.doc.lines) {
      const pos = view.state.doc.line(scrollLine).from;
      view.dispatch({ effects: EditorView.scrollIntoView(pos, { y: 'center' }) });
    }
  }, [content, focusLine, focusEndLine, highlight, marks, taintedNames, beautified, beautifiedFocus, focusSpan]);

  // Blink the line the reader was just sent to. Runs AFTER the effect above
  // (same deps plus the nonce), so the content is in the editor and the line is
  // already scrolled into view when it starts.
  useEffect(() => {
    const view = viewRef.current;
    if (!view || !content || !pulse) return;
    const line = beautified ? beautifiedFocus : focusLine;
    if (!line) return;
    // The exact token when the caller named one (never inside a beautified
    // fragment — its columns are not the file's), else the line.
    const range = !beautified && pulseSpan && pulseSpan.line === line ? resolvePulseSpan(view.state, pulseSpan) : undefined;
    view.dispatch({ effects: setPulse.of(range ?? { line }) });
    const t = window.setTimeout(() => {
      // The view may have been replaced by then (file changed); dispatching to a
      // destroyed view throws, and a stale blink is harmless to drop.
      if (viewRef.current === view) view.dispatch({ effects: setPulse.of(null) });
    }, PULSE_MS);
    return () => window.clearTimeout(t);
  }, [pulse, content, focusLine, beautified, beautifiedFocus, pulseSpan]);

  if (!file && !beautified)
    return <div className="viewer-empty muted">Select a file, an evidence step, or a search result.</div>;
  if (error) return <p className="error">{error}</p>;

  return (
    <div className={`code-viewer${fill ? ' fill' : ''}`}>
      <div className="viewer-file mono small">
        {beautified?.file ?? file}
        {beautified && <span className="bs-tag" style={{ marginLeft: 8 }}>beautified from minified source</span>}
      </div>
      <CodeMirror
        value={content}
        minHeight="180px"
        {...(fill ? { height: '100%' } : { maxHeight: '60vh' })}
        editable={false}
        theme="dark"
        extensions={[javascript({ jsx: true, typescript: true }), highlightField, pulseField, searchField, highlightTheme]}
        onCreateEditor={(view) => {
          viewRef.current = view;
        }}
      />
    </div>
  );
}
