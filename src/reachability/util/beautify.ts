import beautify from 'js-beautify';

/**
 * De-minification helpers. When a vulnerable call site or a trace node lands in
 * a minified dependency bundle (a `*.min.js` whose "line 11" is 27 000 columns
 * wide), the raw source is unreadable. We beautify the relevant region on demand
 * — purely for DISPLAY — never remapping the analysis itself.
 *
 * js-beautify is a tokenizer (not a parser), so it happily formats fragments and
 * needs no source map.
 */

const jsBeautify = beautify.js;

/** A line at least this wide marks the file as minified. */
const MINIFIED_LINE_THRESHOLD = 2000;

const BEAUTIFY_OPTS = {
  indent_size: 2,
  max_preserve_newlines: 2,
  end_with_newline: false,
} as const;

/** Does this look like minified/bundled source (by path or by a very long line)? */
export function isMinifiedSource(text: string, filePath?: string): boolean {
  if (filePath && /\.min\.[cm]?jsx?$/i.test(filePath)) return true;
  let lineStart = 0;
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) === 10 /* \n */) {
      if (i - lineStart > MINIFIED_LINE_THRESHOLD) return true;
      lineStart = i + 1;
    }
  }
  return text.length - lineStart > MINIFIED_LINE_THRESHOLD;
}

/** Beautify a full file. Falls back to the original text if beautification throws. */
export function beautifySource(text: string): string {
  try {
    return jsBeautify(text, BEAUTIFY_OPTS);
  } catch {
    return text;
  }
}

/** Char offset of a 1-based (line, col). `col` is treated as 1-based; clamped. */
export function offsetOf(text: string, line: number, col: number): number {
  if (line <= 1) return Math.max(0, Math.min(text.length, col - 1));
  let seen = 1;
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) === 10) {
      seen++;
      if (seen === line) {
        const base = i + 1;
        return Math.min(text.length, base + Math.max(0, col - 1));
      }
    }
  }
  return text.length;
}

/** Collapse all whitespace runs to nothing, tracking the source index of each kept char. */
function stripWs(s: string): { stripped: string; srcIdx: number[] } {
  const out: string[] = [];
  const srcIdx: number[] = [];
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 32 || c === 9 || c === 10 || c === 13) continue;
    out.push(s[i]!);
    srcIdx.push(i);
  }
  return { stripped: out.join(''), srcIdx };
}

/** 1-based line number of char offset `idx` in `text`. */
function lineAtOffset(text: string, idx: number): number {
  let line = 1;
  const end = Math.min(idx, text.length);
  for (let i = 0; i < end; i++) if (text.charCodeAt(i) === 10) line++;
  return line;
}

export interface BeautifiedRegion {
  /** The beautified lines of the window. */
  lines: string[];
  /** 1-based line WITHIN `lines` that holds the matched region (best-effort). */
  focusLine: number;
}

/**
 * Beautify a window around the matched char span and locate the match within the
 * pretty output. Focus is found by whitespace-insensitive content matching (the
 * beautifier only inserts/removes whitespace, never reorders tokens), so it is
 * robust to reindentation; it falls back to the window midpoint if not found.
 */
export function beautifyAround(
  text: string,
  startOffset: number,
  endOffset: number,
  contextChars = 1400,
): BeautifiedRegion {
  const from = Math.max(0, startOffset - contextChars);
  const to = Math.min(text.length, Math.max(endOffset, startOffset) + contextChars);
  const pretty = beautifySource(text.slice(from, to));
  const prettyLines = pretty.split('\n');

  // Locate the matched slice's leading content inside the beautified window.
  const mid = text.slice(startOffset, Math.min(endOffset || startOffset + 40, startOffset + 120));
  const needle = stripWs(mid).stripped.slice(0, 40);
  let focusLine = Math.max(1, Math.round(prettyLines.length / 2));
  if (needle.length >= 4) {
    const hay = stripWs(pretty);
    const at = hay.stripped.indexOf(needle);
    if (at >= 0) focusLine = lineAtOffset(pretty, hay.srcIdx[at]!);
  }
  return { lines: prettyLines, focusLine };
}
