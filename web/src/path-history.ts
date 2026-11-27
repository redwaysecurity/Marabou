/**
 * Recently added project paths, remembered per browser.
 *
 * A convenience for the reader who adds the same handful of apps again and
 * again (after a database reset, on a second machine, for a sibling project in
 * the same folder). It lives in `localStorage` because it is PER VIEWER and
 * disposable: losing it costs a few keystrokes, and it must never be the only
 * copy of anything. Every read and write is guarded — a private window or
 * blocked site data makes the accessor throw, and the page must still render.
 */
export const PATH_HISTORY_KEY = 'marabou.projectPath.history';
export const PATH_HISTORY_MAX = 12;

/** Most recent first, trimmed, de-duplicated, capped. PURE — the storage is below. */
export function pushPathHistory(history: readonly string[], value: string, max = PATH_HISTORY_MAX): string[] {
  const v = value.trim();
  if (!v) return [...history];
  const rest = history.map((h) => h.trim()).filter((h) => h && h !== v);
  return [v, ...rest].slice(0, max);
}

export function loadPathHistory(): string[] {
  try {
    const raw = localStorage.getItem(PATH_HISTORY_KEY);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === 'string' && x.trim() !== '').slice(0, PATH_HISTORY_MAX) : [];
  } catch {
    return [];
  }
}

export function savePathHistory(history: readonly string[]): void {
  try {
    if (history.length === 0) localStorage.removeItem(PATH_HISTORY_KEY);
    else localStorage.setItem(PATH_HISTORY_KEY, JSON.stringify(history.slice(0, PATH_HISTORY_MAX)));
  } catch {
    /* storage unavailable: the history is a convenience, never a requirement */
  }
}
