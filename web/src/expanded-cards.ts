/**
 * Which project cards the viewer left expanded on the home page.
 *
 * Every card is collapsed by default; the ids listed here are the exceptions.
 * Per browser and disposable, like the path history: `localStorage` when it
 * works, and the in-memory copy below when it does not (a private window or
 * blocked site data makes the accessor throw), so the toggles still work for
 * the life of the page.
 */
export const EXPANDED_CARDS_KEY = 'marabou.projects.expanded';

let memory: string[] = [];

/** PURE: the set after toggling one id. */
export function toggleExpanded(expanded: ReadonlySet<string>, id: string): Set<string> {
  const next = new Set(expanded);
  if (!next.delete(id)) next.add(id);
  return next;
}

/** PURE: drop ids of projects that no longer exist, so the stored list cannot grow forever. */
export function pruneExpanded(expanded: ReadonlySet<string>, existing: Iterable<string>): Set<string> {
  const alive = new Set(existing);
  return new Set([...expanded].filter((id) => alive.has(id)));
}

export function loadExpanded(): Set<string> {
  try {
    const raw = localStorage.getItem(EXPANDED_CARDS_KEY);
    if (!raw) return new Set();
    const parsed: unknown = JSON.parse(raw);
    return new Set(Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === 'string' && x !== '') : []);
  } catch {
    return new Set(memory);
  }
}

export function saveExpanded(expanded: ReadonlySet<string>): void {
  memory = [...expanded];
  try {
    if (expanded.size === 0) localStorage.removeItem(EXPANDED_CARDS_KEY);
    else localStorage.setItem(EXPANDED_CARDS_KEY, JSON.stringify(memory));
  } catch {
    /* storage unavailable: `memory` carries the state until the page is closed */
  }
}

/** True when a click landed on something with its own action (a link, a button, a
 *  field) inside `container`, so the card header must not also toggle. */
export function isInteractiveTarget(target: EventTarget | null, container: Element): boolean {
  const el = target instanceof Element ? target.closest('a, button, input, select, textarea, label, [role="button"]') : null;
  return el !== null && el !== container && container.contains(el);
}
