/**
 * The chip list editor's logic (app packages, served directories, runtime
 * scripts), kept apart from the component so it is tested without a DOM.
 *
 * The rules are the ones these fields always had: a value is a run of
 * non-space, non-comma characters; several can be typed or pasted at once;
 * the list never holds a value twice and keeps its order.
 */

/** How many chips show before the "+N more" toggle. */
export const CHIPS_VISIBLE = 6;

/** Split typed or pasted text into values: whitespace (newlines included) and commas separate. */
export function parseValues(text: string): string[] {
  return text.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
}

/** True when a paste holds more than one value, or a separator the single-line input would mangle. */
export function isMultiValuePaste(text: string): boolean {
  return /[\n\r,]/.test(text) || parseValues(text).length > 1;
}

/**
 * The list after adding the values in `text` — existing order kept, new values
 * appended, nothing twice. `added` is what was new; `duplicates` what was already
 * there (or repeated inside `text`). Returns `next: null` when `text` holds no value.
 */
export function addValues(current: readonly string[], text: string): { next: string[] | null; added: string[]; duplicates: string[] } {
  const values = parseValues(text);
  if (values.length === 0) return { next: null, added: [], duplicates: [] };
  const seen = new Set(current);
  const added: string[] = [];
  const duplicates: string[] = [];
  for (const v of values) {
    if (seen.has(v)) duplicates.push(v);
    else {
      seen.add(v);
      added.push(v);
    }
  }
  return { next: [...current, ...added], added, duplicates };
}

export function removeValue(current: readonly string[], value: string): string[] {
  return current.filter((x) => x !== value);
}

/** Which chips show: all of them when expanded or when the list is short; otherwise the first few and a count. */
export function visibleChips(values: readonly string[], expanded: boolean, max = CHIPS_VISIBLE): { shown: string[]; hidden: number } {
  if (expanded || values.length <= max) return { shown: [...values], hidden: 0 };
  return { shown: values.slice(0, max), hidden: values.length - max };
}
