import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { CHIPS_VISIBLE, addValues, isMultiValuePaste, parseValues, removeValue, visibleChips } from '../../web/src/chip-list';
import { ChipListEditor } from '../../web/src/components/ChipListEditor';

/**
 * The chip list editor (app packages, served directories, runtime scripts).
 * Its behaviour is the pure module, tested directly; what it renders — names,
 * labels, the collapsed list, the empty line — is checked on the static markup.
 * There is no DOM test environment in this repo, so key and click EVENTS are
 * exercised in the running app, not here.
 */
describe('chip list: adding', () => {
  it('adds one value at the end', () => {
    expect(addValues(['a'], 'b')).toEqual({ next: ['a', 'b'], added: ['b'], duplicates: [] });
  });
  it('adds several from a comma-, space- or newline-separated paste', () => {
    expect(parseValues('@acme/ui, @acme/common\n@acme/auth\r\n  @acme/x\t@acme/y')).toEqual(['@acme/ui', '@acme/common', '@acme/auth', '@acme/x', '@acme/y']);
    expect(addValues([], 'public/vendor,static/lib\nassets').next).toEqual(['public/vendor', 'static/lib', 'assets']);
  });
  it('the duplicate guard: a value already listed, or repeated in the text, is not added twice', () => {
    const r = addValues(['@acme/ui'], '@acme/ui @acme/new @acme/new');
    expect(r.next).toEqual(['@acme/ui', '@acme/new']);
    expect(r.added).toEqual(['@acme/new']);
    expect(r.duplicates).toEqual(['@acme/ui', '@acme/new']);
  });
  it('text with no value adds nothing and asks for no save', () => {
    expect(addValues(['a'], '  , \n ').next).toBeNull();
    expect(addValues(['a'], '').next).toBeNull();
  });
  it('does not touch the list it was given', () => {
    const cur = ['a'];
    addValues(cur, 'b');
    expect(cur).toEqual(['a']);
  });
  it('a paste with a line break or a comma is taken from the clipboard; a single word is left to the input', () => {
    expect(isMultiValuePaste('a\nb')).toBe(true);
    expect(isMultiValuePaste('a,b')).toBe(true);
    expect(isMultiValuePaste('a b')).toBe(true);
    expect(isMultiValuePaste('@acme/ui')).toBe(false);
  });
});

describe('chip list: removing', () => {
  it('removes exactly the named value', () => {
    expect(removeValue(['a', 'b', 'c'], 'b')).toEqual(['a', 'c']);
    expect(removeValue(['a'], 'zz')).toEqual(['a']);
  });
});

describe('chip list: the "+N more" toggle', () => {
  const many = Array.from({ length: CHIPS_VISIBLE + 4 }, (_, i) => `v${i}`);
  it('a short list shows whole', () => {
    expect(visibleChips(['a', 'b'], false)).toEqual({ shown: ['a', 'b'], hidden: 0 });
    expect(visibleChips(many.slice(0, CHIPS_VISIBLE), false).hidden).toBe(0);
  });
  it('a long list shows the first few and counts the rest; expanded shows all', () => {
    expect(visibleChips(many, false)).toEqual({ shown: many.slice(0, CHIPS_VISIBLE), hidden: 4 });
    expect(visibleChips(many, true)).toEqual({ shown: many, hidden: 0 });
  });
});

describe('ChipListEditor markup', () => {
  const render = (values: string[], extra: Record<string, unknown> = {}) =>
    renderToStaticMarkup(createElement(ChipListEditor, { label: 'App packages', values, onChange: () => {}, emptyText: "None — the app's own code only.", ...extra }));

  it('the empty state is one short line, and no list', () => {
    const html = render([]);
    expect(html).toContain('None — the app&#x27;s own code only.');
    expect(html).not.toContain('<ul');
  });
  it('each chip has a remove button with an accessible name', () => {
    const html = render(['packages/ui', '@acme/common']);
    expect(html).toContain('aria-label="Remove packages/ui"');
    expect(html).toContain('aria-label="Remove @acme/common"');
    expect(html).not.toContain('more</button>');
  });
  it('the input is labelled, and the label points at it', () => {
    const html = render([]);
    const id = /<label for="([^"]+)"/.exec(html)?.[1];
    expect(id).toBeTruthy();
    expect(html).toContain(`<input id="${id}"`);
    expect(html).toContain('Add to App packages');
  });
  it('a long list renders the first few and a "+N more" button that says it is collapsed', () => {
    const many = Array.from({ length: CHIPS_VISIBLE + 3 }, (_, i) => `pkg-${i}`);
    const html = render(many);
    expect(html).toContain(`aria-label="Remove pkg-${CHIPS_VISIBLE - 1}"`);
    expect(html).not.toContain(`aria-label="Remove pkg-${CHIPS_VISIBLE}"`);
    expect(html).toMatch(/aria-expanded="false"[^>]*>\+3 more<\/button>/);
  });
  it('keyboard use: every control is a native button or input, none removed from the tab order', () => {
    const html = render(Array.from({ length: CHIPS_VISIBLE + 1 }, (_, i) => `p${i}`));
    expect(html).not.toContain('tabindex="-1"');
    expect(html).not.toMatch(/<(div|span)[^>]*(onclick|role="button")/i);
    expect((html.match(/<button type="button"/g) ?? []).length).toBe(CHIPS_VISIBLE + 2); // removes + more + Add
  });
  it('locked while disabled or saving: the input and every button are disabled', () => {
    for (const extra of [{ disabled: true }, { saving: true }]) {
      const html = render(['a'], extra);
      expect(html).toMatch(/<input[^>]*disabled=""/);
      expect(html).toMatch(/aria-label="Remove a"[^>]*disabled=""/);
    }
    expect(render(['a'], { saving: true })).toContain('Saving…');
  });
});
