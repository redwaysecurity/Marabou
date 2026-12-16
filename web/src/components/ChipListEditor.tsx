import { useId, useState, type ReactNode } from 'react';
import { CHIPS_VISIBLE, addValues, isMultiValuePaste, removeValue, visibleChips } from '../chip-list';

/**
 * A compact editor for a short list of names: the values as chips with a remove
 * button each, one input with "Add", a "+N more" toggle past the first few, and a
 * one-line empty state.
 *
 * It owns no data. `onChange(next)` is the field's own save — the caller persists
 * and feeds the saved list back through `values`. Commits on Enter, on Add and on
 * blur (a value typed and left in the box was the "my packages disappeared" bug);
 * a paste holding several values adds them at once.
 */
export function ChipListEditor({
  label,
  values,
  onChange,
  placeholder,
  emptyText,
  disabled = false,
  saving = false,
  help,
}: {
  /** The field's name, read as the input's label ("App packages"). */
  label: string;
  values: readonly string[];
  onChange: (next: string[]) => void | Promise<void>;
  placeholder?: string;
  emptyText: string;
  disabled?: boolean;
  saving?: boolean;
  /** One line under the input (format hint). */
  help?: ReactNode;
}) {
  const inputId = useId();
  const listId = useId();
  const [draft, setDraft] = useState('');
  const [expanded, setExpanded] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const off = disabled || saving;
  const { shown, hidden } = visibleChips(values, expanded);

  const commit = async (text: string) => {
    const r = addValues(values, text);
    if (!r.next) return;
    setDraft('');
    setNote(r.duplicates.length > 0 ? `Already listed: ${[...new Set(r.duplicates)].join(', ')}` : null);
    await onChange(r.next);
  };

  return (
    <div className="chip-editor">
      {values.length === 0 ? (
        <p className="chip-empty muted small">{emptyText}</p>
      ) : (
        <ul id={listId} className="chip-list" aria-label={label}>
          {shown.map((v) => (
            <li key={v} className="chip mono">
              <span className="chip-text" title={v}>{v}</span>
              <button
                type="button"
                className="ghost pill-x"
                aria-label={`Remove ${v}`}
                title={`Remove ${v}`}
                disabled={off}
                onClick={() => {
                  setNote(null);
                  void onChange(removeValue(values, v));
                }}
              >
                ×
              </button>
            </li>
          ))}
          {values.length > CHIPS_VISIBLE && (
            <li className="chip-more-item">
              <button type="button" className="ghost chip-more" aria-expanded={expanded} aria-controls={listId} onClick={() => setExpanded(!expanded)}>
                {expanded ? 'Show fewer' : `+${hidden} more`}
              </button>
            </li>
          )}
        </ul>
      )}
      <div className="chip-add">
        <label htmlFor={inputId} className="visually-hidden">{`Add to ${label}`}</label>
        <input
          id={inputId}
          type="text"
          placeholder={placeholder}
          value={draft}
          disabled={off}
          autoComplete="off"
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') {
              e.preventDefault();
              void commit(draft);
            }
          }}
          onPaste={(e) => {
            // A single-line input drops the line breaks of a pasted list and glues
            // its values together; take the list from the clipboard instead.
            const text = e.clipboardData.getData('text');
            if (!isMultiValuePaste(text)) return;
            e.preventDefault();
            void commit(`${draft} ${text}`);
          }}
          onBlur={() => void commit(draft)}
        />
        <button type="button" className="accent btn-sm" disabled={off || !draft.trim()} onClick={() => void commit(draft)}>
          {saving ? 'Saving…' : 'Add'}
        </button>
      </div>
      {help && <p className="chip-help muted small">{help}</p>}
      {note && <p className="chip-note muted small" role="status">{note}</p>}
    </div>
  );
}
