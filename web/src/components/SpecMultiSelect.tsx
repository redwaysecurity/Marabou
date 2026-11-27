import { useEffect, useRef, useState } from 'react';

export interface SpecOption {
  advisoryId: string;
  aliases: string[];
  precision: string;
}

interface Props {
  specs: SpecOption[];
  /** Chosen advisoryIds. Empty = Automatic Detection (run all applicable specs). */
  selected: string[];
  onChange: (ids: string[]) => void;
  disabled?: boolean;
}

const specLabel = (s: SpecOption) => `${s.aliases[0] ?? s.advisoryId} · ${s.precision}`;

/**
 * Per-package spec picker for deep analyze. "Automatic Detection" (empty
 * selection) runs every applicable spec; otherwise the chosen 1+ specs run.
 * The two are mutually exclusive: selecting a spec leaves Automatic; clearing
 * every spec returns to Automatic. Renders a summary button + a checkbox popover.
 */
export function SpecMultiSelect({ specs, selected, onChange, disabled }: Props) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement | null>(null);

  // Close on outside click or Escape while open.
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    document.addEventListener('mousedown', onDown);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDown);
      document.removeEventListener('keydown', onKey);
    };
  }, [open]);

  // Never stay open once disabled (e.g. a run starts).
  useEffect(() => {
    if (disabled) setOpen(false);
  }, [disabled]);

  const sel = new Set(selected);

  let summary: string;
  if (selected.length === 0) summary = 'Automatic';
  else if (selected.length === 1) {
    const id = selected[0]!;
    summary = specs.find((s) => s.advisoryId === id)?.aliases[0] ?? id;
  } else summary = `${selected.length} specs`;

  const toggleSpec = (id: string) => {
    const next = new Set(sel);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    // Keep the specs' display order for a stable, deterministic list.
    onChange(specs.map((s) => s.advisoryId).filter((a) => next.has(a)));
  };

  return (
    <div className="spec-ms" ref={ref}>
      <button
        type="button"
        className="spec-ms-btn"
        disabled={disabled}
        aria-haspopup="listbox"
        aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
        title="Choose which spec(s) drive the deep analysis"
      >
        <span className="spec-ms-summary">{summary}</span>
        <span className="spec-ms-caret" aria-hidden>▾</span>
      </button>
      {open && (
        <div className="spec-ms-panel" role="listbox">
          <label className="spec-ms-opt">
            <input type="checkbox" checked={selected.length === 0} onChange={() => onChange([])} />
            <span>Automatic Detection</span>
          </label>
          <div className="spec-ms-sep" aria-hidden />
          {specs.map((s) => (
            <label className="spec-ms-opt" key={s.advisoryId}>
              <input
                type="checkbox"
                checked={sel.has(s.advisoryId)}
                onChange={() => toggleSpec(s.advisoryId)}
              />
              <span>{specLabel(s)}</span>
            </label>
          ))}
        </div>
      )}
    </div>
  );
}
