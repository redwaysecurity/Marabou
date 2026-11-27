import { useState } from 'react';
import type { UnresolvedDescriptor } from '../types';

interface Props {
  descriptors: UnresolvedDescriptor[];
  lockfileType?: string;
}

/**
 * MISSING-DEPENDENCY ALERT — declared dependencies the lockfile parser could not
 * resolve, so they never entered the inventory at all.
 *
 * The same class of hole as the spec-gap alert, one stage earlier: there, an
 * advisory had no spec to answer it; here, the package was never even looked up.
 * Either way the result is an absence, and an absence in a vulnerability list is
 * indistinguishable from a clean result — so it is stated up front rather than
 * left to be inferred from a count that looks reassuring.
 *
 * Unlike spec coverage, this is NOT recomputed on read: it is a fact about the
 * lockfile at the moment the scan ran. Nothing in the UI can close it — only
 * fixing the lockfile and scanning again.
 */
export function UnresolvedCard({ descriptors, lockfileType }: Props) {
  const [open, setOpen] = useState(false);
  if (descriptors.length === 0) return null;
  const n = descriptors.length;

  return (
    <div className="card spec-gap">
      <div className="row spread" style={{ alignItems: 'flex-start', gap: 12 }}>
        <div style={{ minWidth: 0 }}>
          <p className="eyebrow" style={{ margin: 0 }}>Inventory coverage</p>
          <h2 style={{ margin: '2px 0 0' }}>
            <span className="gap-dot" /> {n} declared dependenc{n === 1 ? 'y is' : 'ies are'} missing
            from this scan
          </h2>
          <p className="muted small" style={{ margin: '6px 0 0', maxWidth: '72ch' }}>
            {n === 1 ? 'It was' : 'They were'} declared in <code>package.json</code> but matched no
            entry in the {lockfileType ?? ''} lockfile, so {n === 1 ? 'it' : 'they'} — and any
            dependency reachable only through {n === 1 ? 'it' : 'them'} — were never inventoried and
            never checked against OSV. A vulnerability in {n === 1 ? 'it' : 'one of them'} would{' '}
            <b>not appear anywhere</b> on this page. The usual cause is a lockfile out of step with
            the manifest: run an install so the two agree, then scan again.
          </p>
        </div>
        <div className="row" style={{ gap: 8, flexShrink: 0 }}>
          <button className="btn-sm" onClick={() => setOpen((v) => !v)} aria-expanded={open}>
            {open ? 'Hide' : `Show ${n}`}
          </button>
        </div>
      </div>

      {open && (
        <div className="gap-list">
          {descriptors.map((d) => (
            <div key={`${d.name}@${d.range}`} className="gap-row">
              <b className="mono">{d.name}</b>
              <span className="muted small mono">@{d.range}</span>
              <span className="muted small">declared, not in the {d.lockfileType} lockfile</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
