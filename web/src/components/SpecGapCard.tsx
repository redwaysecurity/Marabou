import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { AdvisoryLink } from './AdvisoryLink';
import { SEVERITY_META } from '../severity';
import type { SpecCoverage, SpecGap } from '../types';

interface Props {
  projectId: string;
  coverage: SpecCoverage;
}

/**
 * SPEC-GAP ALERT — the OSV advisories no spec can answer.
 *
 * Stage 1 finds "package P has advisory A"; Stage 2 can only report on an
 * advisory it has a spec for. An advisory with no spec is simply ABSENT from the
 * vulnerability list, and absence there is indistinguishable from "analyzed and
 * safe" — the exact false negative this tool exists to prevent. So the gap is
 * stated up front, above the analysis controls, rather than left to be inferred.
 *
 * Per ADVISORY, not per package: the packages table already shows which packages
 * have a spec, which hides the common case of a package whose OTHER CVEs are
 * uncovered.
 */
export function SpecGapCard({ projectId, coverage }: Props) {
  const [open, setOpen] = useState(false);
  const { total, covered, gaps } = coverage;

  const byPackage = useMemo(() => {
    const m = new Map<string, SpecGap[]>();
    for (const g of gaps) {
      let list = m.get(g.package);
      if (!list) m.set(g.package, (list = []));
      list.push(g);
    }
    return [...m.entries()];
  }, [gaps]);

  if (total === 0) return null;

  if (gaps.length === 0) {
    return (
      <div className="card spec-gap ok">
        <p style={{ margin: 0 }}>
          <span className="gap-dot ok" /> <b>Spec coverage complete</b>{' '}
          <span className="muted">
            — all {total} advisor{total === 1 ? 'y' : 'ies'} found by OSV have a spec, so every one
            of them is analyzed.
          </span>
        </p>
      </div>
    );
  }

  const noSpec = gaps.filter((g) => g.reason === 'no-spec').length;
  const mismatch = gaps.length - noSpec;

  return (
    <div className="card spec-gap">
      <div className="row spread" style={{ alignItems: 'flex-start', gap: 12 }}>
        <div style={{ minWidth: 0 }}>
          <p className="eyebrow" style={{ margin: 0 }}>Spec coverage</p>
          <h2 style={{ margin: '2px 0 0' }}>
            <span className="gap-dot" /> {gaps.length} advisor{gaps.length === 1 ? 'y has' : 'ies have'} no
            usable spec
          </h2>
          <p className="muted small" style={{ margin: '6px 0 0', maxWidth: '72ch' }}>
            {covered} of {total} advisories are covered. The remaining {gaps.length} will{' '}
            <b>not appear anywhere</b> in the vulnerability list — an advisory with no spec is
            absent from the analysis, which reads exactly like one that was analyzed and found
            safe. Add a spec to bring each into scope.
            {mismatch > 0 && (
              <>
                {' '}
                {noSpec} need a new spec; {mismatch} already have one whose version range excludes
                the installed version.
              </>
            )}
          </p>
        </div>
        <div className="row" style={{ gap: 8, flexShrink: 0 }}>
          <Link className="btn-sm secondary" to={`/projects/${projectId}/specs`}>
            Project specs
          </Link>
          <Link className="btn-sm secondary" to="/specs">
            Spec library
          </Link>
          <button className="btn-sm" onClick={() => setOpen((v) => !v)} aria-expanded={open}>
            {open ? 'Hide' : `Show ${gaps.length}`}
          </button>
        </div>
      </div>

      {open && (
        <div className="gap-list">
          {byPackage.map(([pkg, list]) => (
            <div key={pkg} className="gap-pkg">
              <div className="gap-pkg-head">
                <b className="mono">{pkg}</b>
                <span className="muted small mono">
                  @{[...new Set(list.flatMap((g) => g.versions))].join(', ')}
                </span>
                <span className="muted small">
                  {list[0]!.isDirect ? 'direct' : 'transitive'} · {list[0]!.scope}
                </span>
              </div>
              {list.map((g) => (
                <div key={g.advisoryId} className="gap-row">
                  <AdvisoryLink
                    className="pill sev-pill"
                    id={g.cve ?? g.advisoryId}
                    style={{ background: SEVERITY_META[g.severity].color }}
                    title={`${SEVERITY_META[g.severity].label} severity — open advisory in a new tab`}
                  />
                  <span className="gap-summary">{g.summary}</span>
                  {g.reason === 'version-mismatch' && (
                    <span
                      className="tag"
                      style={{ borderColor: 'var(--warn)', color: 'var(--warn)' }}
                      title={`A spec names this advisory but its versionRange (${(g.specVersionRanges ?? []).join(' | ')}) excludes the installed version, so the analysis skips it. Widen the range instead of writing a new spec.`}
                    >
                      version mismatch
                    </span>
                  )}
                </div>
              ))}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
