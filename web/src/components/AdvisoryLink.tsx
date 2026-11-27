import type { CSSProperties } from 'react';
import { advisoryUrl } from '../advisory';

interface Props {
  /** The advisory id to show AND link to (e.g. "CVE-2026-41907", "GHSA-…"). */
  id: string;
  /** Pill class variant to keep the existing look (e.g. "pill", "pill sev-pill"). */
  className?: string;
  style?: CSSProperties;
  title?: string;
}

/**
 * A CVE/GHSA badge that links to the advisory's public descriptive page, opened
 * in a new tab. Renders as the same pill it replaces, so styling is unchanged.
 * `stopPropagation` keeps a click from also triggering an enclosing row/link.
 */
export function AdvisoryLink({ id, className = 'pill', style, title }: Props) {
  return (
    <a
      className={`advisory-link ${className}`}
      href={advisoryUrl(id)}
      target="_blank"
      rel="noopener noreferrer"
      style={style}
      title={title ?? `Open ${id} advisory in a new tab`}
      onClick={(e) => e.stopPropagation()}
    >
      {id}
    </a>
  );
}
