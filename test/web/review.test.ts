import { describe, expect, it } from 'vitest';
import { STORED_REVIEW_META, isConfirmedFinding, isConfirmedRow, isReviewFinding, isReviewRow, reviewChipLabel } from '../../web/src/confirmed';
import type { FindingDetail, VulnerabilityRow } from '../../web/src/types';

const row = (r: Partial<VulnerabilityRow>) => ({ verdict: 'reachable', taintStatus: 'reaches', ...r }) as VulnerabilityRow;
const detail = (taint: Record<string, unknown>) => ({ verdict: 'reachable', taint }) as unknown as FindingDetail;

describe('review level (reached only from stored data) on the web', () => {
  it('a review row is never confirmed, even when the server sent no confirmed flag', () => {
    expect(isReviewRow(row({ review: true }))).toBe(true);
    expect(isConfirmedRow(row({ review: true }))).toBe(false);
    expect(isConfirmedRow(row({ review: false }))).toBe(true);
    expect(isConfirmedRow(row({ review: true, confirmed: false }))).toBe(false);
  });

  it('a finding with taint trust "stored" is review, not confirmed; an ordinary reach is confirmed, not review', () => {
    const stored = detail({ status: 'reaches', trust: 'stored', sources: [], reason: '' });
    const direct = detail({ status: 'reaches', sources: [], reason: '' });
    expect([isReviewFinding(stored), isConfirmedFinding(stored)]).toEqual([true, false]);
    expect([isReviewFinding(direct), isConfirmedFinding(direct)]).toEqual([false, true]);
    expect(STORED_REVIEW_META.label).toBe('stored, lower trust — review');
  });

  it('a confirmed row with further stored-only sinks is in the review view, stays confirmed, and its chip says how many', () => {
    const mixed = row({ review: false, confirmed: true, reviewSinks: 2 });
    expect(isReviewRow(mixed)).toBe(true);
    expect(isConfirmedRow(mixed)).toBe(true);
    expect(reviewChipLabel(mixed)).toBe('+2 stored-only sinks — review');
    expect(reviewChipLabel(row({ review: true }))).toBe(STORED_REVIEW_META.label);
    expect(isReviewRow(row({ review: false, reviewSinks: 0 }))).toBe(false);
  });
});

