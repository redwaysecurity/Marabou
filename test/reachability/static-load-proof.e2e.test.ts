import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

const fixture = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures/web-unloaded-package');

/**
 * The same static-load conclusion reached INSIDE `runReachability` (the path the
 * server's fork and the CLI's forks take) carries the same flags as the Jelly-less
 * fast path: a package-presence fact is `informational`, and a report made only
 * of such proofs is not `analysisReduced` — the bounded Jelly run cannot weaken a
 * load-closure proof. Before this rule the fork path said the opposite on both.
 */
describe('static load-closure proof inside runReachability (end-to-end with Jelly)', () => {
  it('marks the finding informational and the report not reduced', async () => {
    const report = await runReachability({
      projectPath: fixture,
      specsPath: path.join(fixture, 'spec.yaml'),
      includePackages: ['lodash'],
      maxIndirections: 3,
    });
    expect(report.findings).toHaveLength(1);
    const f = report.findings[0]!;
    expect(f.verdict).toBe('not-reachable');
    expect(f.provedBy).toBe('static-load');
    expect(f.informational).toBe(true);
    expect(report.analysisReduced).toBe(false);
  }, 120_000);
});
