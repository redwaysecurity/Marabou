import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';
import {
  readDeclaredDependencies,
  scanFrameworkInvocations,
} from '../../src/reachability/framework/invocations.js';
import { detectEntryPoints } from '../../src/reachability/entrypoints/detect.js';
import { resolveAppModuleClosure } from '../../src/reachability/entrypoints/resolve.js';

/**
 * The dependency gate, THROUGH THE PRODUCTION PATH.
 *
 * `requires` was implemented, documented and unit-tested — and `runReachability`
 * called `scanFrameworkInvocations` with two arguments instead of three, so
 * `gated()` returned true unconditionally and the whole thing was inert in
 * production. A unit test on the scanner could not have caught that; only a test
 * that goes through `runReachability` can.
 *
 * The fixture is a web app with NO React Native whose JSX uses `onValueChange` —
 * a prop name React Native's `Switch` shares with every Radix primitive. RN's
 * model for it carries no element constraint, so without the gate it matches and
 * cites reactnative.dev for a component that has nothing to do with React Native.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/web-framework-gate',
);

describe('framework dependency gate (end-to-end with Jelly)', () => {
  it('withholds a model whose cited framework is not a dependency', async () => {
    const report = await runReachability({
      projectPath: fixture,
      specsPath: path.join(fixture, 'spec.yaml'),
      platform: 'web',
    });

    const frameworks = report.findings
      .flatMap((f) => f.evidencePath ?? [])
      .flatMap((s) => s.via ?? [])
      .map((v) => v.framework);

    // The point of the whole gate: no contract may cite a framework the project
    // does not have. Before the fix this contained 'react-native'.
    expect(frameworks).not.toContain('react-native');
  }, 120_000);

  it('is the gate doing it — ungated, the same scan DOES mis-attribute', async () => {
    const entries = await detectEntryPoints(fixture, { platform: 'web' });
    const appFiles = await resolveAppModuleClosure(entries, fixture);
    const deps = await readDeclaredDependencies(fixture);

    expect(deps!.has('react-native')).toBe(false);

    const ungated = await scanFrameworkInvocations(appFiles, entries);
    const gated = await scanFrameworkInvocations(appFiles, entries, deps);

    const rn = (es: typeof ungated) => es.filter((e) => e.model.framework === 'react-native');
    // Without the gate the mis-attribution is real and reproducible...
    expect(rn(ungated).length).toBeGreaterThan(0);
    // ...and the gate removes exactly it.
    expect(rn(gated)).toHaveLength(0);
    // Never adds: gating can only ever withhold, so it cannot manufacture a path.
    expect(gated.length).toBeLessThanOrEqual(ungated.length);
    expect(gated.every((g) => ungated.some((u) => u.model === g.model))).toBe(true);
  }, 120_000);
});
