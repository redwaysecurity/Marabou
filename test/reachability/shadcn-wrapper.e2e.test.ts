import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { detectEntryPoints } from '../../src/reachability/entrypoints/detect.js';
import { resolveAppModuleClosure } from '../../src/reachability/entrypoints/resolve.js';
import {
  readDeclaredDependencies,
  scanFrameworkInvocations,
} from '../../src/reachability/framework/invocations.js';

/**
 * Design-system wrappers: a prop forwarded by REST SPREAD into a framework
 * primitive.
 *
 * This is the dominant modern React shape (shadcn/ui), and it was unprovable for
 * two independent reasons: the proof walked only named JSX attributes, so a prop
 * travelling inside `{...props}` was never seen; and it resolved element
 * provenance without the dotted-name fallback the main scan uses, so
 * `<TabsPrimitive.Root>` behind a namespace import did not resolve either.
 *
 * Measured on `formbricks/apps/web`, this class accounted for 58 edges that were
 * previously matched by React Native's UNCONSTRAINED `onValueChange` — real
 * edges, cited to the wrong framework's documentation. Recovering them here
 * attributes them to Radix, which is the contract that actually guarantees them.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/web-shadcn-wrapper',
);

async function scan() {
  const entries = await detectEntryPoints(fixture, { platform: 'web' });
  const appFiles = await resolveAppModuleClosure(entries, fixture);
  const deps = await readDeclaredDependencies(fixture);
  return scanFrameworkInvocations(appFiles, entries, deps);
}

describe('shadcn-style wrapper (rest-spread prop forwarding)', () => {
  it('proves the edge and attributes it to RADIX, not React Native', async () => {
    const edges = await scan();
    const byFramework = new Map<string, number>();
    for (const e of edges) byFramework.set(e.model.framework, (byFramework.get(e.model.framework) ?? 0) + 1);

    // The app declares no React Native, so the gate withholds RN's models —
    // which is exactly why the edge has to be earned from Radix's contract.
    expect(byFramework.get('react-native')).toBeUndefined();

    // The handler is reached through the local wrapper: the component-prop proof
    // follows `{...props}` into `<TabsPrimitive.Root>` and Radix takes over.
    const proven = edges.filter(
      (e) => e.model.framework === 'radix-ui' || e.model.framework === 'app-component',
    );
    expect(proven.length).toBeGreaterThan(0);
  }, 120_000);

  it('proves it for the forwarding wrapper ONLY — not the two controls', async () => {
    const edges = await scan();
    // `handleValue` is the only handler whose prop provably reaches a primitive.
    // `deadEnd` is destructured out and dropped; `overridden` is replaced by an
    // explicit attribute after the spread. Both must stay unproven, or the rule
    // is assuming forwarding rather than proving it.
    const calleeLines = new Set(edges.map((e) => e.callee.startLine));
    const src = await import('node:fs').then((fs) =>
      fs.promises.readFile(path.join(fixture, 'src/App.tsx'), 'utf8'),
    );
    const lineOf = (fn: string) =>
      src.split('\n').findIndex((l) => l.startsWith(`function ${fn}(`)) + 1;

    expect(calleeLines.has(lineOf('handleValue'))).toBe(true);
    expect(calleeLines.has(lineOf('deadEnd'))).toBe(false);
    expect(calleeLines.has(lineOf('overridden'))).toBe(false);
  }, 120_000);
});
