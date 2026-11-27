import { fileURLToPath } from 'node:url';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { analyzeTaint } from '../../src/reachability/taint/analyze.js';

/**
 * End-to-end (REAL Jelly): the fixture routes user input into the function
 * RETURNED by `useNavigate()` (`const navigate = useNavigate(); navigate(q)`).
 * Jelly's access-path match lands on the `useNavigate()` call, which takes no
 * tainted argument, so a plain sink can't be anchored. A spec
 * `returnedSinks: [{ factory: 'useNavigate' }]` binds the returned variable and
 * anchors the sink on its calls' argument — app code reachable from user input.
 */
const fixture = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures/returned-sink');

describe('returnedSinks — anchor a taint sink on a factory-returned callable', () => {
  it('reaches user input through navigate(q) where navigate = useNavigate()', async () => {
    const appTsx = path.join(fixture, 'App.tsx');
    const appFiles = [appTsx];

    // Map each `navigate(...) // @case:NAME` to its line.
    const lines = (await fs.readFile(appTsx, 'utf8')).split('\n');
    const cases = new Map<string, number>();
    lines.forEach((l, i) => {
      const m = /@case:([\w-]+)/.exec(l);
      if (m && l.includes('navigate(')) cases.set(m[1]!, i + 1);
    });
    expect(cases.size).toBe(3);

    // WITHOUT returnedSinks (no matchLocs, no factory) → cannot anchor → unknown.
    const control = await analyzeTaint({
      projectPath: fixture,
      appFiles,
      advisories: [{ advisoryId: 'control', matchLocs: [] }],
      platform: 'web',
    });
    expect(control.perAdvisory['control']?.status).toBe('unknown');

    // WITH returnedSinks → anchor the sink on calls of `const navigate = useNavigate()`.
    const withFactory = await analyzeTaint({
      projectPath: fixture,
      appFiles,
      advisories: [
        { advisoryId: 'nav', matchLocs: [], returnedSinks: [{ factory: 'useNavigate', arg: 0 }] },
      ],
      platform: 'web',
    });
    const info = withFactory.perAdvisory['nav'];
    expect(info?.status).toBe('reaches');

    // The two user-input navigations are reached; the constant one is not.
    const reachedLines = new Set((info?.sinks ?? []).map((s) => s.line));
    expect(reachedLines.has(cases.get('direct')!), 'navigate(q) should reach').toBe(true);
    expect(reachedLines.has(cases.get('template')!), 'navigate(`/go/${q}`) should reach').toBe(true);
    expect(reachedLines.has(cases.get('negative')!), 'navigate("/home") should NOT reach').toBe(false);
  }, 60_000);
});
