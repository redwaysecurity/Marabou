import { fileURLToPath } from 'node:url';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { analyzeTaint } from '../../src/reachability/taint/analyze.js';
import { detectEntryPoints } from '../../src/reachability/entrypoints/detect.js';
import { resolveAppModuleClosure } from '../../src/reachability/entrypoints/resolve.js';

/**
 * End-to-end (REAL Jelly): the fixture routes user input through an app HTTP
 * client wrapper `Api(base).GET(url)` where `GET` is a detached `axios.get`
 * reference. Jelly can't trace the factory/property-alias indirection, so taint
 * can't reach the deep axios sink — but a spec `sinkAliases: [{ method: GET }]`
 * anchors the sink on the wrapper call argument (app code, reachable from input).
 */
const fixture = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures/sink-alias');

describe('sinkAliases — anchor a taint sink on an app HTTP-client wrapper', () => {
  it('reaches user input through Api(base).GET(url) via the declared wrapper', async () => {
    const entries = await detectEntryPoints(fixture);
    const appFiles = await resolveAppModuleClosure(entries, fixture);
    const appTsx = path.join(fixture, 'App.tsx');

    // Map each `Api(...).GET(...) // @case:NAME` to its line.
    const lines = (await fs.readFile(appTsx, 'utf8')).split('\n');
    const cases = new Map<string, number>();
    lines.forEach((l, i) => {
      const m = /@case:([\w-]+)/.exec(l);
      if (m && l.includes('.GET(')) cases.set(m[1]!, i + 1);
    });
    expect(cases.size).toBe(3);

    // WITHOUT a resolvable sink (no matchLocs, no aliases) → cannot anchor → unknown.
    const control = await analyzeTaint({
      projectPath: fixture,
      appFiles,
      advisories: [{ advisoryId: 'control', matchLocs: [] }],
    });
    expect(control.perAdvisory['control']?.status).toBe('unknown');

    // WITH sinkAliases → anchor the sink on `<x>.GET(arg0)` in app code.
    const withAlias = await analyzeTaint({
      projectPath: fixture,
      appFiles,
      advisories: [{ advisoryId: 'wrapped', matchLocs: [], sinkAliases: [{ method: 'GET', arg: 0 }] }],
    });
    const info = withAlias.perAdvisory['wrapped'];
    expect(info?.status).toBe('reaches');

    // The two user-input call sites are reached; the constant one is not.
    const reachedLines = new Set((info?.sinks ?? []).map((s) => s.line));
    expect(reachedLines.has(cases.get('direct')!), 'direct GET(q) should reach').toBe(true);
    expect(reachedLines.has(cases.get('template')!), 'templated GET(`/search/${q}`) should reach').toBe(true);
    expect(reachedLines.has(cases.get('negative')!), 'constant GET should NOT reach').toBe(false);
  }, 60_000);
});
