import { createElement } from '../../web/node_modules/react';
import { describe, expect, it } from 'vitest';
// The web app's own React and router (root vitest has neither).
import { renderToStaticMarkup } from '../../web/node_modules/react-dom/server';
import { MemoryRouter } from '../../web/node_modules/react-router-dom';
import { ScriptContextsTable } from '../../web/src/components/ScriptContextsTable';
import { contextClosureLabel, contextEntryLabel, isScriptOnlyRow, scriptName, sortContexts } from '../../web/src/scripts';
import type { AnalysisContextRow } from '../../web/src/types';

const ctx = (over: Partial<AnalysisContextRow>): AnalysisContextRow => ({
  name: 'build',
  command: 'node scripts/build.mjs',
  kind: 'node-script',
  counts: { reachable: 0, unknown: 0, notReachable: 0 },
  ...over,
});

describe('script-context helpers (web)', () => {
  it('a script-only row is not-reachable at runtime and exposed by a script', () => {
    expect(isScriptOnlyRow({ verdict: 'not-reachable', scriptExposure: ['script:build:css'] })).toBe(true);
    expect(isScriptOnlyRow({ verdict: 'not-reachable', scriptExposure: [] })).toBe(false);
    expect(isScriptOnlyRow({ verdict: 'not-reachable' })).toBe(false);
    expect(isScriptOnlyRow({ verdict: 'reachable', scriptExposure: ['script:build'] })).toBe(false);
    expect(scriptName('script:build:css')).toBe('build:css');
  });

  it('labels the entry and the closure, and sorts exposing contexts first', () => {
    expect(contextEntryLabel(ctx({ entry: 'scripts/build.mjs' }))).toBe('scripts/build.mjs');
    expect(contextEntryLabel(ctx({ kind: 'bin', binPackage: 'webpack', entry: 'node_modules/webpack/bin/webpack.js' }))).toBe('webpack (bin)');
    expect(contextClosureLabel(ctx({ closure: { bounded: true, files: 1, packages: 0 } }))).toBe('1 file · bounded');
    expect(contextClosureLabel(ctx({ closure: { bounded: false, files: 41, packages: 3 } }))).toBe('41 files · unbounded');
    expect(contextClosureLabel(ctx({ kind: 'opaque' }))).toBe('—');
    const sorted = sortContexts([
      ctx({ name: 'z-clean' }),
      ctx({ name: 'b-unknown', counts: { reachable: 0, unknown: 2, notReachable: 0 } }),
      ctx({ name: 'a-reach', counts: { reachable: 1, unknown: 0, notReachable: 0 } }),
    ]);
    expect(sorted.map((c) => c.name)).toEqual(['a-reach', 'b-unknown', 'z-clean']);
  });
});

describe('<ScriptContextsTable>', () => {
  const render = (contexts: AnalysisContextRow[]) =>
    renderToStaticMarkup(createElement(MemoryRouter, null, createElement(ScriptContextsTable, { contexts, projectId: 'p1' })));

  it('renders one row per script with kind, entry, closure, counts and the server flag — and says it is separate from the app runtime', () => {
    const html = render([
      ctx({ name: 'build:css', entry: 'scripts/build-css.mjs', closure: { bounded: true, files: 2, packages: 1 }, counts: { reachable: 0, unknown: 3, notReachable: 1 } }),
      ctx({ name: 'serve', entry: 'scripts/serve.mjs', serverLike: 'scripts/serve.mjs listens on a port' }),
      ctx({ name: 'styles', kind: 'bin', command: 'postcss in.css', binPackage: 'postcss-cli', configNamed: ['postcss-nested'] }),
    ]);
    expect(html).toContain('Separate from the app runtime');
    expect(html).toContain('scripts/build-css.mjs');
    expect(html).toContain('2 files · bounded');
    expect(html).toContain('server?');
    expect(html).toContain('postcss-cli (bin)');
    expect(html).toContain('config: postcss-nested');
    expect(html).toContain('/projects/p1/vulnerabilities?scriptOnly=1');
    expect((html.match(/<tr/g) ?? []).length).toBe(4); // header + 3 scripts
    // Phase A: no context reaches, so the Reachable column is absent.
    expect(html).not.toContain('>Reachable<');
  });

  it('shows the Reachable column, linked to the evidence, once a context reaches (phase B)', () => {
    const html = render([ctx({ name: 'codegen', counts: { reachable: 2, unknown: 0, notReachable: 0 } })]);
    expect(html).toContain('>Reachable<');
    expect(html).toMatch(/<a[^>]*scriptOnly=1[^>]*>2<\/a>/);
  });

  it('renders nothing for an analysis without script contexts', () => {
    expect(render([])).toBe('');
  });
});
