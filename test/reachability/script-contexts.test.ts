import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  analyzeScriptContexts,
  attachScriptContexts,
  contextVerdict,
  detectScriptContexts,
  findingContexts,
  parseSegment,
  splitSegments,
} from '../../src/reachability/scripts/contexts.js';
import { loadSpecsFromPath } from '../../src/reachability/spec/loader.js';
import { formatScriptContexts } from '../../src/reachability/report.js';
import type { ReachabilityReport } from '../../src/reachability/index.js';

const FIXTURE = fs.realpathSync(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures/web-script-entry'));
const INSTALLED = new Set(['react', 'postcss', 'postcss-nested', 'fake-css-tool']);

/**
 * npm-script contexts, phase A (2026-12-04, item 4): every package.json script
 * is its own context, analysed with the static load closure from its entry —
 * separate from the app runtime and never silently `not-reachable`.
 */
describe('script segments', () => {
  it('splits on shell operators and respects quotes', () => {
    expect(splitSegments('npm run a && node b.js || echo "x && y"; c | d')).toEqual(['npm run a', 'node b.js', 'echo "x && y"', 'c', 'd']);
  });

  it('classifies node scripts, bins, npm run, no-ops and opaque commands', () => {
    expect(parseSegment('cross-env NODE_ENV=production node --import tsx scripts/a.ts --flag')).toEqual({ kind: 'file', runner: 'node', file: 'scripts/a.ts' });
    expect(parseSegment('tsx scripts/gen.ts')).toEqual({ kind: 'file', runner: 'tsx', file: 'scripts/gen.ts' });
    expect(parseSegment('npm run build:css')).toEqual({ kind: 'npm-run', script: 'build:css' });
    expect(parseSegment('yarn codegen')).toEqual({ kind: 'npm-run', script: 'codegen' });
    expect(parseSegment('npx webpack serve')).toEqual({ kind: 'bin', cmd: 'webpack' });
    expect(parseSegment('webpack serve --mode development')).toEqual({ kind: 'bin', cmd: 'webpack' });
    expect(parseSegment('rm -rf dist')).toEqual({ kind: 'none' });
    expect(parseSegment('node -e "console.log(1)"')).toEqual({ kind: 'opaque' });
    expect(parseSegment('./run.sh')).toEqual({ kind: 'opaque' });
  });
});

describe('detectScriptContexts on the fixture', () => {
  it('finds a node-script, a bin with its config-named plugin, follows npm run, skips start and no-ops, and warns on a server', async () => {
    const d = await detectScriptContexts(FIXTURE, { installed: INSTALLED });
    const byName = Object.fromEntries(d.contexts.map((c) => [c.name, c]));
    expect(Object.keys(byName).sort()).toEqual(['build:css', 'codegen', 'serve', 'styles']);
    expect(byName['build:css']).toMatchObject({ kind: 'node-script', via: ['build'] });
    expect(path.relative(FIXTURE, byName['build:css']!.entries[0]!)).toBe('scripts/build-css.mjs');
    expect(byName.styles).toMatchObject({ kind: 'bin', binPackage: 'fake-css-tool', configNamed: ['postcss-nested'] });
    expect(byName.serve!.serverLike).toBe('scripts/serve.mjs listens on a port');
    expect(d.warnings.join('\n')).toContain('Script "serve" looks like a server');
    expect(d.runtimeEntries).toEqual([]);
  });

  it('runtimeScripts turns a listed script into an app-runtime entry instead of a context', async () => {
    const d = await detectScriptContexts(FIXTURE, { installed: INSTALLED, runtimeScripts: ['serve', 'missing'] });
    expect(d.contexts.map((c) => c.name)).not.toContain('serve');
    expect(d.runtimeEntries.map((f) => path.relative(FIXTURE, f))).toEqual(['scripts/serve.mjs']);
    expect(d.warnings.join('\n')).toContain('"missing", which package.json does not define');
  });
});

describe('per-context verdicts (no call graph)', async () => {
  const specs = await loadSpecsFromPath(path.join(FIXTURE, 'spec.yaml'));
  const postcss = specs.find((s) => s.package === 'postcss')!;
  const nested = specs.find((s) => s.package === 'postcss-nested')!;
  const a = await analyzeScriptContexts(FIXTURE, specs, { installed: INSTALLED });
  const verdict = (name: string, spec = postcss) => contextVerdict(a.contexts.find((c) => c.ctx.name === name)!, spec, a.projectRoot);

  it('the script that loads and calls the package reads UNKNOWN, naming the script and its file', () => {
    const v = verdict('build:css');
    expect(v).toMatchObject({ context: 'script:build:css', verdict: 'unknown', unknownReason: { cause: 'loaded-no-match' } });
    expect(v.reason).toContain('`npm run build:css` loads "postcss" (from scripts/build-css.mjs)');
    expect(v.reason).toContain('the binding of "postcss" is called (scripts/build-css.mjs)');
  });

  it('a script whose bounded closure omits the package reads NOT-REACHABLE in that context', () => {
    expect(verdict('codegen')).toMatchObject({ verdict: 'not-reachable', provedBy: 'static-load' });
  });

  it('a package named in the tool config counts as loaded in that bin context', () => {
    const v = verdict('styles', nested);
    expect(v.verdict).toBe('unknown');
    expect(v.reason).toContain('whose config names "postcss-nested" by string');
  });

  it('findingContexts attaches every context when one of them does not prove absence', () => {
    const fc = findingContexts(a, postcss)!;
    expect(fc.map((c) => `${c.context}=${c.verdict}`).sort()).toEqual([
      'script:build:css=unknown',
      'script:codegen=not-reachable',
      'script:serve=not-reachable',
      'script:styles=unknown',
    ]);
  });

  it('attach: never touches the app verdict, skips runtime-exposed findings, checks a spec-less advisory at package level', () => {
    const report = {
      findings: [
        { package: 'postcss', advisoryId: 'GHSA-fixt-postcss-0001', verdict: 'not-reachable' },
        { package: 'postcss', advisoryId: 'GHSA-no-spec-0001', verdict: 'not-reachable' },
        { package: 'react', advisoryId: 'GHSA-react-0001', verdict: 'reachable' },
      ] as { package: string; advisoryId: string; verdict: string; contexts?: unknown[] }[],
    } as Parameters<typeof attachScriptContexts>[0];
    const exposure = attachScriptContexts(report, a, specs);
    expect(report.findings.map((f) => f.verdict)).toEqual(['not-reachable', 'not-reachable', 'reachable']);
    expect(report.findings[0]!.contexts?.length).toBe(4);
    expect(report.findings[1]!.contexts?.find((c) => c.context === 'script:build:css')?.verdict).toBe('unknown');
    expect(report.findings[2]!.contexts).toBeUndefined();
    expect(report.contexts?.map((c) => c.name).sort()).toEqual(['build:css', 'codegen', 'serve', 'styles']);
    expect(exposure.map((e) => e.advisoryId)).toEqual(['GHSA-fixt-postcss-0001', 'GHSA-no-spec-0001']);
    const text = formatScriptContexts({ ...report, scriptExposure: exposure } as unknown as ReachabilityReport).join('\n');
    expect(text).toContain('separate from the app runtime');
    expect(text).toContain('looks like a server (scripts/serve.mjs listens on a port)');
    expect(text).toContain('unknown in build:css, styles');
  });
});
