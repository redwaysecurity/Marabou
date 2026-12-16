import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { fromReportPath, isWorkspacePath, reportPathsInText, toReportPath, workspaceRootOf } from '../../src/util/report-paths.js';
import { resolveWithin } from '../../src/server/source-access.js';
import { mergeReachabilityReports } from '../../src/reachability/per-package/merge.js';

const fixtures = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures');
const wsRoot = path.join(fixtures, 'web-workspace-member');
const member = path.join(wsRoot, 'packages/web');
const plain = path.join(fixtures, 'web-storage-source');

describe('report paths: never absolute', () => {
  it('a project file is project-relative; a sibling member and a hoisted dependency are workspace-relative and marked', () => {
    expect(toReportPath(path.join(member, 'src/main.js'), member)).toBe('src/main.js');
    expect(toReportPath(path.join(wsRoot, 'packages/render-lib/index.js'), member)).toBe('workspace:packages/render-lib/index.js');
    expect(toReportPath(path.join(wsRoot, 'node_modules/lodash/index.js'), member)).toBe('workspace:node_modules/lodash/index.js');
    expect(isWorkspacePath('workspace:packages/render-lib/index.js')).toBe(true);
    expect(isWorkspacePath('packages/render-lib/index.js')).toBe(false);
  });

  it('a project that is not a workspace member never gets the mark, and a file outside it stays relative', () => {
    expect(workspaceRootOf(plain)).toBe(plain);
    expect(toReportPath(path.join(plain, 'src/stored.js'), plain)).toBe('src/stored.js');
    const outside = toReportPath(path.join(fixtures, 'web-framework-gate/index.tsx'), plain);
    expect(outside).toBe('../web-framework-gate/index.tsx');
    expect(path.isAbsolute(outside)).toBe(false);
  });

  it('round-trips, and accepts an already-relative or (older reports) absolute path', () => {
    for (const abs of [path.join(member, 'src/main.js'), path.join(wsRoot, 'packages/render-lib/index.js')])
      expect(fromReportPath(toReportPath(abs, member), member)).toBe(abs);
    expect(toReportPath('src/main.js', member)).toBe('src/main.js');
    expect(fromReportPath('/abs/x.js', member)).toBe('/abs/x.js');
  });

  it('the source viewer resolves a workspace path inside the workspace root and refuses to leave it', () => {
    expect(resolveWithin(member, 'workspace:packages/render-lib/index.js')).toBe(path.join(wsRoot, 'packages/render-lib/index.js'));
    expect(() => resolveWithin(member, 'workspace:../web-framework-gate/index.tsx')).toThrow(/escapes/);
    expect(() => resolveWithin(member, '../render-lib/index.js')).toThrow(/escapes/);
  });

  it('a merged report writes its entry points relative', () => {
    const merged = mergeReachabilityReports([], { project: member, entryPoints: [path.join(member, 'src/main.js')], includedPackages: [] });
    expect(merged.entryPoints).toEqual(['src/main.js']);
  });
});

describe('report paths inside quoted text (a worker-failure reason)', () => {
  it('rewrites every absolute path, keeping the :line:col a tool appends', () => {
    const text = `Warning: Call to 'Int16Array' at ${path.join(wsRoot, 'packages/render-lib/index.js')}:602:32 and ${path.join(member, 'src/main.js')}:3:1.`;
    expect(reportPathsInText(text, member)).toBe("Warning: Call to 'Int16Array' at workspace:packages/render-lib/index.js:602:32 and src/main.js:3:1.");
  });

  it('leaves URLs, relative paths, scoped package names and plain prose alone', () => {
    const text = 'see https://example.org/a/b, src/a/b.js, @cs-au-dk/jelly/lib/main.js, 3/4 done, and/or';
    expect(reportPathsInText(text, plain)).toBe(text);
  });

  it('a path outside the project is relative, and the project itself is "."', () => {
    const out = reportPathsInText(`in ${plain} (${path.join(fixtures, 'web-framework-gate/index.tsx')})`, plain);
    expect(out).toBe('in . (../web-framework-gate/index.tsx)');
  });
});
