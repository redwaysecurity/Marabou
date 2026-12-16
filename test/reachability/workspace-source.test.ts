import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { computeLoadClosure } from '../../src/reachability/analysis/load-closure.js';
import { resolveAppModuleClosure } from '../../src/reachability/entrypoints/resolve.js';
import {
  findWorkspaceRoot,
  isWorkspacePackageDir,
  findWorkspaceSourceFiles,
} from '../../src/reachability/entrypoints/workspace-source.js';

async function write(file: string, content: string): Promise<void> {
  await fs.mkdir(path.dirname(file), { recursive: true });
  await fs.writeFile(file, content, 'utf8');
}

/**
 * Scaffold a monorepo:
 *
 *   repo/
 *     package.json                 (workspaces)
 *     apps/web/                    ← the analysed project
 *       node_modules/@acme/*       ← symlinks to ../../packages/*
 *     packages/built/dist/index.js       — built
 *     packages/unbuilt/src/index.ts      — declared dist/index.js, never built
 *     packages/tsxonly/src/index.tsx     — same, .tsx
 *     packages/gone/                     — declares dist/index.js, has NO sources
 *     node_modules/thirdparty/           — a real dependency, also missing its entry
 */
async function scaffold(root: string): Promise<string> {
  const app = path.join(root, 'apps', 'web');
  await write(path.join(root, 'package.json'), JSON.stringify({ name: 'repo', workspaces: ['apps/*', 'packages/*'] }));
  await write(path.join(app, 'package.json'), JSON.stringify({ name: 'web' }));

  const wsPkg = async (name: string, files: Record<string, string>): Promise<void> => {
    const dir = path.join(root, 'packages', name);
    await write(
      path.join(dir, 'package.json'),
      JSON.stringify({ name: `@acme/${name}`, version: '1.0.0', main: 'dist/index.js' }),
    );
    for (const [rel, content] of Object.entries(files)) await write(path.join(dir, rel), content);
    // How a package manager links a workspace member: a symlink into node_modules.
    const link = path.join(app, 'node_modules', '@acme', name);
    await fs.mkdir(path.dirname(link), { recursive: true });
    await fs.symlink(dir, link, 'dir');
  };

  await wsPkg('built', { 'dist/index.js': "export const b = 1;\nimport 'left-pad';\n" });
  await wsPkg('unbuilt', { 'src/index.ts': "export const u: number = 1;\nimport 'lodash';\n" });
  await wsPkg('tsxonly', { 'src/index.tsx': 'export const T = () => null;\n' });
  await wsPkg('gone', {}); // installed, declares an entry, has nothing at all

  // A genuine third-party dependency, ALSO missing its declared entry. The fallback
  // must not touch it: a broken published package is not an unbuilt workspace.
  const tp = path.join(app, 'node_modules', 'thirdparty');
  await write(path.join(tp, 'package.json'), JSON.stringify({ name: 'thirdparty', version: '2.0.0', main: 'dist/index.js' }));
  await write(path.join(tp, 'src', 'index.js'), "export const secret = 1;\nimport 'evil';\n");
  // `left-pad`/`evil` are imported from files under apps/web's tree; `lodash` is
  // imported from a WORKSPACE member, whose deps a package manager hoists to the
  // repo root — which is exactly the resolution range the fallback has to honour.
  for (const [dep, at] of [['left-pad', app], ['evil', app], ['lodash', root]] as const) {
    const d = path.join(at, 'node_modules', dep);
    await write(path.join(d, 'package.json'), JSON.stringify({ name: dep, version: '1.0.0', main: 'index.js' }));
    await write(path.join(d, 'index.js'), 'module.exports = {};\n');
  }
  return app;
}

describe('unbuilt workspace packages — source fallback', () => {
  let root: string;
  let app: string;

  beforeAll(async () => {
    root = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-ws-'));
    app = await scaffold(root);
  });
  afterAll(async () => {
    if (root) await fs.rm(root, { recursive: true, force: true }).catch(() => {});
  });

  it('finds the monorepo root that governs the analysed sub-package', async () => {
    expect(await findWorkspaceRoot(app)).toBe(await fs.realpath(root));
  });

  it('Case 1 — a BUILT workspace package still resolves through its manifest', async () => {
    const entry = path.join(app, 'index.js');
    await write(entry, "import '@acme/built';\n");
    const closure = await computeLoadClosure([entry], app);
    expect(closure.loadedPackages.has('@acme/built')).toBe(true);
    // The proof of "through its manifest": `dist/index.js` was walked, so the
    // dependency IT imports is in the closure. A source fallback would have walked
    // src/ instead and never seen it.
    expect(closure.loadedPackages.has('left-pad')).toBe(true);
    expect(closure.bounded).toBe(true);
    expect(closure.unresolvedPackages).toEqual([]);
  });

  it('Case 2 — an UNBUILT workspace package resolves to its src/ sources', async () => {
    const entry = path.join(app, 'index.js');
    await write(entry, "import '@acme/unbuilt';\n");
    const closure = await computeLoadClosure([entry], app);
    expect(closure.loadedPackages.has('@acme/unbuilt')).toBe(true);
    // The source was really WALKED, not merely counted: its own import is present.
    expect(closure.loadedPackages.has('lodash')).toBe(true);
    // The point of the whole exercise: one unbuilt package no longer unbinds the
    // closure, which is the precondition for every `not-reachable` in the run.
    expect(closure.bounded).toBe(true);
    expect(closure.unresolved).toEqual([]);
  });

  it('Case 3 — a workspace package whose source is .tsx resolves', async () => {
    const entry = path.join(app, 'index.js');
    await write(entry, "import '@acme/tsxonly';\n");
    const closure = await computeLoadClosure([entry], app);
    expect(closure.loadedPackages.has('@acme/tsxonly')).toBe(true);
    expect(closure.bounded).toBe(true);
  });

  it('Case 4 — a workspace package with NO sources stays unresolved', async () => {
    // Nothing is invented. There is no file to load, so the closure must stay
    // unbounded and say which package is missing what.
    const entry = path.join(app, 'index.js');
    await write(entry, "import '@acme/gone';\n");
    const closure = await computeLoadClosure([entry], app);
    expect(closure.bounded).toBe(false);
    expect(closure.unresolvedPackages.map((u) => u.pkg)).toContain('@acme/gone');
  });

  it('Case 5 — a third-party package is NEVER source-resolved, even with sources present', async () => {
    // `thirdparty` has exactly the shape of an unbuilt workspace (declared
    // dist/index.js, real src/index.js) — but it lives inside node_modules for
    // real. Resolving it would fabricate a load edge the tree does not support,
    // and would drag its imports (`evil`) into the closure.
    const entry = path.join(app, 'index.js');
    await write(entry, "import 'thirdparty';\n");
    const closure = await computeLoadClosure([entry], app);
    expect(closure.loadedPackages.has('evil')).toBe(false);
    expect(closure.bounded).toBe(false);
    expect(closure.unresolvedPackages.map((u) => u.pkg)).toContain('thirdparty');
  });

  it('never leaves the package directory, whatever the manifest points at', async () => {
    // A manifest entry may escape its own package (`../other/dist/index.js`). The
    // fallback derives candidates from it but must not follow it outward — that is
    // the difference between a bounded mapping and a filesystem search.
    const dir = path.join(root, 'packages', 'unbuilt');
    const hits = await findWorkspaceSourceFiles(dir, '', ['../../apps/web/index.js']);
    for (const h of hits) expect(h.startsWith(await fs.realpath(dir))).toBe(true);
  });

  it('classifies workspace membership on the REAL path, not the symlink', async () => {
    const linked = path.join(app, 'node_modules', '@acme', 'unbuilt');
    expect(await isWorkspacePackageDir(linked, root)).toBe(true);
    expect(await isWorkspacePackageDir(path.join(app, 'node_modules', 'thirdparty'), root)).toBe(false);
  });

  it('lets --app-packages descend into an unbuilt workspace package', async () => {
    // The micro-frontend case: without the fallback the descent yields nothing and
    // the app looks source-less, so every taint source and sink stays invisible.
    const entry = path.join(app, 'main.js');
    await write(entry, "import '@acme/unbuilt';\n");
    const files = await resolveAppModuleClosure([entry], app, ['@acme/*']);
    expect(files.some((f) => f.endsWith(path.join('unbuilt', 'src', 'index.ts')))).toBe(true);
  });

  it('does not descend into a third-party package with --app-packages either', async () => {
    const entry = path.join(app, 'main.js');
    await write(entry, "import 'thirdparty';\n");
    const files = await resolveAppModuleClosure([entry], app, ['thirdparty']);
    expect(files.some((f) => f.includes(`${path.sep}thirdparty${path.sep}src`))).toBe(false);
  });
});

describe('unbuilt workspace packages: a deep import of the build output', () => {
  it('maps `pkg/dist/esm/<path>` onto `src/<path>`, even beside a stale .d.ts', async () => {
    const dir = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-ws-deep-')));
    await write(path.join(dir, 'src', 'schema', 'v2', 'types.gen.ts'), 'export const x = 1;\n');
    await write(path.join(dir, 'src', 'schema', 'v0', 'index.ts'), 'export const y = 1;\n');
    await write(path.join(dir, 'dist', 'esm', 'schema', 'v2', 'types.gen.d.ts'), 'export declare const x: number;\n');
    expect(await findWorkspaceSourceFiles(dir, 'dist/esm/schema/v2/types.gen')).toEqual([
      path.join(dir, 'src', 'schema', 'v2', 'types.gen.ts'),
    ]);
    // A directory import resolves to its index.
    expect(await findWorkspaceSourceFiles(dir, 'dist/esm/schema/v0')).toEqual([
      path.join(dir, 'src', 'schema', 'v0', 'index.ts'),
    ]);
    // A nested declared entry: `dist/esm/index.mjs` is `src/index`.
    await write(path.join(dir, 'src', 'index.ts'), 'export {};\n');
    expect(await findWorkspaceSourceFiles(dir, '', ['dist/esm/index.mjs'])).toEqual([path.join(dir, 'src', 'index.ts')]);
  });
});
