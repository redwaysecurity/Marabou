import { promises as fs } from 'node:fs';
import path from 'node:path';
import { findNextRootFiles } from './next-root-files.js';

/**
 * Web meta-framework route discovery. Unlike a single-page app (one `createRoot`
 * mount), Next.js and Remix use FILE-SYSTEM routing: every page/route/api file is
 * an entry point (a root of the reachability graph). Marabou enumerates them so
 * the BFS roots at each; the server-vs-client distinction is carried by the taint
 * source taxonomy (`web-server:*` vs `web-client:*`), not by the entry list.
 */
export type WebFramework = 'spa' | 'next' | 'remix' | 'sveltekit' | 'nuxt' | 'vue' | 'svelte';

const SOURCE_EXT = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs']);

async function exists(p: string): Promise<boolean> {
  try {
    await fs.access(p);
    return true;
  } catch {
    return false;
  }
}

async function isDir(p: string): Promise<boolean> {
  try {
    return (await fs.stat(p)).isDirectory();
  } catch {
    return false;
  }
}

async function readDeps(projectPath: string): Promise<Record<string, string>> {
  try {
    const raw = await fs.readFile(path.join(projectPath, 'package.json'), 'utf8');
    const pkg = JSON.parse(raw) as {
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
    };
    return { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
  } catch {
    return {};
  }
}

/** Recursively list source files under a dir (skipping node_modules/dot dirs). */
async function walkSourceFiles(dir: string): Promise<string[]> {
  const out: string[] = [];
  let entries;
  try {
    entries = await fs.readdir(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const e of entries) {
    if (e.name === 'node_modules' || e.name.startsWith('.')) continue;
    const full = path.join(dir, e.name);
    if (e.isDirectory()) out.push(...(await walkSourceFiles(full)));
    else if (SOURCE_EXT.has(path.extname(e.name))) out.push(full);
  }
  return out;
}

/**
 * Detect the web framework from dependencies + config files. `next` and `remix`
 * use file-system routing (many entries); `spa` is a single mount call.
 */
export async function detectWebFramework(projectPath: string): Promise<WebFramework> {
  const deps = await readDeps(projectPath);
  if (deps['next'] || (await someExists(projectPath, ['next.config.js', 'next.config.mjs', 'next.config.ts', 'next.config.cjs'])))
    return 'next';
  if (
    deps['@remix-run/react'] ||
    deps['@remix-run/node'] ||
    deps['@remix-run/server-runtime'] ||
    (await someExists(projectPath, ['remix.config.js', 'remix.config.mjs'])) ||
    // React Router v7 in FRAMEWORK mode — the direct successor of Remix, with the
    // same `app/` file-system routing, and what a migrating Remix project now
    // ships. Measured: a real app declared react-router@7 with ZERO @remix-run/*,
    // fell through to the SPA fallback, and resolved a 2-file closure instead of
    // the whole application.
    //
    // Gated on the framework-mode signals ONLY. Plain `react-router` /
    // `react-router-dom` is the routing LIBRARY used inside ordinary SPAs, and
    // treating that as file-system routing would root a Vite app at every file
    // under `app/` — a different app shape entirely.
    deps['@react-router/dev'] ||
    deps['@react-router/node'] ||
    deps['@react-router/serve'] ||
    (await someExists(projectPath, [
      'react-router.config.ts',
      'react-router.config.js',
      'react-router.config.mjs',
    ]))
  )
    return 'remix';
  // SvelteKit / Nuxt before plain svelte / vue (they file-system-route).
  if (deps['@sveltejs/kit'] || (await someExists(projectPath, ['svelte.config.js', 'svelte.config.mjs'])))
    return 'sveltekit';
  if (deps['nuxt'] || deps['nuxt3'] || (await someExists(projectPath, ['nuxt.config.ts', 'nuxt.config.js'])))
    return 'nuxt';
  if (deps['svelte']) return 'svelte';
  if (deps['vue']) return 'vue';
  return 'spa';
}

async function someExists(projectPath: string, names: string[]): Promise<boolean> {
  for (const n of names) if (await exists(path.join(projectPath, n))) return true;
  return false;
}

/**
 * Enumerate Next.js route/entry files: everything under `pages/` and `app/`
 * (both `pages`/`app` router conventions, with the `src/` variants), plus
 * `middleware` / `proxy` and `instrumentation` (`next-root-files.ts`). Includes `_app`/`_document` and API routes — over-approximating
 * the entry set only ADDS reachability roots, which is sound.
 */
export async function enumerateNextRoutes(projectPath: string): Promise<string[]> {
  const out = new Set<string>();
  for (const d of ['pages', 'app', 'src/pages', 'src/app']) {
    const dir = path.join(projectPath, d);
    if (await isDir(dir)) for (const f of await walkSourceFiles(dir)) out.add(f);
  }
  // Run by name, never imported: middleware / proxy and the instrumentation hooks.
  for (const f of await findNextRootFiles(projectPath)) out.add(f.file);
  return [...out].sort();
}

/**
 * Enumerate Remix route/entry files: everything under `app/` (routes/, root,
 * entry.client/server), which is where loaders/actions (server) and route
 * components (client) live. Over-approximating the entry set only ADDS roots.
 */
export async function enumerateRemixRoutes(projectPath: string): Promise<string[]> {
  const out = new Set<string>();
  for (const d of ['app', 'src/app']) {
    const dir = path.join(projectPath, d);
    if (await isDir(dir)) for (const f of await walkSourceFiles(dir)) out.add(f);
  }
  return [...out].sort();
}

/**
 * Enumerate SvelteKit route/entry files: the `.ts`/`.js` under `src/routes`
 * (`+server.ts`, `+page.server.ts`, `+page.ts`, `+layout.server.ts`) + server
 * hooks. NOTE `.svelte` component files are NOT included — Jelly cannot parse
 * Svelte SFCs, so client-side template/script coverage is a known gap; the
 * server-side (plain TS) is fully analyzed.
 */
export async function enumerateSvelteKitRoutes(projectPath: string): Promise<string[]> {
  const out = new Set<string>();
  for (const d of ['src/routes', 'src/lib/server']) {
    const dir = path.join(projectPath, d);
    if (await isDir(dir)) for (const f of await walkSourceFiles(dir)) out.add(f);
  }
  for (const hook of ['src/hooks.server.ts', 'src/hooks.server.js']) {
    const p = path.join(projectPath, hook);
    if (await exists(p)) out.add(p);
  }
  return [...out].sort();
}

/**
 * Enumerate Nuxt server route/entry files: everything under `server/` (API routes
 * `server/api/**`, `server/routes/**`, middleware). Vue SFC components are NOT
 * included (Jelly can't parse `.vue`) — the server side (plain TS) is analyzed.
 */
export async function enumerateNuxtRoutes(projectPath: string): Promise<string[]> {
  const out = new Set<string>();
  for (const d of ['server', 'src/server']) {
    const dir = path.join(projectPath, d);
    if (await isDir(dir)) for (const f of await walkSourceFiles(dir)) out.add(f);
  }
  return [...out].sort();
}
