import { promises as fs } from 'node:fs';
import path from 'node:path';
import { logger } from '../util/logger.js';

/**
 * The app platform Marabou analyzes. It selects only the two platform-specific
 * seams — entry-point detection (`entrypoints/detect.ts`) and the taint source
 * taxonomy (`taint/sources.ts`); the rest of the pipeline (inventory, Jelly call
 * graph, reachability BFS, verdicts, load-closure, specs) is platform-agnostic.
 */
export type Platform = 'react-native' | 'web';

/** Dependencies that signal a browser/web OR Node server app (no React Native). */
const WEB_SIGNALS = [
  'react-dom',
  'next',
  '@remix-run/react',
  '@remix-run/node',
  '@sveltejs/kit',
  'svelte',
  'nuxt',
  'nuxt3',
  '@nuxt/kit',
  'vue',
  '@angular/core',
  // Node HTTP server frameworks — a standalone backend is analyzed as `web` so
  // the server request taxonomy (req/ctx/request reads) applies.
  'express',
  'koa',
  '@koa/router',
  'koa-router',
  'fastify',
  '@hapi/hapi',
  'hapi',
  // WebSocket servers process untrusted messages server-side.
  'ws',
];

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

/**
 * Auto-detect the platform from the project's dependencies.
 *
 * React Native takes PRECEDENCE: react-native-web apps declare both `react-native`
 * and `react-dom`, and RN sources are the safe default there. Web is chosen only
 * on an explicit web-framework dependency with NO react-native. When nothing is
 * conclusive we fall back to `react-native` — the tool's historical default — so
 * existing RN analyses (and the hermetic fixtures) are never reclassified.
 */
export async function detectPlatform(projectPath: string): Promise<Platform> {
  const deps = await readDeps(projectPath);
  if (deps['react-native'] || deps['expo']) return 'react-native';
  if (WEB_SIGNALS.some((d) => deps[d])) return 'web';
  return 'react-native';
}

/** Resolve the platform: an explicit override wins, otherwise auto-detect. */
export async function resolvePlatform(
  projectPath: string,
  override?: Platform,
): Promise<Platform> {
  if (override) {
    logger.debug(`Platform: ${override} (explicit).`);
    return override;
  }
  const detected = await detectPlatform(projectPath);
  logger.debug(`Platform: ${detected} (auto-detected).`);
  return detected;
}
