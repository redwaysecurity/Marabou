import { promises as fs } from 'node:fs';
import path from 'node:path';

/**
 * The `react-server` export condition, and whether this app's build can select it.
 *
 * A package may publish a separate build under the `react-server` condition
 * (`react`, `react-dom`, `react-router`): the one a React Server Components
 * bundler resolves for the server graph. The LOAD CLOSURE unions every condition
 * and stays that way. This module only answers a narrower question for the call
 * graph's resolution map: should those builds be handed to Jelly as well? Where
 * nothing in the project can select the condition they are dead weight — each
 * doubled the analysis of its package (the 2026-12-14 cost reading).
 *
 * The answer is `false` only when every signal is absent; anything unread keeps
 * the builds. Leaving one out can cost a traced path, never a `not-reachable`:
 * that verdict never comes from the call graph.
 */

/** Packages whose presence means a server-components build may exist. */
const RSC_PACKAGES = new Set([
  'next', 'waku', 'gatsby', 'rwsdk', 'vinxi', '@lazarv/react-server', '@tanstack/react-start', '@tanstack/start',
  '@parcel/rsc', '@vitejs/plugin-rsc', '@expo/router-server', 'expo-router',
]);
const RSC_NAME_RE = /(^|[/-])rsc($|[/-])|react-server|^@redwoodjs\//;
const CONDITION = 'react-server';

export interface ReactServerCondition {
  /** True when the build may resolve the `react-server` condition. */
  possible: boolean;
  /** What says so — or, when not possible, nothing. */
  why?: string;
}

async function manifest(dir: string): Promise<Record<string, any> | undefined> {
  try {
    return JSON.parse(await fs.readFile(path.join(dir, 'package.json'), 'utf8')) as Record<string, any>;
  } catch {
    return undefined;
  }
}

export async function reactServerCondition(
  projectRoot: string,
  workspaceRoot: string,
  bundler: { complete: boolean; strings: string[] },
): Promise<ReactServerCondition> {
  const roots = workspaceRoot === projectRoot ? [projectRoot] : [projectRoot, workspaceRoot];
  let read = 0;
  for (const dir of roots) {
    const m = await manifest(dir);
    if (!m) continue;
    read++;
    for (const field of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
      for (const name of Object.keys((m[field] as object | undefined) ?? {})) {
        if (RSC_PACKAGES.has(name) || RSC_NAME_RE.test(name)) return { possible: true, why: `the project depends on ${name}` };
      }
    }
    for (const [name, cmd] of Object.entries((m.scripts as Record<string, unknown> | undefined) ?? {})) {
      if (typeof cmd === 'string' && cmd.includes(CONDITION)) return { possible: true, why: `the npm script "${name}" names the condition` };
    }
  }
  if (read === 0) return { possible: true, why: 'no package.json could be read' };
  if (!bundler.complete) return { possible: true, why: 'the bundler config could not be read whole' };
  if (bundler.strings.some((s) => s.includes(CONDITION))) return { possible: true, why: 'a bundler config names the condition' };
  return { possible: false };
}

/**
 * The targets of an `exports` entry that ONLY the `react-server` condition
 * selects: under a `react-server` key somewhere, and under no branch without one.
 */
export function reactServerOnlyTargets(entry: unknown): Set<string> {
  const under = new Set<string>();
  const outside = new Set<string>();
  const walk = (node: unknown, inCondition: boolean): void => {
    if (typeof node === 'string') (inCondition ? under : outside).add(node);
    else if (Array.isArray(node)) for (const v of node) walk(v, inCondition);
    else if (node && typeof node === 'object') {
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) walk(v, inCondition || k === CONDITION);
    }
  };
  walk(entry, false);
  for (const t of outside) under.delete(t);
  return under;
}
