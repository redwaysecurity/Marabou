import { loadBundlerAliases } from './bundler-aliases.js';
import { parseModule, traverse } from '../analysis/import-extract.js';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { MarabouError } from '../../core/index.js';
import { logger } from '../../util/logger.js';
import { canonicalPath } from '../../util/paths.js';
import type { Platform } from '../platform.js';
import {
  detectWebFramework,
  enumerateNextRoutes,
  enumerateRemixRoutes,
  enumerateSvelteKitRoutes,
  enumerateNuxtRoutes,
} from './web-routes.js';

/** Raised when no entry points can be determined. */
export class EntryPointError extends MarabouError {}

export interface EntryPointOptions {
  /**
   * Explicit entry files (paths relative to projectPath or absolute). When
   * provided, detection is skipped and these are used verbatim. This is the
   * configurable override required for non-standard setups.
   */
  entryPoints?: string[];
  /** Directories to skip while scanning (in addition to the defaults). */
  excludeDirs?: string[];
  /** Which entry-registration convention to look for. Default `react-native`. */
  platform?: Platform;
}

const DEFAULT_EXCLUDES = new Set([
  'node_modules',
  '.git',
  'ios',
  'android',
  'build',
  'dist',
  '.expo',
  '.next', // Next.js build output
  'out', // Next.js/CRA export output
  'vendor',
  '__tests__',
  'coverage',
]);

const SOURCE_EXT = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs']);

/**
 * Matches any React Native entry-point registration (whitespace-tolerant):
 *  - `AppRegistry.register*(` — registerComponent, registerRunnable, registerConfig,
 *    registerHeadlessTask, registerCancellableHeadlessTask (all AppRegistry
 *    `register*` APIs are entry-point registrations).
 *  - `registerRootComponent(` — the Expo entry point (from the `expo` package).
 * Each such file is a root of the module graph and must anchor the reachability BFS.
 */
const REGISTER_RE = /AppRegistry\s*\.\s*register\w*\s*\(|\bregisterRootComponent\s*\(/;

/**
 * Matches a React web app's mount call (whitespace-tolerant): `createRoot(` /
 * `hydrateRoot(` (react-dom/client) and `ReactDOM.render(` / `ReactDOM.hydrate(`
 * (legacy). The file performing the mount is the root of the client module graph.
 */
const WEB_ENTRY_RE =
  /\bcreateRoot\s*\(|\bhydrateRoot\s*\(|ReactDOM\s*\.\s*(?:render|hydrate)\s*\(/;
/** Vue SPA mount: `createApp(App).mount(...)` / `new Vue({...})`. */
const VUE_ENTRY_RE = /\bcreateApp\s*\(|new\s+Vue\s*\(/;
/** Svelte SPA mount: `mount(App, {...})` (v5) / `new App({ target })` (v4). */
const SVELTE_ENTRY_RE = /\bmount\s*\(|new\s+[A-Z]\w*\s*\(\s*\{/;

/**
 * The same mount, found through the BINDING of the module instead of its usual
 * spelling: `import { render } from 'react-dom'; render(…)`, a default import
 * under another name (`ReactDom.render`), a destructured `require`, Preact's
 * `render`; `AppRegistry` under an alias, destructured, or reached through the
 * namespace; Expo's `registerRootComponent` renamed. The regexes above know one
 * spelling each, and when ANOTHER file matched them (a widget, a headless task)
 * the app was rooted at that file alone — the real entry's packages could then
 * be proved "never loaded". Only files that name one of these modules are
 * parsed. Shadowing is not tracked: an extra root only adds reachable code.
 */
const MOUNT_MODULES: Record<'react' | 'react-native', { modules: Set<string>; calls: (name: string) => boolean; holders: Set<string>; mention: RegExp }> = {
  react: {
    modules: new Set(['react-dom', 'react-dom/client', 'react-dom/profiling', 'preact', 'preact/compat', 'preact/compat/client']),
    calls: (name) => name === 'render' || name === 'hydrate' || name === 'createRoot' || name === 'hydrateRoot',
    holders: new Set(),
    mention: /['"](?:react-dom|preact)(?:\/[\w/-]+)?['"]/,
  },
  'react-native': {
    modules: new Set(['react-native', 'expo']),
    calls: (name) => name === 'registerRootComponent',
    // An object of the module whose `register*` methods are the registrations.
    holders: new Set(['AppRegistry']),
    mention: /\bAppRegistry\b|\bregisterRootComponent\b/,
  },
};

function mountsThroughBinding(code: string, kind: 'react' | 'react-native'): boolean {
  const m = MOUNT_MODULES[kind];
  if (!m.mention.test(code)) return false;
  const ast = parseModule(code);
  if (ast === null) return false;
  const fns = new Set<string>(); // local names of mount functions
  const holders = new Set<string>(); // local names of AppRegistry
  const namespaces = new Set<string>(); // local names of the module itself
  const bindPattern = (id: any): void => {
    if (id?.type === 'Identifier') return void namespaces.add(id.name);
    if (id?.type !== 'ObjectPattern') return;
    for (const q of id.properties) {
      const key = q.type === 'ObjectProperty' && !q.computed ? (q.key?.name ?? q.key?.value) : undefined;
      const local = q.value?.type === 'Identifier' ? q.value.name : q.value?.type === 'AssignmentPattern' && q.value.left?.type === 'Identifier' ? q.value.left.name : undefined;
      if (typeof key !== 'string' || !local) continue;
      if (m.calls(key)) fns.add(local);
      else if (m.holders.has(key)) holders.add(local);
    }
  };
  let found = false;
  const prop = (n: any): string | undefined => (n.computed ? (n.property?.type === 'StringLiteral' ? n.property.value : undefined) : n.property?.name);
  /** `X` is a holder: a holder binding, or `NS.AppRegistry`. */
  const isHolder = (n: any): boolean =>
    (n?.type === 'Identifier' && holders.has(n.name)) ||
    (n?.type === 'MemberExpression' && n.object?.type === 'Identifier' && namespaces.has(n.object.name) && m.holders.has(prop(n) ?? ''));
  traverse(ast, {
    ImportDeclaration(p: any) {
      const n = p.node;
      if (!m.modules.has(n.source.value) || n.importKind === 'type' || n.importKind === 'typeof') return;
      for (const sp of n.specifiers) {
        if (sp.importKind === 'type' || sp.importKind === 'typeof') continue;
        if (sp.type !== 'ImportSpecifier') namespaces.add(sp.local.name);
        else {
          const imported = sp.imported?.name ?? sp.imported?.value;
          if (m.calls(imported)) fns.add(sp.local.name);
          else if (m.holders.has(imported)) holders.add(sp.local.name);
        }
      }
    },
    VariableDeclarator(p: any) {
      let init = p.node.init;
      if (init?.type === 'AwaitExpression') init = init.argument;
      // `const { registerComponent } = AppRegistry`: the registration, taken off its object.
      if (isHolder(init) && p.node.id?.type === 'ObjectPattern') {
        for (const q of p.node.id.properties) {
          const key = q.type === 'ObjectProperty' && !q.computed ? (q.key?.name ?? q.key?.value) : undefined;
          if (typeof key === 'string' && key.startsWith('register')) found = true;
          else if (q.type !== 'ObjectProperty') found = true; // a rest element: any method
        }
        return;
      }
      const load = init?.type === 'CallExpression' && ((init.callee?.type === 'Identifier' && init.callee.name === 'require') || init.callee?.type === 'Import');
      if (load && init.arguments[0]?.type === 'StringLiteral' && m.modules.has(init.arguments[0].value)) bindPattern(p.node.id);
    },
  });
  if (fns.size === 0 && holders.size === 0 && namespaces.size === 0) return found;
  const call = (p: any): void => {
    const c = p.node.callee;
    if (c?.type === 'Identifier') {
      if (fns.has(c.name)) found = true;
      return;
    }
    if (c?.type !== 'MemberExpression' && c?.type !== 'OptionalMemberExpression') return;
    const name = prop(c);
    if (name === undefined) return;
    if (c.object?.type === 'Identifier' && namespaces.has(c.object.name) && m.calls(name)) found = true;
    else if (isHolder(c.object) && name.startsWith('register')) found = true;
  };
  traverse(ast, { CallExpression: call, OptionalCallExpression: call });
  return found;
}

/** Per-platform detection config: the entry marker + conventional fallbacks. */
const PLATFORM_ENTRY: Record<Platform, { re: RegExp; fallbacks: string[]; hint: string }> = {
  'react-native': {
    re: REGISTER_RE,
    fallbacks: ['index.js', 'index.tsx', 'index.ts', 'App.js', 'App.tsx'],
    hint:
      'Pass --entry <file> (the file registering the app — e.g. index.js calling ' +
      'AppRegistry.registerComponent / registerHeadlessTask, or Expo registerRootComponent).',
  },
  web: {
    re: WEB_ENTRY_RE,
    fallbacks: [
      'src/main.tsx', 'src/main.jsx', 'src/index.tsx', 'src/index.jsx',
      'src/main.ts', 'src/index.ts', 'main.tsx', 'index.tsx', 'src/App.tsx',
    ],
    hint:
      'Pass --entry <file> (the file mounting the app — e.g. src/main.tsx calling ' +
      'createRoot(...).render(<App/>) or ReactDOM.render(...)).',
  },
};

/**
 * Determine the analysis entry points for a React Native app.
 *
 * Unlike a server (HTTP handlers), an RN app is rooted at the file(s) that
 * register a runnable — a root component (`AppRegistry.registerComponent` /
 * Expo `registerRootComponent`), a background task
 * (`AppRegistry.registerHeadlessTask`), or another `AppRegistry.register*`. We
 * default to detecting all such files, and allow a full override via
 * `entryPoints`.
 *
 * Returns ABSOLUTE file paths. Throws EntryPointError when nothing is found and
 * no override was given — we never silently proceed with an empty root (that
 * would make everything look not-reachable, a false negative).
 */
export async function detectEntryPoints(
  projectPath: string,
  options: EntryPointOptions = {},
): Promise<string[]> {
  // Canonical (symlink-free), so the entries agree with every path the module
  // resolver will later hand back (`util/paths.ts`).
  projectPath = await canonicalPath(projectPath);
  if (options.entryPoints && options.entryPoints.length > 0) {
    const resolved = await Promise.all(
      options.entryPoints.map(async (p) => {
        const abs = path.isAbsolute(p) ? p : path.resolve(projectPath, p);
        try {
          await fs.access(abs);
        } catch {
          throw new EntryPointError(
            `Configured entry point does not exist: ${p}`,
            'Fix the --entry path(s) or remove them to use auto-detection.',
          );
        }
        return canonicalPath(abs);
      }),
    );
    logger.debug(`Using ${resolved.length} configured entry point(s).`);
    return resolved;
  }

  const platform: Platform = options.platform ?? 'react-native';
  let { re, fallbacks, hint } = PLATFORM_ENTRY[platform];

  // Web meta-frameworks use file-system routing: every page/route/api file is an
  // entry. Enumerate them by convention rather than scanning for a mount call.
  if (platform === 'web') {
    const framework = await detectWebFramework(projectPath);
    const enumerator: Record<string, (p: string) => Promise<string[]>> = {
      next: enumerateNextRoutes,
      remix: enumerateRemixRoutes,
      sveltekit: enumerateSvelteKitRoutes,
      nuxt: enumerateNuxtRoutes,
    };
    const enumerate = enumerator[framework];
    if (enumerate) {
      const routes = await enumerate(projectPath);
      if (routes.length > 0) {
        logger.debug(`Detected ${routes.length} ${framework} route entr(y/ies).`);
        return routes;
      }
    }
    // Plain SPA: choose the mount-call marker by framework (falls back to React).
    if (framework === 'vue') re = VUE_ENTRY_RE;
    else if (framework === 'svelte') re = SVELTE_ENTRY_RE;
  }

  const excludes = new Set([...DEFAULT_EXCLUDES, ...(options.excludeDirs ?? [])]);
  // The binding reader knows React's and React Native's modules; Vue and Svelte keep their own markers.
  const binding = re === WEB_ENTRY_RE ? 'react' : re === REGISTER_RE ? 'react-native' : undefined;
  const found: string[] = [];
  await walk(projectPath, excludes, async (file) => {
    if (!SOURCE_EXT.has(path.extname(file))) return;
    const content = await fs.readFile(file, 'utf8').catch(() => '');
    if (re.test(content) || (binding && mountsThroughBinding(content, binding))) found.push(file);
  });

  // A web build can produce several bundles, and only one of them need mount the
  // app (`entry: { app, swagger }`): every entry the bundler config declares is a
  // root too. Read from the config's text, never executed.
  if (platform === 'web') {
    const declared = (await loadBundlerAliases(projectPath).catch(() => undefined))?.entries ?? [];
    const extra = declared.filter((f) => !found.includes(f));
    if (extra.length > 0) {
      logger.debug(`Adding ${extra.length} entr(y/ies) the bundler config declares: ${extra.map((f) => path.relative(projectPath, f)).join(', ')}.`);
      found.push(...extra);
    }
  }
  if (found.length > 0) {
    logger.debug(`Detected ${found.length} ${platform} entry point(s).`);
    return found.sort();
  }

  // Fallback: a conventional root file for the platform.
  for (const candidate of fallbacks) {
    const abs = path.join(projectPath, candidate);
    // Case-EXACT: on a case-insensitive filesystem (macOS, Windows) `fs.access`
    // answers yes for `App.js` when the file on disk is `app.js`, and the bundler
    // would not load it under that name — a fallback must name the file as it is.
    if (!(await existsExact(abs))) continue;
    logger.warn(`No entry registration found; falling back to ${candidate} as entry point.`);
    return [abs];
  }

  // Last resort: the app's OWN declared entry — the package.json `main` field OR
  // the file its `start` script runs (`node app.js`). Covers a plain backend
  // (Express/Koa/Fastify server file, no mount call) and a non-standard SPA whose
  // entry isn't in a conventional location. Over-approximating the entry set only
  // ADDS roots (sound). Skipped when it resolves into node_modules (e.g. Expo's
  // `AppEntry.js`) — not app code.
  const declared = await resolveDeclaredEntry(projectPath);
  if (declared) {
    logger.warn(
      `No entry registration found; falling back to the declared entry (${path.relative(projectPath, declared.file)}, from package.json "${declared.source}").`,
    );
    return [declared.file];
  }

  throw new EntryPointError(`Could not determine an entry point for ${projectPath}.`, hint);
}

/** Does `abs` exist under EXACTLY this name (byte-equal basename in its directory)? */
async function existsExact(abs: string): Promise<boolean> {
  try {
    const names = await fs.readdir(path.dirname(abs));
    return names.includes(path.basename(abs));
  } catch {
    return false;
  }
}

/** Extract the script file a `start`-style command runs: the argument to a JS
 *  runner (`node app.js`, `NODE_OPTIONS=… node app.js`, `ts-node src/index.ts`,
 *  `nodemon server.js`), else the first token that looks like a script file. */
function entryFromStartScript(cmd: string): string | undefined {
  const tokens = cmd.split(/\s+/).filter(Boolean);
  const runners = new Set(['node', 'ts-node', 'tsx', 'nodemon', 'babel-node', 'node-dev', 'ts-node-dev']);
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i]!.includes('=')) continue; // leading env assignment
    if (runners.has(tokens[i]!.split('/').pop()!)) {
      for (let j = i + 1; j < tokens.length; j++) {
        if (!tokens[j]!.startsWith('-')) return tokens[j]; // first non-flag arg = entry
      }
    }
  }
  return tokens.find((t) => !t.startsWith('-') && /\.(mjs|cjs|jsx?|tsx?)$/.test(t));
}

/** Resolve the project's DECLARED entry — the `package.json` `main` field or the
 *  file its `start` script runs — to an existing app source file (with
 *  extension/`/index` resolution). Undefined if none resolves / it's in node_modules. */
async function resolveDeclaredEntry(
  projectPath: string,
): Promise<{ file: string; source: 'main' | 'start script' } | undefined> {
  let pj: { main?: unknown; scripts?: Record<string, unknown> };
  try {
    pj = JSON.parse(await fs.readFile(path.join(projectPath, 'package.json'), 'utf8'));
  } catch {
    return undefined;
  }
  // `main` first (the conventional declared entry), then the `start` script's file.
  const specs: { spec: string; source: 'main' | 'start script' }[] = [];
  if (typeof pj.main === 'string' && pj.main.trim()) specs.push({ spec: pj.main.trim(), source: 'main' });
  const start = pj.scripts?.start;
  if (typeof start === 'string') {
    const f = entryFromStartScript(start);
    if (f) specs.push({ spec: f, source: 'start script' });
  }

  const exts = ['', '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'];
  for (const { spec, source } of specs) {
    const base = path.resolve(projectPath, spec);
    const candidates = [
      ...exts.map((e) => base + e),
      ...['index.ts', 'index.tsx', 'index.js', 'index.jsx'].map((i) => path.join(base, i)),
    ];
    for (const c of candidates) {
      if (c.includes(`${path.sep}node_modules${path.sep}`)) continue;
      try {
        if ((await fs.stat(c)).isFile()) return { file: c, source };
      } catch {
        /* try next */
      }
    }
  }
  return undefined;
}

/** Recursive directory walk, skipping excluded dirs, invoking `onFile` per file. */
async function walk(
  dir: string,
  excludes: Set<string>,
  onFile: (file: string) => Promise<void>,
): Promise<void> {
  let entries: import('node:fs').Dirent[];
  try {
    entries = await fs.readdir(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (entry.isDirectory()) {
      if (excludes.has(entry.name) || entry.name.startsWith('.')) continue;
      await walk(path.join(dir, entry.name), excludes, onFile);
    } else if (entry.isFile()) {
      await onFile(path.join(dir, entry.name));
    }
  }
}
