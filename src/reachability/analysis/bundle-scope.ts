import { promises as fs } from 'node:fs';
import path from 'node:path';
import { tsconfigChain } from '../entrypoints/resolve.js';
import { detectWebFramework } from '../entrypoints/web-routes.js';
import { parseModule, traverse } from './import-extract.js';
import { PACKAGE_MANAGERS, commandWords, parseSegment, splitSegments } from '../scripts/command.js';
import type { Platform } from '../platform.js';

/**
 * Is this run's app code BROWSER-BUNDLE ONLY — code that executes nowhere but
 * inside a bundle a browser loads?
 *
 * Decided per RUN, never per file: in every meta-framework a "client" module is
 * also rendered on the server, so a per-file partition can be wrong in the
 * dangerous direction. The answer is `true` only on positive evidence and with
 * no sign of Node execution; any doubt answers `false`, which keeps the rules
 * written for code Node runs. It narrows what a load can reach, so a wrong
 * `true` could hide a load — a wrong `false` only costs precision.
 */
export interface BundleScope {
  browserOnly: boolean;
  /** The evidence (`true`) or the first condition that failed (`false`). */
  reason: string;
}

/** A dependency that means part of the project executes in Node at run time. */
const SERVER_DEPS = [
  'next', 'nuxt', 'nuxt3', '@nuxt/kit', '@sveltejs/kit', 'astro', 'gatsby',
  '@remix-run/node', '@remix-run/react', '@remix-run/server-runtime', '@remix-run/serve', '@remix-run/express',
  '@react-router/dev', '@react-router/node', '@react-router/serve',
  'express', 'koa', '@koa/router', 'koa-router', 'fastify', '@hapi/hapi', 'hapi', 'restify', 'polka', 'connect',
  '@nestjs/core', 'hono', '@hono/node-server', 'h3', 'nitropack', 'ws', 'socket.io', 'electron',
  '@angular/ssr', '@angular/platform-server', '@nguniversal/express-engine', 'vite-plugin-ssr', 'vike',
];

/** A bundler (or a toolchain that wraps one): without it nothing says the code is bundled at all. */
const BUNDLER_DEPS = [
  'webpack', 'vite', 'rollup', 'parcel', 'esbuild', '@rspack/core', '@rsbuild/core', 'react-scripts',
  '@craco/craco', 'react-app-rewired', '@vue/cli-service', '@angular-devkit/build-angular', '@angular/build', 'snowpack',
];
const BUNDLER_CONFIG_RE = /^(?:webpack|vite|rollup|rspack|rsbuild)\.config\.[cm]?[jt]s$|^\.parcelrc$|^angular\.json$/;

/** The app mounts itself into a DOM: positive evidence of a browser program. */
const BROWSER_MOUNT_RE =
  /\bcreateRoot\s*\(|\bhydrateRoot\s*\(|ReactDOM\s*\.\s*(?:render|hydrate)\s*\(|\bcreateApp\s*\(|new\s+Vue\s*\(|\bbootstrapApplication\s*\(|\bplatformBrowser(?:Dynamic)?\s*\(/;

/**
 * A module only Node provides. `node:`-prefixed specifiers are never written in
 * browser code; of the unprefixed names, the ones bundlers commonly polyfill
 * (`buffer`, `events`, `util`, `path`, `url`, `stream`, `crypto`, `assert`,
 * `querystring`, `process`, `zlib`, …) are left out, the rest decide.
 */
const NODE_ONLY =
  'fs|child_process|net|tls|http|https|http2|cluster|worker_threads|dgram|dns|os|readline|repl|vm|module|v8|inspector|perf_hooks|async_hooks|tty';
/**
 * A server renderer's NODE build. The plain entries (`react-dom/server`,
 * `vue/server-renderer`) are not a sign of Node: they ship browser builds and
 * client code calls them (`renderToString` for a tooltip, an HTML export).
 */
const SERVER_RENDER = 'react-dom/(?:server|static)\\.node|react-dom/server\\.bun|react-dom/server\\.edge';
/** Cheap pre-filter over the text; a hit is then read from the AST (`nodeImportIn`). */
const NODE_IMPORT_RE = new RegExp(
  `(?:\\bfrom\\s*|\\bimport\\s*\\(?\\s*|\\brequire\\s*\\(\\s*)['"\`](node:[^'"\`]+|(?:${NODE_ONLY})(?:/[^'"\`]*)?|${SERVER_RENDER})['"\`]`,
);
const NODE_SPEC_RE = new RegExp(`^(?:node:.+|(?:${NODE_ONLY})(?:/.*)?|${SERVER_RENDER})$`);

/**
 * TS nodes that hold a VALUE expression. Every other `TS*` ancestor means the
 * identifier under it is read as a type.
 */
const TS_VALUE_NODES = new Set([
  'TSAsExpression', 'TSSatisfiesExpression', 'TSNonNullExpression', 'TSTypeAssertion', 'TSInstantiationExpression',
  'TSExportAssignment', 'TSEnumDeclaration', 'TSEnumMember', 'TSModuleDeclaration', 'TSModuleBlock',
  'TSParameterProperty', 'TSImportEqualsDeclaration', 'TSExternalModuleReference', 'TSDeclareFunction', 'TSDeclareMethod',
]);

/**
 * The Node-only module this file REALLY imports — one that is still an import
 * after compilation — or `undefined`.
 *
 * Erased, so not counted: `import type` / `export type … from` (always), and in a
 * TypeScript file an import whose every binding is `type`-marked or referenced
 * only in type positions (`import { RequestOptions } from 'http'` used as an
 * annotation) — the compiler drops those, unless `keepsUnusedImports` says the
 * project's configuration keeps them. A side-effect import, a `require`, an
 * `import()` and a value re-export are always real. Unparsable → the text match
 * stands.
 */
export function nodeImportIn(code: string, file: string, keepsUnusedImports: boolean): string | undefined {
  const textual = NODE_IMPORT_RE.exec(code);
  if (!textual) return undefined;
  const ast = parseModule(code);
  if (ast === null) return textual[1];
  const typescript = /\.[cm]?tsx?$/.test(file);
  let real: string | undefined;
  /** Local binding → the Node module it comes from, for imports that survive only if a binding is used as a value. */
  const pending = new Map<string, string>();
  const isNode = (v: unknown): v is string => typeof v === 'string' && NODE_SPEC_RE.test(v);
  traverse(ast, {
    ImportDeclaration(p: any) {
      const n = p.node;
      if (!isNode(n.source.value) || n.importKind === 'type' || n.importKind === 'typeof') return;
      if (n.specifiers.length === 0 || !typescript || keepsUnusedImports) return void (real ??= n.source.value);
      for (const s of n.specifiers) if (s.importKind !== 'type' && s.importKind !== 'typeof') pending.set(s.local.name, n.source.value);
    },
    ExportNamedDeclaration(p: any) {
      if (p.node.source && isNode(p.node.source.value) && p.node.exportKind !== 'type') real ??= p.node.source.value;
    },
    ExportAllDeclaration(p: any) {
      if (isNode(p.node.source.value) && p.node.exportKind !== 'type') real ??= p.node.source.value;
    },
    TSImportEqualsDeclaration(p: any) {
      const ref = p.node.moduleReference;
      if (p.node.importKind !== 'type' && ref?.type === 'TSExternalModuleReference' && isNode(ref.expression?.value)) real ??= ref.expression.value;
    },
    CallExpression(p: any) {
      const n = p.node;
      const loader = n.callee?.type === 'Import' || (n.callee?.type === 'Identifier' && n.callee.name === 'require');
      const arg = n.arguments[0];
      const spec = arg?.type === 'StringLiteral' ? arg.value : arg?.type === 'TemplateLiteral' && arg.expressions.length === 0 ? arg.quasis[0]?.value.cooked : undefined;
      if (loader && isNode(spec)) real ??= spec;
    },
  });
  if (real || pending.size === 0) return real;
  const reference = (p: any): void => {
    const from = pending.get(p.node.name);
    if (from === undefined || real) return;
    const parent = p.parent?.type;
    if (parent === 'ImportSpecifier' || parent === 'ImportDefaultSpecifier' || parent === 'ImportNamespaceSpecifier') return;
    // A non-computed property or key spelled like the binding is not a reference to it.
    if ((parent === 'MemberExpression' || parent === 'OptionalMemberExpression') && p.parent.property === p.node && !p.parent.computed) return;
    if ((parent === 'ObjectProperty' || parent === 'ClassProperty' || parent === 'ObjectMethod' || parent === 'ClassMethod') && p.parent.key === p.node && !p.parent.computed && !p.parent.shorthand) return;
    for (let a = p.parentPath; a; a = a.parentPath) {
      const t: string = a.node.type;
      if (t.startsWith('TS') && !TS_VALUE_NODES.has(t)) return; // read as a type: erased with the import
    }
    real = from;
  };
  traverse(ast, { Identifier: reference, JSXIdentifier: reference });
  return real;
}

const BABEL_CONFIGS = ['babel.config.js', 'babel.config.cjs', 'babel.config.mjs', 'babel.config.json', 'babel.config.ts', '.babelrc', '.babelrc.js', '.babelrc.cjs', '.babelrc.json', '.swcrc', 'package.json'];
/** A compiler option that keeps an import whose bindings are only types. Read as text: a mention not set to `false` counts. */
const KEEP_IMPORTS_RE = /\b(?:verbatimModuleSyntax|preserveValueImports|onlyRemoveTypeImports)\b['"]?\s*:\s*(?!false\b)|\bimportsNotUsedAsValues\b['"]?\s*:\s*['"](?:preserve|error)['"]/;

/**
 * Does the configuration that compiles `file` KEEP imports used only as types?
 * tsconfig `verbatimModuleSyntax` / `preserveValueImports` /
 * `importsNotUsedAsValues: preserve|error` (the nearest `tsconfig.json` upward and
 * its `extends` chain), or Babel's `onlyRemoveTypeImports` / the same options in
 * an SWC or Babel config in any directory from the file up to the project. Any
 * mention that is not a literal `false` answers yes (a parent's `true` overridden
 * by a child's `false` still does: the safe side).
 */
function keepImportsReader(projectPath: string): (file: string) => Promise<boolean> {
  /** Per directory: a Babel/SWC config here keeps them; the tsconfig here (if any) keeps them. */
  const byDir = new Map<string, Promise<{ compiler: boolean; tsconfig: boolean | undefined }>>();
  const readDir = (dir: string) => {
    let known = byDir.get(dir);
    if (!known) {
      known = (async () => {
        let compiler = false;
        for (const name of BABEL_CONFIGS) {
          if (KEEP_IMPORTS_RE.test(await fs.readFile(path.join(dir, name), 'utf8').catch(() => ''))) compiler = true;
        }
        const chain = await tsconfigChain(path.join(dir, 'tsconfig.json'));
        const tsconfig = chain.length === 0 ? undefined : chain.some((link) => KEEP_IMPORTS_RE.test(JSON.stringify(link.config)));
        return { compiler, tsconfig };
      })();
      byDir.set(dir, known);
    }
    return known;
  };
  return async (file) => {
    let nearestTsconfigSeen = false;
    for (let dir = path.dirname(file), depth = 0; depth < 32; depth++) {
      const here = await readDir(dir);
      if (here.compiler) return true;
      // The NEAREST tsconfig is the one that compiles the file.
      if (!nearestTsconfigSeen && here.tsconfig !== undefined) {
        if (here.tsconfig) return true;
        nearestTsconfigSeen = true;
      }
      const parent = path.dirname(dir);
      if (dir === projectPath || parent === dir) break;
      // A file outside the project (a workspace sibling): stop at its own tsconfig.
      if (nearestTsconfigSeen && !dir.startsWith(projectPath + path.sep)) break;
      dir = parent;
    }
    return false;
  };
}

/**
 * Does a script of the project start something that is NOT clearly a browser
 * build? Each script is split into commands and each command is judged by its
 * HEAD (`scripts/command.ts`), never by a word somewhere in it:
 *
 *  - a file run in Node (`node server.js`, `tsx src/server.ts`) → Node runs code;
 *  - `npm run x` → script `x` is judged in its place;
 *  - a bundler, a static file server or a known development tool → a browser
 *    build, nothing Node-side;
 *  - a shell built-in that runs no JavaScript (`rm`, `cp`, `echo`) → nothing;
 *  - ANYTHING ELSE (a process manager, a watcher, `concurrently`, a shell
 *    script, `docker`, a command this reader does not know) → not clearly a
 *    browser build, so the browser-bundle rules stay off.
 *
 * Scripts whose NAME says they are tooling — the npm lifecycle hooks, `build`,
 * `test`, `lint`, … — are not judged: they run on a developer's machine or in
 * CI, not as the app. Every other name is judged, so an unusual name (`ssr`,
 * `api`, `backend`) errs towards "Node may run the code".
 */
const LIFECYCLE_SCRIPTS = new Set([
  'preinstall', 'install', 'postinstall', 'prepare', 'prepublish', 'prepublishOnly', 'prepack', 'postpack',
  'publish', 'postpublish', 'preversion', 'version', 'postversion', 'dependencies',
]);
const TOOLING_SCRIPT_RE =
  /^(?:build|test|tests|lint|format|fmt|typecheck|type-check|types|tsc|check|clean|storybook|build-storybook|e2e|cypress|playwright|coverage|analyze|analyse|stats|release|deploy|docs|codegen|generate|gen|eject|prettier|eslint|stylelint|husky|commit|changeset|i18n|extract|bundle|compile|dist)(?:$|[:_.-])/;
const isToolingScript = (name: string): boolean =>
  LIFECYCLE_SCRIPTS.has(name) || TOOLING_SCRIPT_RE.test(name) || TOOLING_SCRIPT_RE.test(name.replace(/^(?:pre|post)/, ''));

/** Commands that build or serve a BROWSER bundle, or are development tools that run none of the app. */
const BROWSER_BUILD_COMMANDS = new Set([
  'webpack', 'webpack-cli', 'webpack-dev-server', 'vite', 'rollup', 'esbuild', 'parcel', 'react-scripts', 'craco',
  'react-app-rewired', 'vue-cli-service', 'rspack', 'rsbuild', 'snowpack',
  'http-server', 'serve', 'live-server', 'sirv', 'static-server', 'browser-sync',
  'tsc', 'eslint', 'prettier', 'stylelint', 'jest', 'vitest', 'mocha', 'cypress', 'playwright', 'storybook',
  'rimraf', 'del-cli', 'cpx', 'cpy', 'copyfiles', 'mkdirp', 'shx', 'husky', 'lint-staged', 'sass', 'postcss',
  'tailwindcss', 'wait-on', 'open-cli',
]);
/** Shell commands that run no JavaScript and start nothing. */
const INERT_COMMANDS = new Set(['rm', 'cp', 'mv', 'mkdir', 'echo', 'cd', 'cat', 'touch', 'chmod', 'ln', 'ls', 'true', 'false', 'exit', 'sleep', 'test', '[', 'open', 'git']);
const PM_NO_RUN = new Set(['install', 'i', 'ci', 'add', 'remove', 'rm', 'uninstall', 'link', 'dedupe', 'prune', 'audit', 'outdated']);

export function nodeStartIn(scripts: Record<string, unknown>): string | undefined {
  /** Why this script is not clearly a browser build, or undefined. */
  const judge = (name: string, seen: Set<string>): string | undefined => {
    const cmd = scripts[name];
    if (typeof cmd !== 'string' || seen.has(name) || isToolingScript(name)) return undefined;
    seen.add(name);
    for (const segment of splitSegments(cmd)) {
      const w = commandWords(segment);
      const head = w[0];
      if (!head || INERT_COMMANDS.has(head)) continue;
      if (PACKAGE_MANAGERS.has(head) && w[1] !== undefined && PM_NO_RUN.has(w[1])) continue;
      const p = parseSegment(segment);
      if (p.kind === 'file') return `runs ${p.file} in Node`;
      if (p.kind === 'npm-run') {
        if (typeof scripts[p.script] === 'string') {
          const inner = judge(p.script, seen);
          if (inner) return inner;
          continue;
        }
        // `yarn vite` / `pnpm vite`: a bin of that name.
        if (BROWSER_BUILD_COMMANDS.has(p.script)) continue;
        return `runs ${p.script}, which is not clearly a browser build`;
      }
      if (p.kind === 'bin' && BROWSER_BUILD_COMMANDS.has(p.cmd)) continue;
      return `runs ${p.kind === 'bin' ? p.cmd : head}, which is not clearly a browser build`;
    }
    return undefined;
  };
  for (const name of Object.keys(scripts)) {
    const why = judge(name, new Set());
    if (why) return `the "${name}" script ${why}`;
  }
  return undefined;
}

async function nodeStartScript(projectPath: string): Promise<string | undefined> {
  try {
    const pkg = JSON.parse(await fs.readFile(path.join(projectPath, 'package.json'), 'utf8')) as { scripts?: Record<string, unknown> };
    return nodeStartIn(pkg.scripts ?? {});
  } catch {
    return undefined; // no manifest
  }
}

async function readDeps(projectPath: string): Promise<Record<string, string>> {
  try {
    const pkg = JSON.parse(await fs.readFile(path.join(projectPath, 'package.json'), 'utf8')) as Record<string, unknown>;
    return {
      ...((pkg.dependencies as Record<string, string>) ?? {}),
      ...((pkg.devDependencies as Record<string, string>) ?? {}),
      ...((pkg.optionalDependencies as Record<string, string>) ?? {}),
    };
  } catch {
    return {};
  }
}

export async function detectBundleScope(
  projectPath: string,
  appSourceFiles: string[],
  opts: { platform?: Platform; hasRuntimeScripts?: boolean } = {},
): Promise<BundleScope> {
  const no = (reason: string): BundleScope => ({ browserOnly: false, reason });
  if (opts.platform !== 'web') return no(opts.platform ? `the platform is ${opts.platform}` : 'the platform is not known');
  if (opts.hasRuntimeScripts) return no('the project declares runtime scripts, which Node executes');

  const deps = await readDeps(projectPath);
  const server = SERVER_DEPS.find((d) => deps[d]);
  if (server) return no(`the project depends on ${server}, which runs code in Node`);
  const startsNode = await nodeStartScript(projectPath);
  if (startsNode) return no(startsNode);
  const framework = await detectWebFramework(projectPath);
  if (framework === 'next' || framework === 'remix' || framework === 'sveltekit' || framework === 'nuxt')
    return no(`the project is a ${framework} app, whose routes run on the server`);

  let bundler = BUNDLER_DEPS.find((d) => deps[d]);
  if (!bundler) {
    const names = await fs.readdir(projectPath).catch(() => [] as string[]);
    bundler = names.find((n) => BUNDLER_CONFIG_RE.test(n));
  }
  if (!bundler) return no('no bundler is declared or configured');

  let mount: string | undefined;
  const keepsUnusedImports = keepImportsReader(projectPath);
  for (const file of appSourceFiles) {
    let code: string;
    try {
      code = await fs.readFile(file, 'utf8');
    } catch {
      return no(`${path.relative(projectPath, file)} could not be read`);
    }
    const node = NODE_IMPORT_RE.test(code) ? nodeImportIn(code, file, await keepsUnusedImports(file)) : undefined;
    if (node) return no(`${path.relative(projectPath, file)} imports ${node}, which only Node provides`);
    if (!mount && BROWSER_MOUNT_RE.test(code)) mount = file;
  }
  if (!mount) return no('no app file mounts into a DOM');
  return {
    browserOnly: true,
    reason: `bundled by ${bundler}, mounted in ${path.relative(projectPath, mount)}, no server framework, no Node-only import in ${appSourceFiles.length} app file(s)`,
  };
}

/**
 * Is the app built by a bundler whose treatment of a dynamic request is
 * DOCUMENTED — webpack 5, Rollup, Vite 7 or earlier, esbuild? For those, a
 * request with no literal part includes nothing in the bundle by default
 * (webpack: an empty context module; Rollup/Vite: a native `import()` left in
 * the output, or a throwing stub for `require`; esbuild: preserved verbatim).
 * Parcel, Vite 8 (Rolldown), Rspack and the others keep the rule for code Node
 * runs: their documentation does not state it. Every bundler the project
 * declares must qualify; a toolchain that wraps webpack qualifies through the
 * webpack it installs.
 */
export interface BundlerSupport {
  supported: boolean;
  /** The bundlers found (`webpack 5.97.1, esbuild 0.25.0`) or why the answer is no. */
  why: string;
}

const UNSUPPORTED_BUNDLERS = [
  'parcel', '@parcel/core', 'parcel-bundler', '@rspack/core', '@rsbuild/core', 'rolldown', 'rolldown-vite', 'snowpack',
  '@angular-devkit/build-angular', '@angular/build', 'tsup', '@farmfe/core', 'bun', 'browserify', 'metro', 'gulp', 'grunt',
];
const WEBPACK_WRAPPERS = ['react-scripts', '@craco/craco', 'react-app-rewired', '@vue/cli-service'];
/** Loaders that define a global `require`, which esbuild's `__require` stub forwards a dynamic require to. */
const GLOBAL_REQUIRE_LOADERS = ['requirejs', 'alameda', 'curl', 'dojo', 'almond'];

export async function detectBundlers(projectPath: string, workspaceRoot: string = projectPath): Promise<BundlerSupport> {
  const deps = { ...(workspaceRoot !== projectPath ? await readDeps(workspaceRoot) : {}), ...(await readDeps(projectPath)) };
  const no = (why: string): BundlerSupport => ({ supported: false, why });
  const installed = async (name: string): Promise<string | undefined> => {
    for (const root of new Set([projectPath, workspaceRoot])) {
      try {
        const v = (JSON.parse(await fs.readFile(path.join(root, 'node_modules', name, 'package.json'), 'utf8')) as { version?: unknown }).version;
        if (typeof v === 'string') return v;
      } catch {
        // try the next root
      }
    }
    return undefined;
  };
  const major = (v: string | undefined): number | undefined => {
    const m = /(\d+)/.exec(v ?? '');
    return m ? Number(m[1]) : undefined;
  };
  const bad = UNSUPPORTED_BUNDLERS.find((d) => deps[d]);
  if (bad) return no(`the project builds with ${bad}, whose handling of a dynamic request is not documented`);

  const found: string[] = [];
  const wrapper = WEBPACK_WRAPPERS.find((d) => deps[d]);
  if (deps['webpack'] || wrapper) {
    const v = (await installed('webpack')) ?? deps['webpack'];
    if (major(v) !== 5) return no(`webpack ${v ?? '(not installed)'} is not webpack 5`);
    found.push(`webpack ${v}`);
  }
  if (deps['vite']) {
    const v = (await installed('vite')) ?? deps['vite'];
    const m = major(v);
    if (m === undefined || m > 7) return no(`vite ${v ?? ''} is not Vite 7 or earlier`);
    found.push(`vite ${v}`);
  }
  for (const name of ['rollup', 'esbuild']) if (deps[name]) found.push(`${name} ${(await installed(name)) ?? deps[name]}`);
  if (found.length === 0) return no('no bundler with documented behaviour is declared');
  const loader = GLOBAL_REQUIRE_LOADERS.find((d) => deps[d]);
  if (loader && (deps['esbuild'] || deps['vite']))
    return no(`${loader} defines a global require, which an esbuild bundle forwards a dynamic require to`);
  return { supported: true, why: found.join(', ') };
}
