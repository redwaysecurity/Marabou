import { promises as fs } from 'node:fs';
import path from 'node:path';
import { extractImports, parseModule, traverse } from '../analysis/import-extract.js';
import { parseSegment, splitSegments } from '../scripts/command.js';
import { resolveWithExtensions, SOURCE_EXT } from './resolve.js';

/**
 * The module aliases a bundler config declares — webpack `resolve.alias` /
 * `resolve.modules`, Vite `resolve.alias` — read from the config's TEXT. A config
 * is parsed, never executed: a value is used only when it is a literal or one of
 * the few path expressions everybody writes (`path.resolve(__dirname, 'src')`,
 * `require.resolve('pkg')`, `fileURLToPath(new URL('./src', import.meta.url))`).
 *
 * `complete` is false as soon as anything that can redirect a module request
 * could not be read (a computed alias, a spread, a RegExp `find`, a resolver
 * plugin): the rules found are still valid edges, but "no rule matches" then
 * proves nothing.
 */
export interface BundlerAliasRule {
  /** The request, or its first segments: `app`, `@acme/ui`. */
  key: string;
  /** webpack's trailing `$`: only the exact request matches. */
  exact: boolean;
  /** An absolute path, or a module request (`preact/compat`) when `bare`. */
  target: string;
  bare: boolean;
}
export interface BundlerAliases {
  rules: BundlerAliasRule[];
  /** Extra directories bare requests are looked up in (webpack `resolve.modules`). */
  roots: string[];
  complete: boolean;
  /** Why `complete` is false. */
  why?: string;
  /** The config files read. */
  files: string[];
  /**
   * `NormalModuleReplacementPlugin` rules that could be read: a request matching
   * `test` is ALSO requested as `to`, or as itself with `from` replaced by `to`.
   */
  rewrites: { test: RegExp; from?: string | RegExp; to: string }[];
  /** Every string literal of the configs: the packages a build names (a copy source, a loader, an entry). */
  strings: string[];
  /**
   * Options found in the configs that make a bundler include modules for a
   * request it cannot read (webpack's context RegExps and ContextReplacementPlugin,
   * the CommonJS plugin's dynamic require targets) or hand requests to something
   * else at run time (Module Federation).
   */
  dynamicIncludes: string[];
  /**
   * THE BUILD'S ENTRIES — where each bundle starts: webpack `entry` (a string,
   * an array, an object, descriptor objects with `import`), Vite
   * `build.rollupOptions.input` / `build.lib.entry` and the module scripts of
   * its HTML inputs, Rollup `input`, esbuild `entryPoints` (and the files an
   * `esbuild …` script lists). Absolute paths of files that exist. A bundler's
   * documented default stands in when its config names none (webpack
   * `./src/index`, Vite `index.html`).
   */
  entries: string[];
  /**
   * False when an entry could not be read (a function, a computed value, a glob
   * call, a file that does not exist) or no entry could be determined at all:
   * the scan may then be missing a whole bundle, and nothing may be concluded
   * from "the closure does not contain it".
   */
  entriesComplete: boolean;
  entriesWhy?: string;
  /**
   * THE BUILD'S COPY RULES — what is placed in the output beside the bundle,
   * untouched: `CopyWebpackPlugin` patterns, Vite `publicDir` (default `public/`)
   * and static-copy targets, Rollup / esbuild copy-plugin targets, a `public/`
   * directory of a CRA / Vue CLI app, and any `node_modules/…` path an npm script
   * spells (a `cp` in a build step). Absolute paths; a glob is cut at its literal
   * directory. A browser's run-time loader (an AMD `require([x])`, `new Worker(x)`,
   * `importScripts(x)`, SystemJS) can fetch these files and the bundle's own
   * chunks, and nothing else the app serves.
   */
  copies: string[];
  /** False when a copy rule could not be read (a computed source, a plugin call this reader cannot follow). */
  copiesComplete: boolean;
  copiesWhy?: string;
}

const CONFIG_NAME_RE = /^(?:webpack|vite|rspack|rollup)(?:\.[\w-]+)*\.(?:config\.)?[cm]?[jt]s$/;
const DYNAMIC_INCLUDE_RE =
  /\b(?:exprContext(?:RegExp|Request|Recursive)|unknownContext(?:RegExp|Request|Recursive)|wrappedContext(?:RegExp|Recursive)|ContextReplacementPlugin|dynamicRequireTargets|ignoreDynamicRequires|dynamicRequireRoot|ModuleFederationPlugin|federation)\b/g;
const CONFIG_FLAG_RE = /(?:--config|-c)[=\s]+["']?([^\s"']+)/g;
/** Hooks and options that redirect a request and that this reader does not model (Rollup / Vite plugins). */
const RESOLVER_HOOKS = new Set(['resolveId', 'resolveDynamicImport', 'customResolver']);
/** The bundlers a Node script can drive through their API. */
const BUNDLER_API_RE = /^(?:webpack|vite|rollup|esbuild|@rspack\/core|rspack|parcel|@parcel\/core)$/;

/** A script that runs a development tool, not the build that ships. */
const DEV_SCRIPT_RE = /^(?:dev|start|serve|watch|storybook|test|e2e|lint|analyze|stats)(?:$|[:_.-])/;

/**
 * The configs that describe THE BUILD: every config found by its conventional
 * name at the project root, and every config ANY script names with `--config` —
 * all build scripts count, however many there are. The one exception: a config
 * that only development scripts name (`start`, `dev`, `serve`, `watch`, …) is not
 * read when some other script names a config of its own, because its aliases
 * exist on developer machines only (a locally linked package) and what is
 * analysed is the app that ships.
 */
async function configFiles(projectPath: string, drivers: Map<string, string>): Promise<string[]> {
  const named = (cmd: string): string[] => {
    const out: string[] = [];
    if (!/\b(?:webpack|vite|rspack|rollup)\b/.test(cmd)) return out;
    CONFIG_FLAG_RE.lastIndex = 0;
    for (let m; (m = CONFIG_FLAG_RE.exec(cmd)); ) out.push(path.resolve(projectPath, m[1]!));
    return out;
  };
  const build = new Set<string>();
  const devOnly = new Set<string>();
  try {
    const pkg = JSON.parse(await fs.readFile(path.join(projectPath, 'package.json'), 'utf8')) as { scripts?: Record<string, unknown> };
    for (const [name, cmd] of Object.entries(pkg.scripts ?? {})) {
      if (typeof cmd !== 'string') continue;
      for (const f of named(cmd)) (DEV_SCRIPT_RE.test(name) ? devOnly : build).add(f);
      // A script that runs a Node FILE may drive the bundler through its API (an ejected CRA's
      // `node scripts/build.js`): the file is read like a config, and so is what it requires.
      for (const segment of splitSegments(cmd)) {
        const parsed = parseSegment(segment);
        if (parsed.kind !== 'file') continue;
        const f = await existing(path.resolve(projectPath, parsed.file));
        if (f && !drivers.has(f)) drivers.set(f, name);
      }
    }
  } catch {
    // no manifest: only the conventional names
  }
  for (const f of build) devOnly.delete(f);
  const out = new Set(build);
  for (const name of await fs.readdir(projectPath).catch(() => [] as string[])) {
    if (CONFIG_NAME_RE.test(name)) out.add(path.join(projectPath, name));
  }
  if (build.size > 0) for (const f of devOnly) out.delete(f);
  else for (const f of devOnly) out.add(f);
  return [...out];
}

const EXTS = ['', '.js', '.cjs', '.mjs', '.ts', '.mts', '.cts'];
async function existing(base: string): Promise<string | undefined> {
  for (const e of EXTS) {
    const f = base + e;
    if ((await fs.stat(f).catch(() => null))?.isFile()) return f;
  }
  return undefined;
}

/** A module whose job is to copy files into the build output. */
const COPY_MODULE_RE = /(?:^|[/-])copy(?:[/-]|$)|copy-webpack-plugin|static-copy|copy-static|cpy|copyfiles/i;
/** …and the text of a `require`/`import` of one. */
const COPY_REQUEST_RE = /(?:require\s*\(|from|import\s*\()\s*['"][^'"]*(?:copy-webpack-plugin|plugin-copy|static-copy|copy-static|copy-assets)[^'"]*['"]/i;

export async function loadBundlerAliases(projectPath: string): Promise<BundlerAliases> {
  const out: BundlerAliases = {
    rules: [], roots: [], complete: true, files: [], rewrites: [], strings: [], dynamicIncludes: [], entries: [], entriesComplete: true,
    copies: [], copiesComplete: true,
  };
  const copies = new Set<string>();
  const copyUnknown = (why: string): void => {
    if (out.copiesComplete) {
      out.copiesComplete = false;
      out.copiesWhy = why;
    }
  };
  /** A copy source: resolved against `base`, a glob cut at its literal directory. */
  const addCopy = (text: string, base: string): void => {
    const glob = text.search(/[*?{[!(]/);
    const literal = glob < 0 ? text : text.slice(0, text.lastIndexOf('/', glob) + 1);
    copies.add(path.isAbsolute(literal) ? path.normalize(literal) : path.resolve(base, literal));
  };
  let publicDirSet = false;
  const entries = new Set<string>();
  const entryUnknown = (why: string): void => {
    if (out.entriesComplete) {
      out.entriesComplete = false;
      out.entriesWhy = why;
    }
  };
  /** The scripts an HTML page loads: what a bundler that takes HTML as input starts from. */
  const htmlScripts = async (html: string): Promise<void> => {
    const text = await fs.readFile(html, 'utf8').catch(() => null);
    if (text === null) return entryUnknown(`the HTML entry ${path.relative(projectPath, html)} could not be read`);
    const relHtml = path.relative(projectPath, html);
    const at = (src: string): string => (src.startsWith('/') ? path.join(projectPath, src) : path.resolve(path.dirname(html), src));
    const attr = (tag: string, name: string): string | undefined => {
      const m = new RegExp(`(?:^|\\s)${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i').exec(tag);
      return m ? (m[1] ?? m[2] ?? m[3]) : undefined;
    };
    for (const m of text.matchAll(/<script\b([^>]*)>/gi)) {
      const tag = m[1]!;
      const type = attr(tag, 'type')?.trim().toLowerCase();
      const isModule = type === 'module';
      // A data block (`application/ld+json`, a template) is not a script.
      if (type && !isModule && !/^(?:text|application)\/(?:x-)?(?:java|ecma)script$/.test(type)) continue;
      const src = attr(tag, 'src');
      if (src !== undefined) {
        if (/^(?:[a-z][a-z0-9+.-]*:)?\/\//i.test(src)) continue; // a URL: not part of the build
        const file = await resolveWithExtensions(at(src));
        if (file) entries.add(file);
        else if (isModule) entryUnknown(`${relHtml} loads ${src}, which does not exist`);
        continue;
      }
      // An inline module script: what it imports is where the bundle starts. A classic inline
      // script imports nothing a bundler follows.
      if (!isModule) continue;
      const start = m.index! + m[0].length;
      const end = text.slice(start).search(/<\/script/i);
      const imports = extractImports(end < 0 ? text.slice(start) : text.slice(start, start + end));
      if (imports.hasExternalDynamic || imports.hasLocalDynamic) entryUnknown(`${relHtml} has an inline module script that loads a module by a computed name`);
      for (const spec of imports.statics) {
        if (!spec.startsWith('/') && !spec.startsWith('.')) continue; // a package
        const file = await resolveWithExtensions(at(spec));
        if (file) entries.add(file);
        else entryUnknown(`${relHtml} imports ${spec}, which does not exist`);
      }
    }
  };
  const addEntry = async (text: string, from: string): Promise<void> => {
    const base = path.isAbsolute(text) ? text : path.resolve(projectPath, text);
    if (/\.html?$/.test(text)) return htmlScripts(base);
    const file = await resolveWithExtensions(base);
    if (file) return void entries.add(file);
    // No such file. A request with no path shape (`core-js/stable`) is a package entry, not a file of the app.
    const pathShaped = path.isAbsolute(text) || text.startsWith('.') || /\.[cm]?[jt]sx?$/.test(text);
    if (pathShaped) entryUnknown(`${from} names the entry ${text}, which does not exist`);
  };
  const pendingEntries: Promise<void>[] = [];
  let sawWebpack = false;
  let sawVite = false;
  let sawEntryKey = false;
  const incomplete = (why: string): void => {
    if (out.complete) {
      out.complete = false;
      out.why = why;
    }
  };
  const drivers = new Map<string, string>();
  const queue = await configFiles(projectPath, drivers);
  // A Node script some npm script runs: a BUILD DRIVER when it loads a bundler's API. It is then read as
  // a config. A build script whose file loads something this reader cannot name may be driving a build
  // nobody read: neither the aliases nor the entries are known.
  for (const [file, script] of drivers) {
    const code = await fs.readFile(file, 'utf8').catch(() => null);
    if (code === null) continue;
    const rel = path.relative(projectPath, file);
    const imports = extractImports(code);
    const drives = imports.statics.some((spec) => BUNDLER_API_RE.test(spec));
    const buildScript = /^(?:pre|post)?build(?:$|[:_.-])/.test(script);
    if (drives) {
      if (!queue.includes(file)) queue.push(file);
      if (imports.statics.some((spec) => /^(?:webpack|rspack|@rspack\/core)$/.test(spec))) sawWebpack = true;
      if (imports.statics.includes('vite')) sawVite = true;
    }
    if ((drives || buildScript) && (imports.hasExternalDynamic || imports.hasOpaqueLocalDynamic)) {
      const why = `${rel} (the script "${script}") loads a module by a computed name: the build it drives could not be read`;
      incomplete(why);
      entryUnknown(why);
    }
  }
  const seen = new Set<string>();
  while (queue.length > 0 && seen.size < 40) {
    const file = queue.shift()!;
    if (seen.has(file)) continue;
    seen.add(file);
    const code = await fs.readFile(file, 'utf8').catch(() => null);
    if (code === null) continue;
    out.files.push(file);
    const rel = path.relative(projectPath, file);
    for (const m of code.match(DYNAMIC_INCLUDE_RE) ?? []) if (!out.dynamicIncludes.includes(m)) out.dynamicIncludes.push(m);
    const ast = parseModule(code);
    if (ast === null) {
      incomplete(`${rel} could not be parsed`);
      continue;
    }
    const dir = path.dirname(file);
    const consts = new Map<string, any>();
    /** A static string: an absolute path (`{ path }`) or a module request (`{ bare }`). */
    const value = (n: any, depth = 0): { path?: string; bare?: string; text?: string } | undefined => {
      if (!n || depth > 8) return undefined;
      const str = (x: any): string | undefined => {
        const v = value(x, depth + 1);
        return v?.text ?? v?.path;
      };
      switch (n.type) {
        case 'StringLiteral':
          return { text: n.value };
        case 'TemplateLiteral': {
          let s = '';
          for (let i = 0; i < n.quasis.length; i++) {
            s += n.quasis[i].value.cooked ?? '';
            if (i < n.expressions.length) {
              const part = str(n.expressions[i]);
              if (part === undefined) return undefined;
              s += part;
            }
          }
          return { text: s };
        }
        case 'BinaryExpression': {
          if (n.operator !== '+') return undefined;
          const l = str(n.left);
          const r = str(n.right);
          return l === undefined || r === undefined ? undefined : { text: l + r };
        }
        case 'Identifier':
          if (n.name === '__dirname') return { path: dir };
          return consts.has(n.name) ? value(consts.get(n.name), depth + 1) : undefined;
        case 'MemberExpression':
          // `new URL('./src', import.meta.url).pathname`
          if (!n.computed && n.property?.name === 'pathname') return value(n.object, depth + 1);
          return undefined;
        case 'NewExpression': {
          if (n.callee?.name !== 'URL' || n.arguments[0]?.type !== 'StringLiteral') return undefined;
          const base = n.arguments[1];
          const meta = base?.type === 'MemberExpression' && base.object?.type === 'MetaProperty' && base.property?.name === 'url';
          return meta ? { path: path.resolve(dir, n.arguments[0].value) } : undefined;
        }
        case 'CallExpression': {
          const c = n.callee;
          if (c?.type === 'Identifier' && c.name === 'fileURLToPath') return value(n.arguments[0], depth + 1);
          if (c?.type !== 'MemberExpression' || c.computed || c.property?.type !== 'Identifier') return undefined;
          const obj = c.object?.type === 'Identifier' ? c.object.name : undefined;
          const fn = c.property.name;
          if (obj === 'process' && fn === 'cwd' && n.arguments.length === 0) return { path: projectPath };
          if (obj === 'require' && fn === 'resolve' && n.arguments[0]?.type === 'StringLiteral') {
            const s: string = n.arguments[0].value;
            return s.startsWith('.') ? { path: path.resolve(dir, s) } : { bare: s };
          }
          if ((obj === 'path' || obj === 'nodePath') && (fn === 'resolve' || fn === 'join')) {
            const parts: string[] = [];
            for (const a of n.arguments) {
              const s = str(a);
              if (s === undefined) return undefined;
              parts.push(s);
            }
            // `path.resolve` is relative to the working directory: the project, for a build run from it.
            return { path: fn === 'resolve' ? path.resolve(projectPath, ...parts) : path.resolve(projectPath, path.join(...parts)) };
          }
          return undefined;
        }
        default:
          return undefined;
      }
    };
    const addRule = (key: string, node: any): void => {
      if (node?.type === 'BooleanLiteral' && node.value === false) return; // the module is ignored: no load
      const v = value(node);
      if (!v) return incomplete(`${rel} sets the alias ${key} to a value that is not a literal`);
      const exact = key.endsWith('$');
      const k = exact ? key.slice(0, -1) : key;
      if (v.bare !== undefined) return void out.rules.push({ key: k, exact, target: v.bare, bare: true });
      const text = v.path ?? v.text!;
      if (path.isAbsolute(text)) out.rules.push({ key: k, exact, target: text, bare: false });
      else if (text.startsWith('.')) out.rules.push({ key: k, exact, target: path.resolve(projectPath, text), bare: false });
      else out.rules.push({ key: k, exact, target: text, bare: true });
    };
    const keyOf = (p: any): string | undefined =>
      p.computed ? undefined : p.key?.type === 'Identifier' ? p.key.name : p.key?.type === 'StringLiteral' ? p.key.value : undefined;
    const readAlias = (node: any): void => {
      if (node?.type === 'ObjectExpression') {
        for (const p of node.properties) {
          const key = p.type === 'ObjectProperty' ? keyOf(p) : undefined;
          if (key === undefined) incomplete(`${rel} builds its aliases from a spread or a computed key`);
          else addRule(key, p.value);
        }
      } else if (node?.type === 'ArrayExpression') {
        for (const el of node.elements) {
          const props = el?.type === 'ObjectExpression' ? el.properties : undefined;
          const get = (name: string) => props?.find((p: any) => p.type === 'ObjectProperty' && keyOf(p) === name)?.value;
          const find = get('find') ?? get('name');
          const to = get('replacement') ?? get('alias');
          if (find?.type !== 'StringLiteral' || !to) incomplete(`${rel} has an alias entry whose pattern is not a plain string`);
          else addRule(get('onlyModule')?.value === true ? `${find.value}$` : find.value, to);
        }
      } else incomplete(`${rel} sets resolve.alias to a value that is not a literal`);
    };
    /** Local names bound to a copy plugin's module (`const Copy = require('copy-webpack-plugin')`). */
    const copyNames = new Set<string>();
    const bindCopy = (id: any): void => {
      if (id?.type === 'Identifier') copyNames.add(id.name);
      else if (id?.type === 'ObjectPattern')
        for (const q of id.properties) if (q.type === 'ObjectProperty' && q.value?.type === 'Identifier') copyNames.add(q.value.name);
    };
    traverse(ast, {
      VariableDeclarator(p: any) {
        if (p.node.id?.type === 'Identifier' && p.node.init && p.parent?.kind === 'const') consts.set(p.node.id.name, p.node.init);
        let init = p.node.init;
        if (init?.type === 'AwaitExpression') init = init.argument;
        if (init?.type === 'MemberExpression') init = init.object; // `require('x').default`
        const arg = init?.type === 'CallExpression' && (init.callee?.name === 'require' || init.callee?.type === 'Import') ? init.arguments[0] : undefined;
        if (arg?.type === 'StringLiteral' && COPY_MODULE_RE.test(arg.value)) bindCopy(p.node.id);
      },
      ImportDeclaration(p: any) {
        if (COPY_MODULE_RE.test(p.node.source.value)) for (const s of p.node.specifiers) copyNames.add(s.local.name);
      },
    });
    let copyCalls = 0;
    /** One copy pattern: a string, or `{ from | src, context }` (strings or arrays of strings). */
    const readCopy = (n: any, base: string, depth = 0): void => {
      if (n?.type === 'Identifier' && consts.has(n.name)) n = consts.get(n.name);
      if (!n || depth > 6) return copyUnknown(`${rel} computes a copy rule`);
      if (n.type === 'ArrayExpression') {
        for (const el of n.elements) readCopy(el, base, depth + 1);
        return;
      }
      if (n.type === 'ObjectExpression') {
        const get = (name: string) => n.properties.find((q: any) => q.type === 'ObjectProperty' && keyOf(q) === name)?.value;
        if (n.properties.some((q: any) => q.type !== 'ObjectProperty' || q.computed)) copyUnknown(`${rel} builds a copy rule from a spread or a computed key`);
        const list = get('patterns') ?? get('targets') ?? get('assets');
        if (list) return readCopy(list, base, depth + 1);
        const from = get('from') ?? get('src');
        if (!from) return copyUnknown(`${rel} has a copy rule with no readable source`);
        const ctx = get('context');
        let at = base;
        if (ctx) {
          const c = value(ctx);
          const text = c?.path ?? c?.text;
          if (text === undefined) return copyUnknown(`${rel} computes the context of a copy rule`);
          at = path.isAbsolute(text) ? text : path.resolve(projectPath, text);
        }
        return readCopy(from, at, depth + 1);
      }
      const v = value(n);
      if (v?.bare !== undefined) {
        // `require.resolve('pkg/file')`: a file inside an installed package.
        return void copies.add(path.join(projectPath, 'node_modules', v.bare));
      }
      const text = v?.path ?? v?.text;
      if (text === undefined) return copyUnknown(`${rel} computes the source of a copy rule (${n.type})`);
      addCopy(text, base);
    };
    const copyCall = (n: any): void => {
      const c = n.callee;
      const named = c?.type === 'Identifier' ? copyNames.has(c.name) : c?.type === 'MemberExpression' && c.object?.type === 'Identifier' && copyNames.has(c.object.name);
      const inline = c?.type === 'CallExpression' && c.callee?.name === 'require' && c.arguments[0]?.type === 'StringLiteral' && COPY_MODULE_RE.test(c.arguments[0].value);
      if (!named && !inline) return;
      copyCalls++;
      if (n.arguments.length === 0) return copyUnknown(`${rel} calls a copy plugin with no readable rule`);
      readCopy(n.arguments[0], projectPath);
    };
    const base = path.basename(file);
    if (/^(?:webpack|rspack)\b/.test(base)) sawWebpack = true;
    if (/^vite\b/.test(base)) sawVite = true;
    const readEntry = (n: any, depth = 0): void => {
      if (n?.type === 'Identifier' && consts.has(n.name)) n = consts.get(n.name);
      if (!n || depth > 6) return entryUnknown(`${rel} computes an entry`);
      if (n.type === 'ArrayExpression') {
        for (const el of n.elements) readEntry(el, depth + 1);
        return;
      }
      if (n.type === 'ObjectExpression') {
        const prop = (name: string) => n.properties.find((q: any) => q.type === 'ObjectProperty' && keyOf(q) === name);
        // webpack's descriptor `{ import: './a', dependOn: … }`, esbuild's `{ in: './a', out: 'a' }`.
        const descriptor = prop('import') ?? prop('in');
        if (descriptor) return readEntry(descriptor.value, depth + 1);
        for (const q of n.properties) {
          if (q.type !== 'ObjectProperty' || q.computed) entryUnknown(`${rel} builds its entries from a spread or a computed key`);
          else readEntry(q.value, depth + 1);
        }
        return;
      }
      const v = value(n);
      if (v?.bare !== undefined) return; // `require.resolve('pkg')`: a package
      const text = v?.path ?? v?.text;
      if (text === undefined) return entryUnknown(`${rel} computes an entry (${n.type})`);
      pendingEntries.push(addEntry(text, rel));
    };
    const followed: string[] = [];
    traverse(ast, {
      ObjectProperty(p: any) {
        const k = keyOf(p.node);
        const under = (name: string): boolean => p.parentPath?.parent?.type === 'ObjectProperty' && keyOf(p.parentPath.parent) === name;
        const isEntry =
          (k === 'entry' && (!/^(?:vite|rollup)\b/.test(base) || under('lib'))) ||
          (k === 'input' && (/^rollup\b/.test(base) || under('rollupOptions'))) ||
          k === 'entryPoints';
        if (isEntry) {
          sawEntryKey = true;
          readEntry(p.node.value);
        }
        // Vite copies `publicDir` into the output root, untouched.
        if (k === 'publicDir' && /^vite\b/.test(base)) {
          publicDirSet = true;
          const pv = p.node.value;
          if (pv.type === 'BooleanLiteral' && pv.value === false) return;
          const v = value(pv);
          const text = v?.path ?? v?.text;
          if (text === undefined) copyUnknown(`${rel} computes publicDir`);
          else addCopy(text, projectPath);
        }
        if (k !== 'resolve') return;
        const v = p.node.value.type === 'Identifier' && consts.has(p.node.value.name) ? consts.get(p.node.value.name) : p.node.value;
        if (v.type !== 'ObjectExpression') return incomplete(`${rel} sets resolve to a value that is not a literal`);
        for (const prop of v.properties) {
          const key = prop.type === 'ObjectProperty' ? keyOf(prop) : undefined;
          if (key === undefined) {
            incomplete(`${rel} builds resolve from a spread or a computed key`);
            continue;
          }
          const pv = prop.value.type === 'Identifier' && consts.has(prop.value.name) ? consts.get(prop.value.name) : prop.value;
          if (key === 'alias') readAlias(pv);
          else if (key === 'plugins') {
            // A resolver plugin answers requests itself. Only a literal empty list is known to hold none.
            if (pv.type !== 'ArrayExpression' || pv.elements.length > 0) incomplete(`${rel} uses a resolver plugin (resolve.plugins)`);
          } else if (key === 'modules') {
            if (pv.type !== 'ArrayExpression') incomplete(`${rel} sets resolve.modules to a value that is not a literal`);
            else
              for (const el of pv.elements) {
                const r = value(el);
                const text = r?.path ?? r?.text;
                if (text === undefined) incomplete(`${rel} has a resolve.modules entry that is not a literal`);
                else if (path.isAbsolute(text) && path.basename(text) !== 'node_modules') out.roots.push(text);
              }
          }
        }
      },
      StringLiteral(p: any) {
        out.strings.push(p.node.value);
      },
      // `config.resolve.plugins.push(…)`, `c.resolve.plugins = […]`: a resolver plugin added outside the literal.
      MemberExpression(p: any) {
        const n = p.node;
        const name = (m: any): string | undefined => (m.computed ? (m.property?.type === 'StringLiteral' ? m.property.value : undefined) : m.property?.name);
        if (name(n) === 'plugins' && n.object?.type === 'MemberExpression' && name(n.object) === 'resolve') incomplete(`${rel} uses a resolver plugin (resolve.plugins)`);
      },
      // A plugin's own resolver hook (`resolveId(source) {…}`), or an alias plugin's `customResolver`.
      Identifier(p: any) {
        if (RESOLVER_HOOKS.has(p.node.name)) incomplete(`${rel} uses a resolver hook (${p.node.name})`);
      },
      // `new NormalModuleReplacementPlugin(/re/, 'request')`, or a function that only
      // rewrites the request with a literal `replace`. Anything else redirects
      // matching requests to somewhere this reader cannot see.
      NewExpression(p: any) {
        copyCall(p.node);
        const c = p.node.callee;
        const cname = c?.type === 'Identifier' ? c.name : c?.type === 'MemberExpression' && c.property?.type === 'Identifier' ? c.property.name : undefined;
        if (cname !== 'NormalModuleReplacementPlugin') return;
        const [re, how] = p.node.arguments;
        if (re?.type !== 'RegExpLiteral') return incomplete(`${rel} replaces modules by a pattern that is not a RegExp literal`);
        let test: RegExp;
        try {
          test = new RegExp(re.pattern, re.flags.replace(/[gy]/g, ''));
        } catch {
          return incomplete(`${rel} replaces modules by a RegExp that could not be read`);
        }
        if (how?.type === 'StringLiteral') return void out.rewrites.push({ test, to: how.value });
        const fn = how?.type === 'ArrowFunctionExpression' || how?.type === 'FunctionExpression' ? how : undefined;
        const param = fn?.params[0]?.type === 'Identifier' ? fn.params[0].name : undefined;
        const stmts = fn?.body?.type === 'BlockStatement' ? fn.body.body : fn ? [{ type: 'ExpressionStatement', expression: fn.body }] : [];
        const assign = stmts.length === 1 && stmts[0].type === 'ExpressionStatement' ? stmts[0].expression : undefined;
        const isRequest = (n: any): boolean =>
          n?.type === 'MemberExpression' && !n.computed && n.object?.type === 'Identifier' && n.object.name === param && n.property?.name === 'request';
        const call = assign?.type === 'AssignmentExpression' && assign.operator === '=' && isRequest(assign.left) ? assign.right : undefined;
        const from = call?.arguments?.[0];
        const to = call?.arguments?.[1];
        const readable =
          call?.type === 'CallExpression' && call.callee?.type === 'MemberExpression' && !call.callee.computed &&
          call.callee.property?.name === 'replace' && isRequest(call.callee.object) && call.arguments.length === 2 &&
          to?.type === 'StringLiteral' && (from?.type === 'StringLiteral' || from?.type === 'RegExpLiteral');
        if (!readable) return incomplete(`${rel} replaces modules matching ${re.pattern} with a computed request`);
        out.rewrites.push({ test, from: from.type === 'StringLiteral' ? from.value : new RegExp(from.pattern, from.flags), to: to.value });
      },
      // The files a config is assembled from (`require('./webpack.common.js')`, `import base from './base'`).
      CallExpression(p: any) {
        const n = p.node;
        copyCall(n);
        if (n.callee?.type === 'Identifier' && n.callee.name === 'require' && n.arguments[0]?.type === 'StringLiteral' && n.arguments[0].value.startsWith('.'))
          followed.push(n.arguments[0].value);
      },
      ImportDeclaration(p: any) {
        if (p.node.source.value.startsWith('.')) followed.push(p.node.source.value);
      },
    });
    // A copy plugin is loaded here and no call of it could be followed (handed to a helper, built in a loop).
    if (copyCalls === 0 && COPY_REQUEST_RE.test(code)) copyUnknown(`${rel} loads a copy plugin whose rules this reader could not follow`);
    for (const spec of followed) {
      const f = await existing(path.resolve(dir, spec));
      if (f && !seen.has(f)) queue.push(f);
    }
  }
  // Entries named on a command line: `esbuild src/a.ts src/b.ts --bundle`.
  let declares: Record<string, unknown> = {};
  try {
    const pkg = JSON.parse(await fs.readFile(path.join(projectPath, 'package.json'), 'utf8')) as Record<string, any>;
    declares = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
    for (const cmd of Object.values(pkg.scripts ?? {})) {
      if (typeof cmd !== 'string') continue;
      // A path into node_modules spelled by a script (`cp -r node_modules/monaco-editor/min public/`): possibly served.
      for (const m of cmd.matchAll(/(?:^|[\s"'=:])((?:\.\/)?node_modules\/[^\s"'`;|&)]+)/g)) {
        if (!/^(?:\.\/)?node_modules\/\.bin\//.test(m[1]!)) addCopy(m[1]!, projectPath);
      }
      for (const part of cmd.split(/&&|\|\||;/)) {
        const m = /(?:^|\s)esbuild\s+(.*)$/.exec(part.trim());
        if (!m) continue;
        // `--platform=node` builds a program for Node, not a bundle a browser loads.
        if (/--platform[= ]node\b/.test(m[1]!)) continue;
        for (const tok of m[1]!.split(/\s+/)) {
          if (!tok || tok.startsWith('-')) continue;
          sawEntryKey = true;
          if (/[*?{$]/.test(tok)) entryUnknown(`an esbuild script names its entries by a pattern (${tok})`);
          else pendingEntries.push(addEntry(tok.replace(/^[^=]+=/, ''), 'an esbuild script'));
        }
      }
    }
  } catch {
    // no manifest
  }
  await Promise.all(pendingEntries);
  // Documented defaults, when the config (or its absence) names no entry.
  if (!sawEntryKey) {
    const webpack = sawWebpack || (out.files.length === 0 && ['webpack', 'react-scripts', '@craco/craco', '@vue/cli-service'].some((d) => declares[d]));
    const vite = sawVite || (out.files.length === 0 && !!declares['vite']);
    if (vite) {
      if ((await fs.stat(path.join(projectPath, 'index.html')).catch(() => null))?.isFile()) await htmlScripts(path.join(projectPath, 'index.html'));
      else entryUnknown('Vite is given no input and the project has no index.html');
    }
    if (webpack) {
      const def = await resolveWithExtensions(path.join(projectPath, 'src', 'index'));
      if (def) entries.add(def);
      else entryUnknown('webpack is given no entry and the project has no src/index');
    }
    if (!vite && !webpack) entryUnknown('no bundler config naming an entry was found');
  }
  // Directories a tool copies without being told: Vite's `publicDir`, the `public/` of a CRA / Vue CLI app.
  const copiesPublic =
    (!publicDirSet && (sawVite || !!declares['vite'])) || ['react-scripts', '@craco/craco', '@vue/cli-service'].some((d) => declares[d]);
  if (copiesPublic) copies.add(path.join(projectPath, 'public'));
  for (const c of copies) if (await fs.stat(c).catch(() => null)) out.copies.push(c);
  out.entries = [...entries].filter((f) => SOURCE_EXT.has(path.extname(f)));
  if (out.entriesComplete && out.entries.length === 0) entryUnknown('the build names no entry that is a source file');
  return out;
}

/** What a request is redirected to: local base paths (extension still to be tried) and module requests. */
export function bundlerAliasTargets(spec: string, aliases: BundlerAliases, withRoots: boolean): { paths: string[]; bare: string[] } {
  const paths: string[] = [];
  const bare: string[] = [];
  for (const r of aliases.rules) {
    let rest: string | undefined;
    if (spec === r.key) rest = '';
    else if (!r.exact && spec.startsWith(r.key + '/')) rest = spec.slice(r.key.length);
    if (rest === undefined) continue;
    if (r.bare) bare.push(r.target + rest);
    else paths.push(r.target + rest);
  }
  for (const w of aliases.rewrites) {
    if (!w.test.test(spec)) continue;
    const next = w.from === undefined ? w.to : spec.replace(w.from, w.to);
    if (next === spec) continue;
    if (path.isAbsolute(next)) paths.push(next);
    else if (!next.startsWith('.')) bare.push(next); // a relative replacement is relative to each importer: not followed
  }
  if (withRoots) for (const root of aliases.roots) paths.push(path.join(root, spec));
  return { paths, bare };
}
