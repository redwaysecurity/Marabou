import fs from 'node:fs/promises';
import path from 'node:path';
import type { UnknownReason } from '../../core/verdict.js';
import { apiProbeFor, proveApiAbsent } from '../analysis/api-absence.js';
import { packageOfFile, APP_FILES } from '../analysis/api-usage-probe.js';
import { computeLoadClosure, type LoadClosure } from '../analysis/load-closure.js';
import type { VulnerableFunctionSpec } from '../spec/schema.js';
import { canonicalPath } from '../../util/paths.js';

/**
 * npm-script CONTEXTS (item 4, phase A of the 2026-12-04 batch).
 *
 * The app-runtime verdict answers "can the deployed app reach it". A package
 * that only a `package.json` script loads — a CSS build, a codegen step, a dev
 * server — reads `not-reachable` there (dev-only, or never loaded from the app's
 * entries), which is true for the runtime and silent about the script that runs
 * it. Each script is therefore a separate context, analysed WITHOUT Jelly:
 *
 * - `node-script`: `node|tsx|ts-node|babel-node [flags] <file>` — the static
 *   load closure rooted at `<file>`;
 * - `bin`: a `node_modules/.bin` command — the closure rooted at the bin file,
 *   plus the packages the tool's own configs name by string (a PostCSS plugin,
 *   a Babel preset, a webpack loader): the tool loads them by name;
 * - `opaque`: a command this pass cannot follow (`sh -c …`, an unknown binary).
 *
 * Per (context, advisory): bounded closure without the package → `not-reachable`
 * (static-load); the package loaded → the API/binding-absence proof decides,
 * else `unknown`; unbounded → `unknown`. Phase A never claims `reachable` (no
 * call graph). Nothing here changes the app-runtime verdict: contexts are
 * additive fields on the report and the findings.
 *
 * Phase B (not built): a Jelly pass per script with the script's entry; script
 * contexts then need their OWN taint sources — `process.argv`, `process.env`
 * and file reads (`fs.readFile*`, `fs.createReadStream`) are a script's user
 * input, where the app's are UI events and network responses.
 */

export type ScriptContextKind = 'node-script' | 'bin' | 'opaque';

export interface ScriptContext {
  /** The script's name in package.json (`build:css`). */
  name: string;
  /** The command segment this context runs (one script may run several). */
  command: string;
  kind: ScriptContextKind;
  /** Absolute entry file(s): the script file, or the bin file. */
  entries: string[];
  /** For a bin: the package that owns the command. */
  binPackage?: string;
  /** For a bin: packages its configs name by string (loaded by the tool by name). */
  configNamed?: string[];
  /** The scripts that reach this one through `npm run` (`build` → `build:css`). */
  via?: string[];
  /** Why this looks like a server, when it does (listens on a port, or a Dockerfile/Procfile runs it). */
  serverLike?: string;
}

export interface ScriptDetection {
  contexts: ScriptContext[];
  /** Entries of the scripts listed in `runtimeScripts`: analysed as app runtime, not as contexts. */
  runtimeEntries: string[];
  warnings: string[];
}

/** Commands that run no JavaScript of the project: a segment made of one of these is no context. */
const NON_JS_COMMANDS = new Set([
  'rm', 'cp', 'mv', 'mkdir', 'echo', 'cd', 'cat', 'touch', 'chmod', 'ln', 'ls', 'true', 'false', 'exit',
  'git', 'docker', 'docker-compose', 'python', 'python3', 'pip', 'make', 'curl', 'wget', 'open', 'sleep', 'test', '[',
]);
/** Runners that execute a JS/TS FILE given as their first non-flag argument. */
const FILE_RUNNERS = new Set(['node', 'tsx', 'ts-node', 'ts-node-esm', 'babel-node', 'esno', 'vite-node', 'bun']);
/** Flags of those runners that take a value (`node -r esm a.js`, `node --import tsx a.ts`). */
const RUNNER_FLAGS_WITH_VALUE = new Set(['-r', '--require', '--import', '--loader', '--experimental-loader', '-e', '--eval', '-p', '--print', '--env-file', '--conditions', '-C', '--max-old-space-size', '--title', '--project', '-P']);
/** Prefix wrappers that only set the environment. */
const ENV_WRAPPERS = new Set(['cross-env', 'env', 'dotenv', 'env-cmd']);
const PACKAGE_MANAGERS = new Set(['npm', 'yarn', 'pnpm', 'bun']);

/**
 * Which config files a tool reads. A tool missing here reads ALL of them — the
 * conservative reading: counting a config as loaded only turns a context's
 * `not-reachable` into `unknown`, never the reverse.
 */
const TOOL_CONFIGS: Record<string, string[]> = {
  'postcss-cli': ['postcss', 'tailwind'],
  postcss: ['postcss', 'tailwind'],
  tailwindcss: ['tailwind', 'postcss'],
  '@tailwindcss/cli': ['tailwind', 'postcss'],
  '@babel/cli': ['babel'],
  '@babel/node': ['babel'],
  'babel-cli': ['babel'],
  next: ['next', 'babel', 'postcss', 'tailwind'],
};
/** Config files by family — the same set the per-package scope scans (`configNamedPackages`). */
export const CONFIG_FILES: Record<string, string[]> = {
  next: ['next.config.js', 'next.config.mjs', 'next.config.cjs', 'next.config.ts'],
  babel: ['babel.config.js', 'babel.config.cjs', 'babel.config.mjs', 'babel.config.json', '.babelrc', '.babelrc.js', '.babelrc.cjs', '.babelrc.json'],
  postcss: ['postcss.config.js', 'postcss.config.cjs', 'postcss.config.mjs', 'postcss.config.json'],
  webpack: ['webpack.config.js', 'webpack.config.cjs', 'webpack.config.mjs', 'webpack.config.ts'],
  tailwind: ['tailwind.config.js', 'tailwind.config.cjs', 'tailwind.config.mjs', 'tailwind.config.ts'],
};
/** package.json keys holding inline configs, by family. */
const MANIFEST_CONFIG_KEYS: Record<string, string> = { babel: 'babel', postcss: 'postcss' };
export const PKG_NAME_RE = /['"`]((?:@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*)(?:\/[^'"`]*)?['"`]/g;

/**
 * Packages named by string in the given config families (all families when
 * `families` is undefined), restricted to `installed`. Text scan, never executed.
 */
export async function configNamesIn(projectRoot: string, installed: Set<string>, families?: string[]): Promise<Set<string>> {
  const fams = families ?? Object.keys(CONFIG_FILES);
  const texts: string[] = [];
  for (const fam of fams) {
    for (const f of CONFIG_FILES[fam] ?? []) {
      try {
        texts.push(await fs.readFile(path.join(projectRoot, f), 'utf8'));
      } catch {
        /* absent */
      }
    }
  }
  try {
    const manifest = JSON.parse(await fs.readFile(path.join(projectRoot, 'package.json'), 'utf8'));
    for (const fam of fams) {
      const key = MANIFEST_CONFIG_KEYS[fam];
      if (key && manifest[key]) texts.push(JSON.stringify(manifest[key]));
    }
    if (!families && manifest.browserslist) texts.push(JSON.stringify(manifest.browserslist));
  } catch {
    /* no manifest */
  }
  const out = new Set<string>();
  for (const text of texts) for (const m of text.matchAll(PKG_NAME_RE)) if (installed.has(m[1]!)) out.add(m[1]!);
  return out;
}

/** Split a script into command segments on `&&`, `||`, `;`, `|` and `&` (quotes respected). */
export function splitSegments(script: string): string[] {
  const out: string[] = [];
  let cur = '';
  let quote: string | undefined;
  for (let i = 0; i < script.length; i++) {
    const ch = script[i]!;
    if (quote) {
      if (ch === quote) quote = undefined;
      cur += ch;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === ';' || ch === '|' || ch === '&') {
      if (cur.trim()) out.push(cur.trim());
      cur = '';
      if ((ch === '&' || ch === '|') && script[i + 1] === ch) i++;
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

/** Shell-like word split (quotes stripped, no expansion). */
export function words(segment: string): string[] {
  const out: string[] = [];
  for (const m of segment.matchAll(/"([^"]*)"|'([^']*)'|(\S+)/g)) out.push(m[1] ?? m[2] ?? m[3]!);
  return out;
}

type Parsed =
  | { kind: 'none' }
  | { kind: 'npm-run'; script: string }
  | { kind: 'file'; runner: string; file: string }
  | { kind: 'bin'; cmd: string }
  | { kind: 'opaque' };

/** What one command segment runs. */
export function parseSegment(segment: string): Parsed {
  let w = words(segment);
  // Leading `VAR=value` assignments and env wrappers (`cross-env NODE_ENV=x …`).
  for (;;) {
    while (w.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(w[0]!)) w = w.slice(1);
    if (w.length && ENV_WRAPPERS.has(w[0]!)) {
      w = w.slice(1);
      continue;
    }
    break;
  }
  const head = w[0];
  if (!head) return { kind: 'none' };
  if (NON_JS_COMMANDS.has(head)) return { kind: 'none' };
  if (PACKAGE_MANAGERS.has(head)) {
    const sub = w[1];
    if (sub === 'run' || sub === 'run-script') return w[2] ? { kind: 'npm-run', script: w[2] } : { kind: 'opaque' };
    if (head === 'npm' && (sub === 'start' || sub === 'test')) return { kind: 'npm-run', script: sub };
    if (sub === 'exec' || sub === 'x' || sub === 'dlx') return w[2] ? parseSegment(w.slice(2).join(' ')) : { kind: 'opaque' };
    if (head !== 'npm' && sub && !sub.startsWith('-') && !['install', 'add', 'remove', 'i', 'ci'].includes(sub)) {
      // `yarn build` / `pnpm build` run a script of that name, or a bin.
      return { kind: 'npm-run', script: sub };
    }
    return { kind: 'none' };
  }
  if (head === 'npx' || head === 'pnpx') {
    const rest = w.slice(1).filter((x) => !x.startsWith('-'));
    return rest[0] ? parseSegment(rest.join(' ')) : { kind: 'opaque' };
  }
  if (head === 'npm-run-all' || head === 'run-s' || head === 'run-p' || head === 'concurrently') return { kind: 'opaque' };
  const runner = path.basename(head);
  if (FILE_RUNNERS.has(runner)) {
    for (let i = 1; i < w.length; i++) {
      const a = w[i]!;
      if (RUNNER_FLAGS_WITH_VALUE.has(a)) {
        i++;
        continue;
      }
      if (a.startsWith('-')) continue;
      return { kind: 'file', runner, file: a };
    }
    return { kind: 'opaque' }; // `node -e '…'`, a REPL
  }
  if (head.startsWith('./node_modules/.bin/') || head.startsWith('node_modules/.bin/')) return { kind: 'bin', cmd: path.basename(head) };
  if (head.startsWith('./') || head.startsWith('/') || head.includes('/')) return { kind: 'opaque' };
  return { kind: 'bin', cmd: head };
}

const EXTS = ['', '.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.jsx', '.tsx'];

async function resolveFile(projectRoot: string, spec: string): Promise<string | undefined> {
  const base = path.resolve(projectRoot, spec);
  for (const c of [...EXTS.map((e) => base + e), ...['index.js', 'index.ts', 'index.mjs'].map((i) => path.join(base, i))]) {
    try {
      if ((await fs.stat(c)).isFile()) return canonicalPath(c);
    } catch {
      /* next */
    }
  }
  return undefined;
}

/** A `node_modules/.bin` command → its package and bin file. */
async function resolveBin(projectRoot: string, cmd: string): Promise<{ pkg: string; file: string } | undefined> {
  try {
    const file = await fs.realpath(path.join(projectRoot, 'node_modules', '.bin', cmd));
    const pkg = packageOfFile(file);
    if (pkg !== APP_FILES) return { pkg, file };
  } catch {
    /* no shim */
  }
  // No `.bin` shim (a partial install): a package of that name with a `bin` field.
  try {
    const dir = path.join(projectRoot, 'node_modules', cmd);
    const pj = JSON.parse(await fs.readFile(path.join(dir, 'package.json'), 'utf8')) as { bin?: string | Record<string, string> };
    const rel = typeof pj.bin === 'string' ? pj.bin : pj.bin?.[cmd];
    if (rel) return { pkg: cmd, file: await canonicalPath(path.join(dir, rel)) };
  } catch {
    /* not a package */
  }
  return undefined;
}

const LISTEN_RE = /\.listen\s*\(|\bcreateServer\s*\(|\bDeno\.serve\s*\(|\bBun\.serve\s*\(/;
const DEPLOY_FILES = ['Dockerfile', 'Procfile', 'docker-compose.yml', 'docker-compose.yaml', 'compose.yml', 'compose.yaml', 'fly.toml', 'app.yaml'];

/** Why a node-script context looks like a server, or undefined. */
async function serverLikeReason(projectRoot: string, ctx: ScriptContext): Promise<string | undefined> {
  for (const f of ctx.entries) {
    try {
      const text = await fs.readFile(f, 'utf8');
      if (LISTEN_RE.test(text)) return `${path.relative(projectRoot, f)} listens on a port`;
    } catch {
      /* unreadable */
    }
  }
  const entryRel = ctx.entries.map((f) => path.relative(projectRoot, f));
  let names: string[] = [];
  try {
    names = await fs.readdir(projectRoot);
  } catch {
    return undefined;
  }
  for (const name of names) {
    if (!DEPLOY_FILES.includes(name) && !/^Dockerfile\./.test(name)) continue;
    let text = '';
    try {
      text = await fs.readFile(path.join(projectRoot, name), 'utf8');
    } catch {
      continue;
    }
    const runsScript = new RegExp(`(?:npm|yarn|pnpm)\\s+(?:run\\s+)?${ctx.name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\w:-])`).test(text) ||
      (ctx.name === 'start' && /\bnpm\s+start\b/.test(text));
    if (runsScript || entryRel.some((r) => text.includes(r))) return `${name} runs it`;
  }
  return undefined;
}

/**
 * The script contexts of a project. `runtimeScripts` names scripts that run in
 * production (a custom server): their entries are returned as runtime entries
 * and they are NOT contexts. `start` is never a context either — it is already
 * an app-runtime fallback entry (`resolveDeclaredEntry`).
 */
export async function detectScriptContexts(
  projectPath: string,
  opts: { runtimeScripts?: string[]; installed?: Set<string> } = {},
): Promise<ScriptDetection> {
  const projectRoot = await canonicalPath(projectPath);
  const out: ScriptDetection = { contexts: [], runtimeEntries: [], warnings: [] };
  let scripts: Record<string, string> = {};
  try {
    const pj = JSON.parse(await fs.readFile(path.join(projectRoot, 'package.json'), 'utf8')) as { scripts?: Record<string, unknown> };
    for (const [k, v] of Object.entries(pj.scripts ?? {})) if (typeof v === 'string') scripts[k] = v;
  } catch {
    return out;
  }
  const runtime = new Set(opts.runtimeScripts ?? []);
  for (const r of runtime) if (!(r in scripts)) out.warnings.push(`--runtime-scripts names "${r}", which package.json does not define.`);
  const installed = opts.installed;
  const seen = new Set<string>();

  const visit = async (name: string, via: string[]): Promise<void> => {
    if (via.includes(name)) return; // a cycle
    const script = scripts[name];
    if (script === undefined) return;
    for (const segment of splitSegments(script)) {
      const p = parseSegment(segment);
      if (p.kind === 'none') continue;
      if (p.kind === 'npm-run') {
        if (p.script in scripts) await visit(p.script, [...via, name]);
        else {
          // `yarn webpack` with no such script runs the bin of that name.
          const bin = await resolveBin(projectRoot, p.script);
          if (bin) await add(name, segment, via, { kind: 'bin', cmd: p.script });
        }
        continue;
      }
      await add(name, segment, via, p);
    }
  };

  const add = async (name: string, segment: string, via: string[], p: Parsed): Promise<void> => {
    const key = `${name}\u0000${segment}`;
    if (seen.has(key)) return;
    seen.add(key);
    const isRuntime = runtime.has(name) || via.some((v) => runtime.has(v));
    if (p.kind === 'file') {
      const file = await resolveFile(projectRoot, p.file);
      if (!file) {
        out.contexts.push({ name, command: segment, kind: 'opaque', entries: [], ...(via.length ? { via } : {}) });
        return;
      }
      if (isRuntime) {
        out.runtimeEntries.push(file);
        return;
      }
      const ctx: ScriptContext = { name, command: segment, kind: 'node-script', entries: [file], ...(via.length ? { via } : {}) };
      const server = await serverLikeReason(projectRoot, ctx);
      if (server) {
        ctx.serverLike = server;
        out.warnings.push(
          `Script "${name}" looks like a server (${server}). If it runs in production, list it in ` +
            `--runtime-scripts (or the project's runtime scripts) so it is analysed as app runtime.`,
        );
      }
      out.contexts.push(ctx);
      return;
    }
    if (p.kind === 'bin') {
      const bin = await resolveBin(projectRoot, p.cmd);
      if (!bin) {
        out.contexts.push({ name, command: segment, kind: 'opaque', entries: [], ...(via.length ? { via } : {}) });
        return;
      }
      if (isRuntime) {
        out.warnings.push(`--runtime-scripts: "${name}" runs the ${bin.pkg} command, not a project file — it stays a script context.`);
      }
      const configNamed = installed ? [...(await configNamesIn(projectRoot, installed, TOOL_CONFIGS[bin.pkg]))].sort() : [];
      out.contexts.push({
        name,
        command: segment,
        kind: 'bin',
        entries: [bin.file],
        binPackage: bin.pkg,
        ...(configNamed.length ? { configNamed } : {}),
        ...(via.length ? { via } : {}),
      });
      return;
    }
    out.contexts.push({ name, command: segment, kind: 'opaque', entries: [], ...(via.length ? { via } : {}) });
  };

  for (const name of Object.keys(scripts).sort()) {
    if (name === 'start' && !runtime.has('start')) continue;
    await visit(name, []);
  }
  // A script reached through `npm run` from another is listed once, under its own name.
  const unique = new Map<string, ScriptContext>();
  for (const c of out.contexts) {
    const k = `${c.name}\u0000${c.command}`;
    const prev = unique.get(k);
    if (!prev || (prev.via?.length ?? 0) > (c.via?.length ?? 0)) unique.set(k, c);
  }
  out.contexts = [...unique.values()].sort((a, b) => a.name.localeCompare(b.name) || a.command.localeCompare(b.command));
  out.runtimeEntries = [...new Set(out.runtimeEntries)];
  return out;
}

/** One context's verdict for one advisory (additive to the app-runtime finding). */
export interface FindingContext {
  /** `script:<name>`. */
  context: string;
  command: string;
  kind: ScriptContextKind;
  /** `reachable` only from phase B (a traced path from the script's entry). */
  verdict: 'reachable' | 'not-reachable' | 'unknown';
  reason: string;
  unknownReason?: UnknownReason;
  provedBy?: 'static-load' | 'api-absence' | 'binding-absence';
  /** Which pass decided: A = static load closure only; B = a Jelly pass rooted at the script. */
  phase?: 'A' | 'B';
  /** Set when the context is deliberately NOT analysed further, with why (never silent). */
  notAnalysed?: string;
  /** Phase B: the path from the script's entry to the vulnerable call. */
  evidencePath?: { file: string; line?: number; name?: string }[];
  /** Phase B: data flow from the script's own inputs, with who controls each kind. */
  taint?: { status: string; sourceKinds?: string[]; trust?: string[] };
}

/** The report-level description of a context. */
export interface ReportContext {
  name: string;
  command: string;
  kind: ScriptContextKind;
  entry?: string;
  binPackage?: string;
  configNamed?: string[];
  via?: string[];
  serverLike?: string;
  closure?: { bounded: boolean; files: number; packages: number };
}

export interface ScriptAnalysis {
  projectRoot: string;
  contexts: { ctx: ScriptContext; closure?: LoadClosure }[];
  warnings: string[];
  runtimeEntries: string[];
}

/** Detect the contexts and compute each one's load closure, probed for `specs`. */
export async function analyzeScriptContexts(
  projectPath: string,
  specs: VulnerableFunctionSpec[],
  opts: { runtimeScripts?: string[]; installed?: Set<string> } = {},
): Promise<ScriptAnalysis> {
  const projectRoot = await canonicalPath(projectPath);
  const det = await detectScriptContexts(projectRoot, opts);
  const apiProbe = apiProbeFor(specs);
  const contexts: ScriptAnalysis['contexts'] = [];
  for (const ctx of det.contexts) {
    if (ctx.entries.length === 0) {
      contexts.push({ ctx });
      continue;
    }
    contexts.push({ ctx, closure: await computeLoadClosure(ctx.entries, projectRoot, { apiProbe }) });
  }
  return { projectRoot, contexts, warnings: det.warnings, runtimeEntries: det.runtimeEntries };
}

export function reportContexts(a: ScriptAnalysis): ReportContext[] {
  return a.contexts.map(({ ctx, closure }) => ({
    name: ctx.name,
    command: ctx.command,
    kind: ctx.kind,
    ...(ctx.entries[0] ? { entry: path.relative(a.projectRoot, ctx.entries[0]) } : {}),
    ...(ctx.binPackage ? { binPackage: ctx.binPackage } : {}),
    ...(ctx.configNamed ? { configNamed: ctx.configNamed } : {}),
    ...(ctx.via ? { via: ctx.via } : {}),
    ...(ctx.serverLike ? { serverLike: ctx.serverLike } : {}),
    ...(closure ? { closure: { bounded: closure.bounded, files: closure.filesWalked, packages: closure.loadedPackages.size } } : {}),
  }));
}

/** The verdict of one advisory in one context. */
export function contextVerdict(entry: ScriptAnalysis['contexts'][number], spec: VulnerableFunctionSpec, root: string): FindingContext {
  const { ctx, closure } = entry;
  const head: Pick<FindingContext, 'context' | 'command' | 'kind'> = { context: `script:${ctx.name}`, command: ctx.command, kind: ctx.kind };
  const label = `\`npm run ${ctx.name}\``;
  const pkg = spec.package;
  if (!closure) {
    return {
      ...head,
      verdict: 'unknown',
      reason: `${label} runs \`${ctx.command}\`, which this pass cannot follow to a JavaScript entry: whether it loads "${pkg}" is not known.`,
      unknownReason: { cause: 'dynamic-load-possible', nextStep: `Check what \`${ctx.command}\` runs; if it is a node script, invoke it as \`node <file>\`.` },
    };
  }
  const entryRel = path.relative(root, ctx.entries[0]!);
  if (ctx.binPackage === pkg) {
    return {
      ...head,
      verdict: 'unknown',
      notAnalysed: "the package's own command",
      reason: `Not analysed: the package's own command. ${label} runs "${pkg}" itself (${entryRel}), so the package runs; whether its vulnerable code path runs depends on how the command is used and configured.`,
      unknownReason: { cause: 'called-in-dependency', nextStep: `Check the advisory's conditions against how \`${ctx.command}\` is invoked and configured.` },
    };
  }
  if (ctx.configNamed?.includes(pkg)) {
    return {
      ...head,
      verdict: 'unknown',
      reason: `${label} runs ${ctx.binPackage}, whose config names "${pkg}" by string: the tool loads it by name and calls it. Not analysed without a call graph (phase A).`,
      unknownReason: { cause: 'called-in-dependency', nextStep: `Check how ${ctx.binPackage} uses "${pkg}" against the advisory's conditions.` },
    };
  }
  if (!closure.loadedPackages.has(pkg)) {
    if (closure.bounded) {
      return {
        ...head,
        verdict: 'not-reachable',
        provedBy: 'static-load',
        reason: `${label} cannot load "${pkg}": the static load closure from ${entryRel} (${closure.filesWalked} files) is bounded and does not contain it.`,
      };
    }
    return {
      ...head,
      verdict: 'unknown',
      reason: `${label} does not load "${pkg}" statically, but its load closure from ${entryRel} has dynamic loads (${closure.externalDynamicSites} external), so it could.`,
      unknownReason: { cause: 'dynamic-load-possible', nextStep: `Inspect the dynamic loads under ${entryRel}.` },
    };
  }
  const absence = proveApiAbsent(spec, closure.apiUsage, closure.bounded);
  if (absence.kind === 'proven') {
    return {
      ...head,
      verdict: 'not-reachable',
      provedBy: absence.by,
      reason:
        `${label} loads "${pkg}" (from ${entryRel}), but its vulnerable API cannot be called there: ` +
        (absence.bindings.length ? `no binding is ${absence.bindings.join('; ')}` : '') +
        (absence.bindings.length && absence.names.length ? ', and ' : '') +
        (absence.names.length ? `${absence.names.map((n) => `\`${n}\``).join(', ')} spelled nowhere that could call it` : '') +
        ` (${absence.by} proof over ${absence.filesScanned} files).`,
    };
  }
  return {
    ...head,
    verdict: 'unknown',
    reason:
      `${label} loads "${pkg}" (from ${entryRel}). Whether it calls the vulnerable API is not analysed without a call graph (phase A)` +
      (absence.kind === 'blocked' ? `; the static scan could not rule it out: ${absence.blocker}.` : '.'),
    unknownReason: { cause: 'loaded-no-match', nextStep: `Read ${entryRel} for calls of the vulnerable API.` },
  };
}

/**
 * The contexts of one advisory: every context, but only when at least one of
 * them does NOT prove the package unreachable — a finding that no script can
 * reach carries nothing (the report still lists every context).
 */
export function findingContexts(a: ScriptAnalysis, spec: VulnerableFunctionSpec): FindingContext[] | undefined {
  const all = a.contexts.map((e) => contextVerdict(e, spec, a.projectRoot));
  return all.some((c) => c.verdict !== 'not-reachable') ? all : undefined;
}

/** One advisory exposed in at least one script (the CLI summary's npm-scripts block). */
export interface ScriptExposure {
  package: string;
  advisoryId: string;
  /** The app-runtime verdict, for contrast. */
  appVerdict: string;
  contexts: FindingContext[];
}

/**
 * Attach the contexts to a report, in place: `report.contexts` lists every
 * context; a finding whose APP-RUNTIME verdict is `not-reachable` or `unknown`
 * gets `contexts` when a script does not prove the package unreachable. A
 * `reachable`/`used-in-app` finding is already exposed at runtime and carries
 * none. The app-runtime verdict itself is never touched. Returns the exposures
 * for the summary.
 */
export function attachScriptContexts(
  report: {
    findings: { package: string; advisoryId: string; verdict: string; contexts?: FindingContext[] }[];
    contexts?: ReportContext[];
    scriptWarnings?: string[];
  },
  a: ScriptAnalysis,
  specs: VulnerableFunctionSpec[],
): ScriptExposure[] {
  report.contexts = reportContexts(a);
  if (a.warnings.length) report.scriptWarnings = a.warnings;
  const bySpec = new Map(specs.map((s) => [`${s.package}\u0000${s.advisoryId}`, s]));
  const out: ScriptExposure[] = [];
  for (const f of report.findings) {
    if (f.verdict !== 'not-reachable' && f.verdict !== 'unknown') continue;
    // An advisory without a spec (the web lists every OSV advisory of a dev-only
    // package) is checked at package level: loaded or not.
    const spec =
      bySpec.get(`${f.package}\u0000${f.advisoryId}`) ??
      ({ advisoryId: f.advisoryId, aliases: [], package: f.package, versionRange: '*', apiPattern: `import <${f.package}>` } as VulnerableFunctionSpec);
    const fc = findingContexts(a, spec);
    if (!fc) continue;
    f.contexts = fc;
    out.push({ package: f.package, advisoryId: f.advisoryId, appVerdict: f.verdict, contexts: fc });
  }
  return out;
}
