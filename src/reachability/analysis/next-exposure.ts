import { promises as fs } from 'node:fs';
import path from 'node:path';
import { workspaceRootOf } from '../../util/report-paths.js';
import { readNextConfig, NEXT_CONFIG_FILES, type ConfigValue, type NextConfig } from './next-config.js';
import { babelPluginUsesEvaluate, type BabelExposure } from './babel-exposure.js';
import { isEdge, runtimeUndecided, segmentRuntime } from './next-segment-runtime.js';
import { versionFactsFor, type ExposureWhen, type VersionFacts } from './exposure-version-facts.js';
import { isNextMiddlewareFile } from '../entrypoints/next-root-files.js';
import { astOf, carrier, cookieUse, forwardedFetch, isLocalSpecifier, redirectSite } from './next-exposure-ast.js';

/**
 * Next.js EXPOSURE checks (Part 1 of the 2026-12-07 round).
 *
 * Most `next` advisories are triggered by the framework handling a request, so
 * the question the call graph cannot answer — "does my app call it?" — is the
 * wrong one. The useful one is "is the vulnerable FEATURE enabled and exposed
 * in this project?". Each detector answers for one feature, from the project's
 * files and its statically-read `next.config`:
 *
 *   exposed      the feature is on, with the evidence (file, line, config key);
 *   not-exposed  it is off, with the evidence of absence;
 *   unknown      it cannot be decided: a computed config, a file that could
 *                not be read, a condition this pass does not model.
 *
 * Detection of PRESENCE is deliberately loose (a text match counts), because
 * over-detecting only ever yields `exposed`. `not-exposed` is claimed only
 * when the scan was complete and the config key is a literal. The verdict is
 * never changed here: exposure is an additive field on the finding.
 */

export type ExposureOutcome = 'exposed' | 'not-exposed' | 'unknown';

export interface ExposureEvidence {
  file?: string;
  line?: number;
  /** A `next.config` key path, when the evidence is a config value. */
  key?: string;
  note: string;
}

export interface FeatureResult {
  id: ExposureFeature;
  outcome: ExposureOutcome;
  evidence: ExposureEvidence[];
}

/** The spec's `exposure` field. */
export interface ExposureSpec {
  /** Every listed feature must be exposed. */
  all?: ExposureFeature[];
  /** At least one must be exposed. */
  any?: ExposureFeature[];
  /** Conditions only the deployment knows; never decided from code. */
  host?: HostCondition[];
  /** Version-dependent facts per feature (`exposure-version-facts.ts`). Without them such a feature reads unknown. */
  when?: ExposureWhen;
}

export interface FindingExposure {
  outcome: ExposureOutcome;
  features: FeatureResult[];
  hostConditions?: HostCondition[];
  reason: string;
}

export const EXPOSURE_FEATURES = [
  'image-optimizer',
  'remote-images',
  'middleware',
  'middleware-redirect',
  'middleware-dynamic-route',
  'server-actions',
  'edge-server-action',
  'unpinned-host',
  'app-router',
  'pages-router',
  'ppr',
  'use-cache',
  'root-params',
  'rewrite-external',
  'rewrite-dynamic-host',
  'dev-server-in-production',
  'allowed-dev-origins',
  'self-hosted-node-server',
  'csp-nonce',
  'metadata-image-dynamic-params',
  'webpack-build',
  'turbopack-build',
  'before-interactive-script',
  'server-fetch-with-body',
  'pages-ssg',
  'root-catch-all',
  'i18n',
  'i18n-single-locale',
  'edge-cookies',
  'route-forwards-fetch',
  'node-image-response',
  'windows-host',
  // Not Next.js: a configured Babel plugin calls path.evaluate*() (the @babel/traverse advisory's condition).
  'babel-plugin-uses-evaluate',
] as const;
export type ExposureFeature = (typeof EXPOSURE_FEATURES)[number];

export const HOST_CONDITIONS = ['self-hosted', 'shared-cache', 'glibc-linux', 'minimal-mode', 'http1-pipelining-proxy'] as const;
export type HostCondition = (typeof HOST_CONDITIONS)[number];

export interface ExposureOptions {
  /** How the app is deployed. Default `self-hosted` (the conservative reading). */
  deployment?: 'self-hosted' | 'managed';
  /** The production host's OS, when declared. */
  hostOs?: 'windows' | 'linux' | 'macos';
  /** package.json scripts that run in production (`--runtime-scripts`). */
  runtimeScripts?: string[];
  /** Extra source files that are part of the app (private packages under `--app-packages`). */
  extraFiles?: string[];
}

interface SourceFile {
  /** Project-relative, POSIX separators. */
  rel: string;
  text: string;
}

/** Everything the detectors read, gathered once per project. */
export interface NextFacts {
  /** Computed once per project by `collectNextFacts` (it reads the Babel config and the plugins it names). */
  babelEvaluate: BabelExposure;
  root: string;
  config: NextConfig;
  files: SourceFile[];
  /** False when the walk hit its cap or a file could not be read: absence proves nothing. */
  scanComplete: boolean;
  scripts: Record<string, string>;
  deployFiles: { name: string; text: string }[];
  nextVersion?: string;
  /** Other directories below the root holding their own `next.config.*` (a monorepo of apps). */
  otherNextRoots: string[];
  options: ExposureOptions;
}

const SOURCE_EXT = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.mts', '.cts']);
const SKIP_DIRS = new Set(['node_modules', '.next', 'dist', 'build', 'out', 'coverage', '.git', '.turbo', '.vercel']);
const MAX_FILES = 20000;
const DEPLOY_FILES = ['Dockerfile', 'Procfile', 'docker-compose.yml', 'docker-compose.yaml', 'compose.yml', 'compose.yaml', 'fly.toml', 'app.yaml'];

export async function collectNextFacts(projectPath: string, options: ExposureOptions = {}): Promise<NextFacts> {
  const root = path.resolve(projectPath);
  const files: SourceFile[] = [];
  const otherNextRoots: string[] = [];
  let scanComplete = true;
  const walk = async (dir: string, depth: number): Promise<void> => {
    let entries;
    try {
      entries = await fs.readdir(dir, { withFileTypes: true });
    } catch {
      scanComplete = false;
      return;
    }
    for (const e of entries) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name) || (e.name.startsWith('.') && e.name !== '.')) continue;
        await walk(full, depth + 1);
        continue;
      }
      if (depth > 0 && NEXT_CONFIG_FILES.includes(e.name)) otherNextRoots.push(path.relative(root, dir));
      if (!SOURCE_EXT.has(path.extname(e.name)) || e.name.endsWith('.d.ts')) continue;
      if (files.length >= MAX_FILES) {
        scanComplete = false;
        return;
      }
      try {
        files.push({ rel: path.relative(root, full).split(path.sep).join('/'), text: await fs.readFile(full, 'utf8') });
      } catch {
        scanComplete = false;
      }
    }
  };
  await walk(root, 0);
  for (const f of options.extraFiles ?? []) {
    const rel = path.relative(root, f).split(path.sep).join('/');
    if (files.some((x) => x.rel === rel)) continue;
    try {
      files.push({ rel, text: await fs.readFile(f, 'utf8') });
    } catch {
      scanComplete = false;
    }
  }
  let scripts: Record<string, string> = {};
  try {
    const pj = JSON.parse(await fs.readFile(path.join(root, 'package.json'), 'utf8'));
    for (const [k, v] of Object.entries(pj.scripts ?? {})) if (typeof v === 'string') scripts[k] = v;
  } catch {
    scripts = {};
  }
  const deployFiles: NextFacts['deployFiles'] = [];
  try {
    for (const name of await fs.readdir(root)) {
      if (!DEPLOY_FILES.includes(name) && !/^Dockerfile\./.test(name)) continue;
      try {
        deployFiles.push({ name, text: await fs.readFile(path.join(root, name), 'utf8') });
      } catch {
        /* unreadable deploy file: ignored */
      }
    }
  } catch {
    /* unreadable root */
  }
  // In a workspace `next` is usually hoisted: look up to the workspace root, no further.
  let nextVersion: string | undefined;
  const top = workspaceRootOf(root);
  for (let dir = root; nextVersion === undefined; ) {
    try {
      nextVersion = JSON.parse(await fs.readFile(path.join(dir, 'node_modules', 'next', 'package.json'), 'utf8')).version;
    } catch {
      const up = path.dirname(dir);
      if (dir === top || up === dir || !dir.startsWith(top)) break;
      dir = up;
    }
  }
  return { babelEvaluate: await babelPluginUsesEvaluate(root), root, config: await readNextConfig(root), files, scanComplete, scripts, deployFiles, ...(nextVersion ? { nextVersion } : {}), otherNextRoots, options };
}

// ---- helpers -----------------------------------------------------------------------------------------

const res = (id: ExposureFeature, outcome: ExposureOutcome, ...evidence: ExposureEvidence[]): FeatureResult => ({ id, outcome, evidence });

/** The line of a file's runtime export, for evidence. */
function runtimeLine(text: string): number | undefined {
  const r = segmentRuntime(text);
  return 'line' in r ? r.line : undefined;
}

function lineAt(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) line++;
  return line;
}

/** Files whose text matches, as evidence (first hit per file, a few files). */
function grep(facts: NextFacts, re: RegExp, note: string, where?: (f: SourceFile) => boolean): ExposureEvidence[] {
  const out: ExposureEvidence[] = [];
  for (const f of facts.files) {
    if (where && !where(f)) continue;
    const m = re.exec(f.text);
    if (m) out.push({ file: f.rel, line: lineAt(f.text, m.index), note });
    if (out.length >= 3) break;
  }
  return out;
}

const cfgEv = (facts: NextFacts, key: string, v: ConfigValue, note: string): ExposureEvidence => ({
  ...(facts.config.file ? { file: facts.config.file } : {}),
  ...('line' in v && v.line ? { line: v.line } : {}),
  key,
  note,
});

const unreadable = (facts: NextFacts, id: ExposureFeature): FeatureResult =>
  res(id, 'unknown', { ...(facts.config.file ? { file: facts.config.file } : {}), note: `next.config is not statically readable: ${facts.config.why ?? 'unknown reason'}` });

/** Absence of a text match proves the feature absent only when the scan saw every file. */
const absent = (facts: NextFacts, id: ExposureFeature, note: string): FeatureResult =>
  facts.scanComplete ? res(id, 'not-exposed', { note: `${note} (${facts.files.length} source files scanned)` }) : res(id, 'unknown', { note: `${note}, but the source scan was incomplete` });

/**
 * A directive is a STATEMENT of a directive prologue, read from the AST: the
 * string in a comment or in another string is not one (the corpus's "no server
 * action" case says `'use server'` in a comment), and a directive followed by a
 * comment, preceded by one or behind a BOM is one. The text is only a
 * pre-filter for what to parse. A file that spells the directive and does not
 * parse decides nothing.
 */
function directiveSites(facts: NextFacts, mention: RegExp, is: (value: string) => boolean, note: string): { ev: ExposureEvidence[]; undecided?: SourceFile } {
  const ev: ExposureEvidence[] = [];
  let undecided: SourceFile | undefined;
  for (const f of facts.files) {
    if (!mention.test(f.text)) continue;
    const a = astOf(f);
    if (!a.parsed) {
      undecided ??= f;
      continue;
    }
    const d = a.directives.find((x) => is(x.value));
    if (d && ev.length < 3) ev.push({ file: f.rel, line: d.line, note });
  }
  return { ev, ...(undecided ? { undecided } : {}) };
}
const useServer = (f: NextFacts) => directiveSites(f, /use server/, (v) => v === 'use server', "a 'use server' directive");
const useCache = (f: NextFacts) => directiveSites(f, /use cache/, (v) => v === 'use cache' || v.startsWith('use cache:'), "a 'use cache' directive");
const directiveResult = (f: NextFacts, id: ExposureFeature, d: ReturnType<typeof directiveSites>, name: string): FeatureResult =>
  d.ev.length ? res(id, 'exposed', ...d.ev) : d.undecided ? res(id, 'unknown', { file: d.undecided.rel, note: `the file spells '${name}' and could not be parsed` }) : absent(f, id, `no '${name}' directive`);

/** Server code of the app, as far as a path can tell: not a root config file, not a test, not a story. */
const notAppCode = (f: SourceFile) => /^[^/]+\.config\.[cm]?[jt]s$/.test(f.rel) || /(?:^|\/)(?:__tests__|__mocks__|e2e|cypress|tests?)\/|\.(?:test|spec|stories)\.[cm]?[jt]sx?$/.test(f.rel);

const underApp = (f: SourceFile) => /^(src\/)?app\//.test(f.rel);
const underPages = (f: SourceFile) => /^(src\/)?pages\//.test(f.rel);
// The shared matcher (`entrypoints/next-root-files.ts`): `middleware.*` / `proxy.*` at the root or in src/.
const isMiddlewareFile = (f: SourceFile) => isNextMiddlewareFile(f.rel);


/** `rewrites()` / `redirects()` entries, flattened; undefined when not evaluable. */
function routeRules(facts: NextFacts, key: 'rewrites' | 'redirects'): { rules: { destination?: unknown }[]; value: ConfigValue } | { value: ConfigValue } {
  const v = facts.config.get(key);
  if (v.kind !== 'literal') return { value: v };
  const val = v.value as unknown;
  const lists = Array.isArray(val) ? [val] : val && typeof val === 'object' ? Object.values(val as Record<string, unknown>).filter(Array.isArray) : [];
  return { rules: (lists as unknown[][]).flat() as { destination?: unknown }[], value: v };
}

/** The production start commands this project shows: `start`, runtime scripts, deploy files. */
function productionCommands(facts: NextFacts): { text: string; where: string }[] {
  const out: { text: string; where: string }[] = [];
  const expand = (name: string, seen: Set<string>): string => {
    const s = facts.scripts[name];
    if (s === undefined || seen.has(name)) return '';
    seen.add(name);
    return s.replace(/\b(?:npm|yarn|pnpm)\s+(?:run\s+)?([\w:.-]+)/g, (all, ref: string) => (facts.scripts[ref] !== undefined ? `${all} [= ${expand(ref, seen)}]` : all));
  };
  for (const name of ['start', ...(facts.options.runtimeScripts ?? [])]) {
    if (facts.scripts[name] !== undefined) out.push({ text: expand(name, new Set()), where: `package.json script "${name}"` });
  }
  for (const d of facts.deployFiles) {
    // The exec form (`CMD ["npm", "run", "dev"]`, a compose `command: ['yarn', 'dev']`) is the same command, spelled as a list.
    const shell = d.text.replace(/\[\s*(?:"[^"\n]*"|'[^'\n]*')(?:\s*,\s*(?:"[^"\n]*"|'[^'\n]*'))*\s*,?\s*\]/g, (list) => [...list.matchAll(/"([^"\n]*)"|'([^'\n]*)'/g)].map((m) => m[1] ?? m[2] ?? '').join(' '));
    const text = shell.replace(/\b(?:npm|yarn|pnpm)\s+(?:run\s+)?([\w:.-]+)/g, (all, ref: string) => (facts.scripts[ref] !== undefined ? `${all} [= ${expand(ref, new Set())}]` : all));
    out.push({ text, where: d.name });
  }
  return out;
}

// ---- detectors -----------------------------------------------------------------------------------------

/** `v` holds the version facts the SPEC states for the installed version. A detector never compares a version. */
type Detector = (facts: NextFacts, v: VersionFacts) => FeatureResult;

const DETECTORS: Record<ExposureFeature, Detector> = {
  'image-optimizer': (f, v) => {
    const id = 'image-optimizer';
    if (f.config.status === 'unreadable') return unreadable(f, id);
    const out = f.config.get('output');
    const un = f.config.get('images.unoptimized');
    const loader = f.config.get('images.loader');
    // A non-default loader has gated the endpoint since the optimizer exists (10.0.0).
    if (loader.kind === 'literal' && loader.value !== 'default' && loader.value !== undefined)
      return res(id, 'not-exposed', cfgEv(f, 'images.loader', loader, `images.loader: '${String(loader.value)}' — the built-in optimizer is not used`));
    // Whether the other two switches reach the endpoint depends on the release
    // (version facts, from the spec). Not honoured → the option is set but
    // /_next/image is still served.
    const ignored: ExposureEvidence[] = [];
    for (const [key, value, on, fact, why] of [
      ['output', out, out.kind === 'literal' && out.value === 'export', 'export-disables-optimizer', "output: 'export' — a static export has no /_next/image endpoint"],
      ['images.unoptimized', un, un.kind === 'literal' && un.value === true, 'unoptimized-disables-optimizer', 'images.unoptimized: true — /_next/image is not served (404)'],
    ] as const) {
      if (!on) continue;
      const honoured = v.get(fact);
      if (typeof honoured !== 'boolean') return res(id, 'unknown', cfgEv(f, key, value, `${key} is set, but ${v.missing(fact)}`));
      if (honoured) return res(id, 'not-exposed', cfgEv(f, key, value, why));
      ignored.push(cfgEv(f, key, value, `${key} is set, but next ${v.installed} still serves /_next/image (the switch does not reach the endpoint in this release)`));
    }
    for (const [k, cv] of [['output', out], ['images.unoptimized', un], ['images.loader', loader]] as const)
      if (cv.kind === 'non-literal') return res(id, 'unknown', cfgEv(f, k, cv, `${k} is not a literal`));
    if (ignored.length) return res(id, 'exposed', ...ignored);
    return res(id, 'exposed', {
      ...(f.config.file ? { file: f.config.file } : {}),
      note: 'the default image loader serves /_next/image (no images.unoptimized, no custom loader, no static export) — whether or not the app uses next/image',
    });
  },
  'remote-images': (f) => {
    const id = 'remote-images';
    if (f.config.status === 'unreadable') return unreadable(f, id);
    const ev: ExposureEvidence[] = [];
    for (const k of ['images.remotePatterns', 'images.domains']) {
      const v = f.config.get(k);
      if (v.kind === 'non-literal') return res(id, 'unknown', cfgEv(f, k, v, `${k} is not a literal`));
      if (v.kind === 'literal' && Array.isArray(v.value) && v.value.length > 0) ev.push(cfgEv(f, k, v, `${k} allows ${v.value.length} remote source(s)`));
    }
    return ev.length ? res(id, 'exposed', ...ev) : res(id, 'not-exposed', { ...(f.config.file ? { file: f.config.file } : {}), note: 'no images.remotePatterns / images.domains: remote images are not optimized' });
  },
  middleware: (f) => {
    const mw = f.files.filter(isMiddlewareFile);
    if (mw.length) return res('middleware', 'exposed', ...mw.map((m) => ({ file: m.rel, note: 'middleware / proxy file' })));
    return absent(f, 'middleware', 'no middleware.* / proxy.* at the project root or in src/');
  },
  'middleware-redirect': (f) => {
    const id = 'middleware-redirect';
    const mw = f.files.filter(isMiddlewareFile);
    if (!mw.length) return absent(f, id, 'no middleware / proxy file');
    let unparsed: SourceFile | undefined;
    for (const m of mw) {
      const a = astOf(m);
      if (!a.parsed) {
        const hit = /\.redirect\s*\(/.exec(m.text);
        if (hit) return res(id, 'exposed', { file: m.rel, line: lineAt(m.text, hit.index), note: 'the middleware returns a redirect' });
        unparsed ??= m;
        continue;
      }
      const hit = redirectSite(a);
      if (hit) return res(id, 'exposed', { file: m.rel, line: hit.line, note: hit.note });
    }
    if (unparsed) return res(id, 'unknown', { file: unparsed.rel, note: 'the middleware file could not be parsed' });
    // Any module that is not Next itself may issue the redirect: a local helper, an alias, a package (an auth wrapper).
    for (const m of mw) {
      const via = carrier(astOf(m));
      if (via) return res(id, 'unknown', { file: m.rel, line: via.line, note: `no redirect in the middleware file itself, but it imports ${via.note}, which may issue one` });
    }
    return res(id, 'not-exposed', { file: mw[0]!.rel, note: 'the middleware never calls .redirect() and imports nothing that could' });
  },
  'middleware-dynamic-route': (f) => {
    const id = 'middleware-dynamic-route';
    const mw = f.files.filter(isMiddlewareFile);
    if (!mw.length) return absent(f, id, 'no middleware / proxy file');
    const dyn = f.files.find((x) => (underApp(x) || underPages(x)) && /\[[^\]]+\]/.test(x.rel));
    if (!dyn) return absent(f, id, 'no dynamic route segment ([param]) under app/ or pages/');
    const withMatcher = mw.find((m) => /\bmatcher\b/.test(m.text));
    if (!withMatcher) return res(id, 'exposed', { file: mw[0]!.rel, note: 'the middleware has no matcher: it runs for every route' }, { file: dyn.rel, note: 'a dynamic route' });
    // A literal matcher list: compare STATIC prefixes (over-approximate — a shared
    // prefix counts as covered). Anything else about the matcher is not computed.
    const lit = /\bmatcher\s*:\s*(\[[^\]]*\]|'[^']*'|"[^"]*")/.exec(withMatcher.text);
    const patterns = lit ? [...lit[1]!.matchAll(/'([^']*)'|"([^"]*)"/g)].map((m) => m[1] ?? m[2] ?? '') : [];
    if (!lit || patterns.length === 0 || /[`$]|\.\.\./.test(lit[1]!)) return res(id, 'unknown', { file: withMatcher.rel, note: 'the middleware matcher is not a literal list of paths' }, { file: dyn.rel, note: 'a dynamic route' });
    const staticPrefix = (p: string) => p.slice(0, Math.max(0, p.search(/[:(*[]/) < 0 ? p.length : p.search(/[:(*[]/))).replace(/\/+$/, '');
    const routePath = (rel: string) =>
      '/' + rel.replace(/^(src\/)?(app|pages)\//, '').replace(/(^|\/)\([^)]*\)/g, '').replace(/\/?(page|route|layout|index)\.[a-z]+$/, '').replace(/\.[a-z]+$/, '');
    for (const x of f.files) {
      if (!(underApp(x) || underPages(x)) || !/\[[^\]]+\]/.test(x.rel)) continue;
      const rp = staticPrefix(routePath(x.rel));
      const hit = patterns.find((m) => {
        const mp = staticPrefix(m);
        return rp.startsWith(mp) || mp.startsWith(rp);
      });
      if (hit) return res(id, 'exposed', { file: withMatcher.rel, note: `the matcher '${hit}' covers a dynamic route` }, { file: x.rel, note: 'the dynamic route' });
    }
    return res(id, 'not-exposed', { file: withMatcher.rel, note: `no matcher (${patterns.join(', ')}) covers a dynamic route` });
  },
  'server-actions': (f) => {
    return directiveResult(f, 'server-actions', useServer(f), 'use server');
  },
  'edge-server-action': (f) => {
    const id = 'edge-server-action';
    const actions = useServer(f);
    if (!actions.ev.length) return directiveResult(f, id, actions, 'use server');
    // The runtime is an EXPORT of the segment file, read from the AST — never a text match.
    const edge = f.files.filter((x) => underApp(x) && isEdge(x.text));
    if (edge.length) return res(id, 'exposed', ...edge.slice(0, 3).map((x) => ({ file: x.rel, line: runtimeLine(x.text), note: "an Edge-runtime segment (export const runtime = 'edge')" })));
    const dynamicRuntime = f.files.find((x) => underApp(x) && runtimeUndecided(x.text));
    if (dynamicRuntime) return res(id, 'unknown', { file: dynamicRuntime.rel, note: 'a segment exports `runtime` as a non-literal value (or the file does not parse)' });
    return absent(f, id, 'no app segment selects the Edge runtime');
  },
  'unpinned-host': (f, v) => {
    const id = 'unpinned-host';
    const custom = grep(f, /getRequestHandler\s*\(/, 'a custom server (next().getRequestHandler())');
    if (custom.length) return res(id, 'exposed', ...custom);
    const pinned = v.get('start-pins-host');
    if (typeof pinned !== 'boolean') return res(id, 'unknown', { note: v.missing('start-pins-host') });
    if (!pinned) return res(id, 'exposed', { note: `next ${v.installed}: next start does not pin the Host header in this release` });
    return absent(f, id, `no custom server, and next ${v.installed} pins the Host header under next start / standalone`);
  },
  'app-router': (f) => {
    const hit = f.files.find((x) => /^(src\/)?app\/(.*\/)?(page|route|layout)\.(js|jsx|ts|tsx|mjs)$/.test(x.rel));
    return hit ? res('app-router', 'exposed', { file: hit.rel, note: 'an App Router segment' }) : absent(f, 'app-router', 'no app/ (or src/app/) route files');
  },
  'pages-router': (f) => {
    const hit = f.files.find((x) => underPages(x) && !/\/_(app|document|error)\./.test(x.rel));
    return hit ? res('pages-router', 'exposed', { file: hit.rel, note: 'a Pages Router file' }) : absent(f, 'pages-router', 'no pages/ (or src/pages/) files');
  },
  ppr: (f) => {
    const id = 'ppr';
    if (f.config.status === 'unreadable') return unreadable(f, id);
    for (const k of ['experimental.ppr', 'cacheComponents', 'experimental.cacheComponents', 'experimental.dynamicIO', 'experimental.useCache']) {
      const v = f.config.get(k);
      if (v.kind === 'non-literal') return res(id, 'unknown', cfgEv(f, k, v, `${k} is not a literal`));
      if (v.kind === 'literal' && v.value !== false && v.value !== undefined && v.value !== null) return res(id, 'exposed', cfgEv(f, k, v, `${k}: ${JSON.stringify(v.value)}`));
    }
    return res(id, 'not-exposed', { ...(f.config.file ? { file: f.config.file } : {}), note: 'no experimental.ppr / cacheComponents / dynamicIO / useCache in next.config' });
  },
  'use-cache': (f) => {
    return directiveResult(f, 'use-cache', useCache(f), 'use cache');
  },
  'root-params': (f) => {
    const ev = grep(f, /['"]next\/root-params['"]/, 'imports next/root-params');
    return ev.length ? res('root-params', 'exposed', ...ev) : absent(f, 'root-params', 'next/root-params is never imported');
  },
  'rewrite-external': (f) => {
    const id = 'rewrite-external';
    if (f.config.status === 'unreadable') return unreadable(f, id);
    const r = routeRules(f, 'rewrites');
    if (r.value.kind === 'absent') return res(id, 'not-exposed', { ...(f.config.file ? { file: f.config.file } : {}), note: 'no rewrites() in next.config' });
    if (!('rules' in r)) return res(id, 'unknown', cfgEv(f, 'rewrites', r.value, 'rewrites() does not return a literal list'));
    const ext = r.rules.find((x) => typeof x?.destination === 'string' && /^https?:\/\//.test(x.destination));
    return ext ? res(id, 'exposed', cfgEv(f, 'rewrites', r.value, `a rewrite proxies to an external backend: ${String(ext.destination)}`)) : res(id, 'not-exposed', cfgEv(f, 'rewrites', r.value, `${r.rules.length} rewrite(s), none to an external host`));
  },
  'rewrite-dynamic-host': (f) => {
    const id = 'rewrite-dynamic-host';
    if (f.config.status === 'unreadable') return unreadable(f, id);
    let any = false;
    for (const key of ['rewrites', 'redirects'] as const) {
      const r = routeRules(f, key);
      if (r.value.kind === 'absent') continue;
      any = true;
      if (!('rules' in r)) return res(id, 'unknown', cfgEv(f, key, r.value, `${key}() does not return a literal list`));
      const dyn = r.rules.find((x) => typeof x?.destination === 'string' && /^https?:\/\/[^/]*(:[A-Za-z_]|\(\?<)/.test(x.destination));
      if (dyn) return res(id, 'exposed', cfgEv(f, key, r.value, `a ${key} destination builds its hostname from the request: ${String(dyn.destination)}`));
    }
    return res(id, 'not-exposed', { ...(f.config.file ? { file: f.config.file } : {}), note: any ? 'no rewrite/redirect destination has a request-derived hostname' : 'no rewrites() / redirects() in next.config' });
  },
  'dev-server-in-production': (f) => {
    const id = 'dev-server-in-production';
    const cmds = productionCommands(f);
    const dev = cmds.find((c) => /\bnext\s+dev\b/.test(c.text));
    if (dev) return res(id, 'exposed', { note: `${dev.where} runs \`next dev\`` });
    if (cmds.length === 0) return res(id, 'unknown', { note: 'no production start command is visible (no "start" script, no Dockerfile/Procfile/compose file, no runtime scripts)' });
    return res(id, 'not-exposed', { note: `no production path runs \`next dev\` (checked: ${cmds.map((c) => c.where).join(', ')})` });
  },
  'allowed-dev-origins': (f) => {
    const id = 'allowed-dev-origins';
    if (f.config.status === 'unreadable') return unreadable(f, id);
    const v = f.config.get('allowedDevOrigins');
    if (v.kind === 'absent') return res(id, 'not-exposed', { ...(f.config.file ? { file: f.config.file } : {}), note: 'allowedDevOrigins is not configured' });
    return res(id, 'exposed', cfgEv(f, 'allowedDevOrigins', v, 'allowedDevOrigins is configured'));
  },
  'self-hosted-node-server': (f) => {
    const id = 'self-hosted-node-server';
    if (f.config.status === 'unreadable') return unreadable(f, id);
    const out = f.config.get('output');
    if (out.kind === 'non-literal') return res(id, 'unknown', cfgEv(f, 'output', out, 'output is not a literal'));
    if (out.kind === 'literal' && out.value === 'export') return res(id, 'not-exposed', cfgEv(f, 'output', out, "output: 'export' — no Node server runs"));
    return res(id, 'exposed', { ...(f.config.file ? { file: f.config.file } : {}), note: "the app runs Next's Node server (no static export)" });
  },
  'csp-nonce': (f) => {
    const id = 'csp-nonce';
    const ev = [...grep(f, /['"]x-nonce['"]/, 'reads/sets the x-nonce header'), ...grep(f, /\bnonce\s*=\s*\{/, 'passes a nonce prop'), ...grep(f, /nonce-\$\{|['"`][^'"`]*'nonce-/, 'builds a CSP with a nonce')];
    if (ev.length) return res(id, 'exposed', ...ev.slice(0, 3));
    if (f.config.status === 'unreadable') return unreadable(f, id);
    const headers = f.config.get('headers');
    if (headers.kind === 'non-literal') return res(id, 'unknown', cfgEv(f, 'headers', headers, 'headers() does not return a literal list'));
    if (headers.kind === 'literal' && /nonce-/.test(JSON.stringify(headers.value))) return res(id, 'exposed', cfgEv(f, 'headers', headers, 'a configured CSP header carries a nonce'));
    return absent(f, id, 'no CSP nonce in the app, the middleware or next.config headers');
  },
  'metadata-image-dynamic-params': (f) => {
    const id = 'metadata-image-dynamic-params';
    const routes = f.files.filter((x) => underApp(x) && /\/(opengraph-image|twitter-image|icon|apple-icon)\.(js|jsx|ts|tsx)$/.test(`/${x.rel}`));
    if (!routes.length) return absent(f, id, 'no generated metadata image route (opengraph-image / twitter-image / icon / apple-icon)');
    const dp = grep(f, /\bdynamicParams\s*=\s*false\b/, 'dynamicParams = false', underApp);
    if (!dp.length) return absent(f, id, 'metadata image routes exist, but no segment sets dynamicParams = false');
    return res(id, 'exposed', { file: routes[0]!.rel, note: 'a generated metadata image route' }, ...dp);
  },
  'webpack-build': (f, v) => buildTool(f, 'webpack-build', v),
  'turbopack-build': (f, v) => buildTool(f, 'turbopack-build', v),
  'before-interactive-script': (f) => {
    const id = 'before-interactive-script';
    const re = /<Script\b[^>]*strategy\s*=\s*\{?\s*['"]beforeInteractive['"][^>]*>/g;
    let sawLiteralOnly = false;
    for (const x of f.files) {
      re.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = re.exec(x.text)) !== null) {
        const tag = m[0];
        const line = lineAt(x.text, m.index);
        if (/\{\s*\.\.\./.test(tag)) return res(id, 'unknown', { file: x.rel, line, note: 'a beforeInteractive <Script> with spread props' });
        if (/dangerouslySetInnerHTML/.test(tag)) return res(id, 'exposed', { file: x.rel, line, note: 'a beforeInteractive <Script> with dangerouslySetInnerHTML' });
        if (!/\/>\s*$/.test(tag)) {
          const close = x.text.indexOf('</Script>', m.index);
          const body = close > 0 ? x.text.slice(m.index + tag.length, close) : '';
          if (/\{/.test(body)) return res(id, 'exposed', { file: x.rel, line, note: 'a beforeInteractive <Script> with dynamic inline content' });
        }
        sawLiteralOnly = true;
      }
      if (/beforeInteractive/.test(x.text) && !re.test(x.text)) {
        // Spelled some other way (a variable, createElement): cannot classify.
        if (!/<Script\b/.test(x.text) || /strategy\s*=\s*\{\s*[A-Za-z_]/.test(x.text)) return res(id, 'unknown', { file: x.rel, note: '`beforeInteractive` is used in a form this check does not read' });
      }
    }
    return sawLiteralOnly ? res(id, 'not-exposed', { note: 'beforeInteractive scripts carry only a src or literal content' }) : absent(f, id, 'no <Script strategy="beforeInteractive">');
  },
  'server-fetch-with-body': (f) => {
    const id = 'server-fetch-with-body';
    const server = f.files.filter((x) => underApp(x) && !/^\s*['"]use client['"]/.test(x.text));
    if (!f.files.some(underApp)) return absent(f, id, 'no App Router (the advisory does not affect the Pages Router)');
    for (const x of server) {
      const at = fetchWithBody(x.text);
      if (at !== undefined) return res(id, 'exposed', { file: x.rel, line: lineAt(x.text, at), note: 'a server-side fetch with a request body' });
    }
    // The cache sits in Next's server-side fetch, wherever it is called from: a helper outside app/
    // (whether server code calls it is not followed) and a package that may fetch decide nothing.
    const elsewhere = f.files.filter((x) => !underApp(x) && !underPages(x) && !/^\s*['"]use client['"]/.test(x.text) && !notAppCode(x) && !NEXT_CONFIG_FILES.includes(x.rel));
    for (const x of elsewhere) {
      const at = fetchWithBody(x.text);
      if (at !== undefined) return res(id, 'unknown', { file: x.rel, line: lineAt(x.text, at), note: 'a fetch with a request body in a module outside app/: whether server code calls it is not followed' });
    }
    for (const x of [...server, ...elsewhere]) {
      const a = astOf(x);
      if (!a.parsed) return res(id, 'unknown', { file: x.rel, note: 'the file could not be parsed: what it imports is not known' });
      const via = carrier(a, (spec) => !isLocalSpecifier(spec));
      if (via) return res(id, 'unknown', { file: x.rel, line: via.line, note: `server code imports ${via.note}, which may issue a fetch with a body` });
    }
    return absent(f, id, 'no server-side fetch with a request body, and no imported package that could issue one');
  },
  'pages-ssg': (f) => {
    const ev = grep(f, /\bgetStaticProps\b/, 'getStaticProps (SSG/ISR)', underPages);
    return ev.length ? res('pages-ssg', 'exposed', ...ev) : absent(f, 'pages-ssg', 'no getStaticProps under pages/');
  },
  'root-catch-all': (f) => {
    const hit = f.files.find((x) => /^(src\/)?pages\/\[{1,2}\.\.\.[^\]]+\]{1,2}\.(js|jsx|ts|tsx)$/.test(x.rel) || /^(src\/)?app\/\[{1,2}\.\.\.[^\]]+\]{1,2}\//.test(x.rel));
    return hit ? res('root-catch-all', 'exposed', { file: hit.rel, note: 'a root-level catch-all route' }) : absent(f, 'root-catch-all', 'no root-level catch-all route');
  },
  i18n: (f) => {
    if (f.config.status === 'unreadable') return unreadable(f, 'i18n');
    const v = f.config.get('i18n');
    if (v.kind === 'absent') return res('i18n', 'not-exposed', { ...(f.config.file ? { file: f.config.file } : {}), note: 'no i18n in next.config' });
    return res('i18n', 'exposed', cfgEv(f, 'i18n', v, 'i18n is configured'));
  },
  'i18n-single-locale': (f) => {
    const id = 'i18n-single-locale';
    if (f.config.status === 'unreadable') return unreadable(f, id);
    const v = f.config.get('i18n.locales');
    if (v.kind === 'absent') return res(id, 'not-exposed', { ...(f.config.file ? { file: f.config.file } : {}), note: 'no i18n.locales in next.config' });
    if (v.kind !== 'literal' || !Array.isArray(v.value)) return res(id, 'unknown', cfgEv(f, 'i18n.locales', v, 'i18n.locales is not a literal list'));
    return v.value.length === 1 ? res(id, 'exposed', cfgEv(f, 'i18n.locales', v, 'a single locale')) : res(id, 'not-exposed', cfgEv(f, 'i18n.locales', v, `${v.value.length} locales`));
  },
  'edge-cookies': (f) => {
    const id = 'edge-cookies';
    const candidates = f.files.filter((x) => (underApp(x) || /^(src\/)?pages\/api\//.test(x.rel)) && !isMiddlewareFile(x));
    const edge = candidates.filter((x) => isEdge(x.text));
    if (!edge.length) {
      const undecided = candidates.find((x) => runtimeUndecided(x.text));
      if (undecided) return res(id, 'unknown', { file: undecided.rel, note: 'a route exports `runtime` as a non-literal value (or the file does not parse)' });
      return absent(f, id, 'no Edge-runtime route');
    }
    let undecided: { file: SourceFile; line?: number; note: string } | undefined;
    for (const x of edge) {
      const a = astOf(x);
      if (!a.parsed) {
        const m = /\.cookies\s*\.\s*(set|delete)\s*\(/.exec(x.text);
        if (m) return res(id, 'exposed', { file: x.rel, line: lineAt(x.text, m.index), note: 'an Edge-runtime route sets cookies through the response' });
        undecided ??= { file: x, note: 'an Edge-runtime route could not be parsed' };
        continue;
      }
      const use = cookieUse(a);
      if (use.write !== undefined) return res(id, 'exposed', { file: x.rel, line: use.write, note: 'an Edge-runtime route sets cookies (.cookies.set/delete, or cookies() of next/headers)' });
      if (use.escapes !== undefined) undecided ??= { file: x, line: use.escapes, note: 'an Edge-runtime route binds or passes on a cookie store: a write through that name is not read' };
      const via = carrier(a);
      if (via) undecided ??= { file: x, line: via.line, note: `an Edge-runtime route imports ${via.note}, which may set cookies` };
    }
    if (undecided) return res(id, 'unknown', { file: undecided.file.rel, ...(undecided.line ? { line: undecided.line } : {}), note: undecided.note });
    return res(id, 'not-exposed', { file: edge[0]!.rel, note: 'Edge-runtime routes do not set cookies and import nothing that could' });
  },
  'route-forwards-fetch': (f) => {
    const id = 'route-forwards-fetch';
    const routes = f.files.filter((x) => underApp(x) && /\/route\.(js|ts|mjs)$/.test(x.rel));
    if (!routes.length) return absent(f, id, 'no App Router route handler');
    let undecided: { file: SourceFile; line?: number; note: string } | undefined;
    for (const x of routes) {
      const a = astOf(x);
      if (!a.parsed) {
        const direct = /return\s+(?:await\s+)?fetch\s*\(/.exec(x.text);
        if (direct) return res(id, 'exposed', { file: x.rel, line: lineAt(x.text, direct.index), note: 'a route handler returns a fetched response unchanged' });
        undecided ??= { file: x, note: 'a route handler could not be parsed' };
        continue;
      }
      const fwd = forwardedFetch(a);
      if (fwd.exposed !== undefined) return res(id, 'exposed', { file: x.rel, line: fwd.exposed, note: 'a route handler returns a fetched response unchanged' });
      if (fwd.unknown) undecided ??= { file: x, line: fwd.unknown.line, note: fwd.unknown.note };
    }
    if (undecided) return res(id, 'unknown', { file: undecided.file.rel, ...(undecided.line ? { line: undecided.line } : {}), note: undecided.note });
    return res(id, 'not-exposed', { note: `${routes.length} route handler(s), none returns a fetched response unchanged` });
  },
  'node-image-response': (f) => {
    const id = 'node-image-response';
    const users = f.files.filter((x) => /['"]next\/og['"]/.test(x.text));
    if (!users.length) return absent(f, id, 'next/og is never imported');
    // Node unless the file EXPORTS an Edge runtime (AST); a computed export decides nothing.
    const node = users.find((x) => !isEdge(x.text) && !runtimeUndecided(x.text));
    if (node) return res(id, 'exposed', { file: node.rel, note: 'ImageResponse on the Node.js runtime (the file exports no Edge runtime)' });
    const undecided = users.find((x) => runtimeUndecided(x.text));
    if (undecided) return res(id, 'unknown', { file: undecided.rel, note: '`runtime` is exported as a non-literal value (or the file does not parse)' });
    return res(id, 'not-exposed', { file: users[0]!.rel, line: runtimeLine(users[0]!.text), note: "every ImageResponse runs on the Edge runtime (export const runtime = 'edge')" });
  },
  'babel-plugin-uses-evaluate': (f) => res('babel-plugin-uses-evaluate', f.babelEvaluate.outcome, ...f.babelEvaluate.evidence),
  'windows-host': (f) => {
    const os = f.options.hostOs;
    if (os === 'windows') return res('windows-host', 'exposed', { note: 'the production host is declared as Windows (--host-os)' });
    if (os) return res('windows-host', 'not-exposed', { note: `the production host is declared as ${os} (--host-os)` });
    return res('windows-host', 'unknown', { note: 'the production host OS is not declared (--host-os); it cannot be read from the project' });
  },
};

/**
 * The index of a `fetch(…)` call that sends a body, or undefined. The whole
 * argument list is read (balanced parentheses, so a nested call such as
 * `headers.get('x')` does not end it): `fetch(new Request(…))`, a `body` key —
 * `body: x` or the shorthand `body` — or, when the options are a variable, any
 * `body` key in the same file (over-detecting only ever yields `exposed`).
 */
export function fetchWithBody(text: string): number | undefined {
  const re = /\bfetch\s*\(/g;
  let m: RegExpExecArray | null;
  let sawOpaqueOptions = false;
  while ((m = re.exec(text)) !== null) {
    let depth = 1;
    let i = m.index + m[0].length;
    for (; i < text.length && depth > 0; i++) {
      const ch = text[i];
      if (ch === '(') depth++;
      else if (ch === ')') depth--;
    }
    const args = text.slice(m.index + m[0].length, i - 1);
    if (/^\s*new\s+Request\b/.test(args)) return m.index;
    if (/(^|[{,\s])body\s*(:|,|\}|$)/m.test(args)) return m.index;
    // `fetch(url, options)` / `fetch(url, { ...options })`: the options are built elsewhere.
    if (/,\s*(?:\{\s*\.\.\.|[A-Za-z_$][\w$.]*\s*$)/.test(args)) sawOpaqueOptions = true;
  }
  if (sawOpaqueOptions && /(^|[{,\s])body\s*(:|,|\})/m.test(text)) return text.search(/\bfetch\s*\(/);
  return undefined;
}

function buildTool(f: NextFacts, id: 'webpack-build' | 'turbopack-build', v: VersionFacts): FeatureResult {
  const build = f.scripts.build;
  const want = id === 'webpack-build' ? 'webpack' : 'turbopack';
  const decide = (tool: 'webpack' | 'turbopack', note: string): FeatureResult => res(id, tool === want ? 'exposed' : 'not-exposed', { note });
  // Rspack is neither answer: it is selected by NEXT_RSPACK or the next-rspack plugin.
  const rspackIn = [...Object.entries(f.scripts).map(([k, v]) => ({ where: `script "${k}"`, text: v })), ...f.deployFiles.map((d) => ({ where: d.name, text: d.text }))].find((x) => /\bNEXT_RSPACK\s*=/.test(x.text));
  const rspackCfg = f.files.find((x) => NEXT_CONFIG_FILES.includes(x.rel) && /['"]next-rspack['"]/.test(x.text));
  if (rspackIn || rspackCfg) return res(id, 'unknown', { ...(rspackCfg ? { file: rspackCfg.rel } : {}), note: `the build is configured for Rspack (${rspackIn ? `NEXT_RSPACK in ${rspackIn.where}` : 'next-rspack in the config'}), which is neither webpack nor Turbopack` });
  if (build !== undefined && /\bnext\s+build\b/.test(build)) {
    if (/--webpack\b/.test(build)) return decide('webpack', 'the build script passes --webpack');
    if (/--turbo(pack)?\b/.test(build)) return decide('turbopack', 'the build script passes --turbopack');
    // The only Turbopack build flag before `--turbopack` existed (15.0–15.2).
    if (/--experimental-turbo\b/.test(build)) return decide('turbopack', 'the build script passes --experimental-turbo');
    // The TURBOPACK environment variable selects Turbopack on its own, on every
    // release that has a Turbopack build — in the script, or in a deploy file.
    if (/\bTURBOPACK\s*=\s*['"]?[^\s'"]/.test(build)) return decide('turbopack', 'the build script sets TURBOPACK in the environment');
    const envIn = f.deployFiles.find((d) => /\bTURBOPACK(\s*=\s*|\s+)['"]?[^\s'"]/.test(d.text));
    if (envIn) return decide('turbopack', `${envIn.name} sets TURBOPACK in the environment`);
    // Nothing selects a bundler: the release's default decides (a version fact).
    const byDefault = v.get('default-bundler');
    if (byDefault !== 'turbopack' && byDefault !== 'webpack') return res(id, 'unknown', { note: `no flag or variable selects a bundler, and ${v.missing('default-bundler')}` });
    return decide(byDefault, `next ${v.installed} builds with ${byDefault === 'turbopack' ? 'Turbopack' : 'webpack'} by default (no bundler flag or TURBOPACK variable in the build script or deploy files)`);
  }
  return res(id, 'unknown', { note: build === undefined ? 'no "build" script: how the app is built is not visible' : 'the "build" script does not call `next build` directly' });
}

/** Features that do not depend on a Next.js root. */
const NON_NEXT_FEATURES = new Set<ExposureFeature>(['babel-plugin-uses-evaluate']);

/** Evaluate one feature. */
export function evaluateFeature(id: ExposureFeature, facts: NextFacts, when?: ExposureWhen): FeatureResult {
  if (!NON_NEXT_FEATURES.has(id) && facts.config.status === 'absent' && facts.otherNextRoots.length > 0) {
    return res(id, 'unknown', { note: `the project root has no next.config, but ${facts.otherNextRoots.length} sub-directories do (${facts.otherNextRoots.slice(0, 3).join(', ')}): analyse each Next app as its own project` });
  }
  // The ONE place the installed version meets the spec's version data.
  return DETECTORS[id](facts, versionFactsFor(when?.[id], facts.nextVersion));
}

const MANAGED_NOT_AFFECTED: HostCondition = 'self-hosted';

/** Combine a spec's features into the finding's exposure. */
export function evaluateExposure(spec: ExposureSpec, facts: NextFacts): FindingExposure {
  const host = spec.host ?? [];
  const cache = new Map<ExposureFeature, FeatureResult>();
  const ev = (id: ExposureFeature) => cache.get(id) ?? cache.set(id, evaluateFeature(id, facts, spec.when)).get(id)!;
  const all = (spec.all ?? []).map(ev);
  const any = (spec.any ?? []).map(ev);
  const features = [...all, ...any];
  const base = { features, ...(host.length ? { hostConditions: host } : {}) };
  const cite = (r: FeatureResult) => `${r.id}: ${r.evidence[0]?.note ?? r.outcome}${r.evidence[0]?.file ? ` (${r.evidence[0].file}${r.evidence[0].line ? `:${r.evidence[0].line}` : ''})` : ''}`;

  // Declared, never inferred: a managed host is outside what the advisory affects.
  if (host.includes(MANAGED_NOT_AFFECTED) && facts.options.deployment === 'managed') {
    return { ...base, outcome: 'not-exposed', reason: 'The advisory affects self-hosted deployments only, and this project is declared as managed hosting (--deployment managed).' };
  }
  const allNot = all.find((r) => r.outcome === 'not-exposed');
  if (allNot) return { ...base, outcome: 'not-exposed', reason: `Not exposed — ${cite(allNot)}.` };
  if (any.length > 0 && any.every((r) => r.outcome === 'not-exposed')) return { ...base, outcome: 'not-exposed', reason: `Not exposed — none of the alternatives is present (${any.map(cite).join('; ')}).` };
  const allUnknown = all.find((r) => r.outcome === 'unknown');
  const anyExposed = any.find((r) => r.outcome === 'exposed');
  const anyUnknown = any.find((r) => r.outcome === 'unknown');
  if (allUnknown || (any.length > 0 && !anyExposed && anyUnknown)) {
    const u = allUnknown ?? anyUnknown!;
    return { ...base, outcome: 'unknown', reason: `Cannot be decided — ${cite(u)}.` };
  }
  const shown = [...all, ...(anyExposed ? [anyExposed] : [])];
  const hostNote = host.length ? ` Also depends on the deployment: ${host.join(', ')} (not readable from the project).` : '';
  return { ...base, outcome: 'exposed', reason: `Exposed — ${shown.map(cite).join('; ')}.${hostNote}` };
}

/** Counts of exposure outcomes over a report's findings that carry one. */
export interface ExposureSummary {
  exposed: number;
  notExposed: number;
  unknown: number;
}

/**
 * Attach `exposure` to every finding whose spec declares one, in place, and
 * return the summary. Called by the SURFACES (the CLI after the run, the server
 * before persisting), like the npm-script contexts, so every path that produces
 * a finding — the engine, the Jelly-less fast paths, a no-entry report — is
 * covered by one call. Never touches a verdict. Facts are gathered once, and
 * only when some finding needs them.
 */
export async function attachExposure(
  report: { findings: { package: string; advisoryId: string; exposure?: FindingExposure }[]; exposure?: ExposureSummary },
  specs: { package: string; advisoryId: string; exposure?: ExposureSpec }[],
  projectPath: string,
  options: ExposureOptions = {},
  /** Reuse facts gathered for an earlier report of the same project (the server's per-scan cache). */
  cachedFacts?: NextFacts,
): Promise<NextFacts | undefined> {
  const bySpec = new Map(specs.filter((s) => s.exposure).map((s) => [`${s.package}\u0000${s.advisoryId}`, s.exposure!]));
  const wanted = report.findings.filter((f) => bySpec.has(`${f.package}\u0000${f.advisoryId}`));
  if (wanted.length === 0) return cachedFacts;
  const facts = cachedFacts ?? (await collectNextFacts(projectPath, options));
  const summary: ExposureSummary = { exposed: 0, notExposed: 0, unknown: 0 };
  for (const f of wanted) {
    const e = evaluateExposure(bySpec.get(`${f.package}\u0000${f.advisoryId}`)!, facts);
    f.exposure = e;
    if (e.outcome === 'exposed') summary.exposed++;
    else if (e.outcome === 'not-exposed') summary.notExposed++;
    else summary.unknown++;
  }
  report.exposure = summary;
  return facts;
}
