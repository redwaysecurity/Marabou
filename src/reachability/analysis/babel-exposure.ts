import { promises as fs } from 'node:fs';
import path from 'node:path';

/**
 * Does a configured Babel plugin call `path.evaluate()` / `path.evaluateTruthy()`?
 *
 * That is the condition of the @babel/traverse advisory (GHSA-67hx-6x53-jw92):
 * compiling attacker-controlled code is dangerous only with a plugin that relies
 * on those NodePath methods. The plugin never imports @babel/traverse — Babel
 * hands it the path — and Babel loads it by a config STRING, so neither an
 * access-path pattern nor the call graph can connect them. This detector reads
 * the Babel config and the code of what it names.
 *
 *   exposed      a named local plugin, plugin package, or a preset's plugin
 *                package spells `.evaluate(` / `.evaluateTruthy(`;
 *   not-exposed  the config is JSON, everything it names was found and read,
 *                and none does;
 *   unknown      a JS config (computed), an entry that cannot be resolved, no
 *                Babel config at all, or a scan that hit its cap.
 */

export interface BabelExposure {
  outcome: 'exposed' | 'not-exposed' | 'unknown';
  evidence: { file?: string; line?: number; note: string }[];
}

const JSON_CONFIGS = ['babel.config.json', '.babelrc', '.babelrc.json'];
const JS_CONFIGS = ['babel.config.js', 'babel.config.cjs', 'babel.config.mjs', 'babel.config.ts', '.babelrc.js', '.babelrc.cjs', '.babelrc.mjs'];
const EVALUATE_RE = /\.\s*evaluate(?:Truthy)?\s*\(/;
const MAX_FILES_PER_PACKAGE = 400;

/** Babel's name normalisation: `x` → `babel-plugin-x`, `@babel/x` → `@babel/plugin-x`, `@scope/x` → `@scope/babel-plugin-x`. */
export function babelPackageNames(name: string, kind: 'plugin' | 'preset'): string[] {
  if (name.startsWith('module:')) return [name.slice(7)];
  const out = [name];
  if (name.startsWith('@babel/')) {
    if (!new RegExp(`^@babel/${kind}-`).test(name)) out.unshift(`@babel/${kind}-${name.slice(7)}`);
  } else if (name.startsWith('@')) {
    const [scope, rest] = name.split('/');
    if (rest === undefined) out.unshift(`${scope}/babel-${kind}`);
    else if (!new RegExp(`babel-${kind}`).test(rest)) out.unshift(`${scope}/babel-${kind}-${rest}`);
  } else if (!new RegExp(`^babel-${kind}-`).test(name)) out.unshift(`babel-${kind}-${name}`);
  return out;
}

async function readText(p: string): Promise<string | undefined> {
  try {
    return await fs.readFile(p, 'utf8');
  } catch {
    return undefined;
  }
}

/** The first file of a package's code that calls evaluate, or 'none' / 'capped'. */
async function scanPackage(dir: string): Promise<{ hit?: { file: string; line: number }; capped: boolean }> {
  let seen = 0;
  const walk = async (d: string): Promise<{ file: string; line: number } | undefined> => {
    let entries;
    try {
      entries = await fs.readdir(d, { withFileTypes: true });
    } catch {
      return undefined;
    }
    for (const e of entries) {
      if (e.name === 'node_modules' || e.name.startsWith('.')) continue;
      const full = path.join(d, e.name);
      if (e.isDirectory()) {
        const r = await walk(full);
        if (r) return r;
        continue;
      }
      if (!/\.(c|m)?js$/.test(e.name)) continue;
      if (++seen > MAX_FILES_PER_PACKAGE) return undefined;
      const text = await readText(full);
      const m = text ? EVALUATE_RE.exec(text) : null;
      if (m) return { file: full, line: text!.slice(0, m.index).split('\n').length };
    }
    return undefined;
  };
  const hit = await walk(dir);
  return { ...(hit ? { hit } : {}), capped: seen > MAX_FILES_PER_PACKAGE };
}

export async function babelPluginUsesEvaluate(projectRoot: string): Promise<BabelExposure> {
  const rel = (p: string) => path.relative(projectRoot, p).split(path.sep).join('/');
  for (const f of JS_CONFIGS) {
    if (await readText(path.join(projectRoot, f)) !== undefined) return { outcome: 'unknown', evidence: [{ file: f, note: 'the Babel config is a JS file (computed): the plugins it loads are not statically known' }] };
  }
  let config: { plugins?: unknown[]; presets?: unknown[] } | undefined;
  let configFile: string | undefined;
  for (const f of JSON_CONFIGS) {
    const text = await readText(path.join(projectRoot, f));
    if (text === undefined) continue;
    try {
      config = JSON.parse(text);
      configFile = f;
    } catch {
      return { outcome: 'unknown', evidence: [{ file: f, note: 'the Babel config could not be parsed as JSON' }] };
    }
    break;
  }
  if (!config) {
    const pj = await readText(path.join(projectRoot, 'package.json'));
    try {
      const b = pj ? JSON.parse(pj).babel : undefined;
      if (b) {
        config = b;
        configFile = 'package.json';
      }
    } catch {
      /* no manifest */
    }
  }
  if (!config) return { outcome: 'unknown', evidence: [{ note: 'no Babel config found: which plugins run is not known (a tool may pass them programmatically)' }] };

  const nameOf = (e: unknown): string | undefined => (typeof e === 'string' ? e : Array.isArray(e) && typeof e[0] === 'string' ? e[0] : undefined);
  const unresolved: string[] = [];
  let capped = false;
  const checkPackage = async (candidates: string[]): Promise<{ file: string; line: number } | undefined | 'unresolved'> => {
    for (const c of candidates) {
      const dir = path.join(projectRoot, 'node_modules', c);
      if ((await readText(path.join(dir, 'package.json'))) === undefined) continue;
      const r = await scanPackage(dir);
      capped ||= r.capped;
      return r.hit;
    }
    return 'unresolved';
  };
  for (const [kind, list] of [['plugin', config.plugins ?? []], ['preset', config.presets ?? []]] as const) {
    for (const entry of list) {
      const name = nameOf(entry);
      if (!name) {
        unresolved.push('(a non-string entry)');
        continue;
      }
      if (name.startsWith('.') || path.isAbsolute(name)) {
        const base = path.resolve(projectRoot, name);
        let text: string | undefined;
        let file = base;
        for (const c of [base, `${base}.js`, `${base}.cjs`, `${base}.mjs`, path.join(base, 'index.js')]) {
          text = await readText(c);
          if (text !== undefined) {
            file = c;
            break;
          }
        }
        if (text === undefined) {
          unresolved.push(name);
          continue;
        }
        const m = EVALUATE_RE.exec(text);
        if (m) return { outcome: 'exposed', evidence: [{ file: rel(file), line: text.slice(0, m.index).split('\n').length, note: `the configured Babel ${kind} calls path.evaluate*() (${configFile})` }] };
        continue;
      }
      const hit = await checkPackage(babelPackageNames(name, kind));
      if (hit === 'unresolved') {
        unresolved.push(name);
        continue;
      }
      if (hit) return { outcome: 'exposed', evidence: [{ file: rel(hit.file), line: hit.line, note: `the configured Babel ${kind} "${name}" calls path.evaluate*() (${configFile})` }] };
      if (kind === 'preset') {
        // A preset is a list of plugins: scan the plugin packages it depends on.
        for (const c of babelPackageNames(name, 'preset')) {
          const pj = await readText(path.join(projectRoot, 'node_modules', c, 'package.json'));
          if (pj === undefined) continue;
          let deps: string[] = [];
          try {
            deps = Object.keys(JSON.parse(pj).dependencies ?? {});
          } catch {
            deps = [];
          }
          for (const d of deps.filter((x) => /plugin-|babel-plugin|preset-/.test(x))) {
            const h = await checkPackage([d]);
            if (h === 'unresolved') continue; // hoisting may place it elsewhere; the preset's own scan stands
            if (h) return { outcome: 'exposed', evidence: [{ file: rel(h.file), line: h.line, note: `"${d}", a plugin of the configured preset "${name}", calls path.evaluate*() (${configFile})` }] };
          }
          break;
        }
      }
    }
  }
  if (unresolved.length) return { outcome: 'unknown', evidence: [{ ...(configFile ? { file: configFile } : {}), note: `could not read the Babel plugin/preset ${unresolved.slice(0, 3).join(', ')}` }] };
  if (capped) return { outcome: 'unknown', evidence: [{ ...(configFile ? { file: configFile } : {}), note: 'a plugin package is too large to scan completely' }] };
  return { outcome: 'not-exposed', evidence: [{ ...(configFile ? { file: configFile } : {}), note: 'no configured Babel plugin or preset plugin calls path.evaluate*()' }] };
}
