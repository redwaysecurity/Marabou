import { promises as fs } from 'node:fs';
import { parseModule, traverse } from '../analysis/import-extract.js';
import type { TaintSourceHit } from './types.js';

/**
 * User input of a SCRIPT (script contexts, phase B): where the app's input is a
 * UI event or a request, a script's is its command line, its environment, the
 * files it reads and its stdin. Each kind has its own taxonomy so a report can
 * say WHO would have to control it:
 *
 *   cli:argv   whoever invokes the script (a CI job, a developer, a caller
 *              forwarding user data);
 *   env        whoever controls the build/run environment;
 *   fs:read    whoever controls the files read (repository contributors, a pull
 *              request, a downloaded artifact);
 *   stdin      whoever pipes into the script.
 *
 * Detected only when a pass asks for it (`scriptSources`): in app runtime code a
 * config file read is not attacker input. Each source is anchored twice where
 * possible — on the expression (a call result) and on the binding it initialises
 * — because a named binding is what the value-flow graph most reliably holds.
 */

export const SCRIPT_TAXONOMIES = ['cli:argv', 'env', 'fs:read', 'stdin'] as const;
export type ScriptTaxonomy = (typeof SCRIPT_TAXONOMIES)[number];

/** Who controls a script source, for the report's trust note. */
export const SCRIPT_SOURCE_TRUST: Record<ScriptTaxonomy, string> = {
  'cli:argv': 'whoever invokes the script (a CI job, a developer, or a caller forwarding user data)',
  env: 'whoever controls the build or run environment',
  'fs:read': 'whoever controls the files it reads (repository contributors, a pull request, a downloaded artifact)',
  stdin: 'whoever pipes data into the script',
};

const FS_READ = new Set(['readFile', 'readFileSync', 'createReadStream', 'readdir', 'readdirSync', 'readJson', 'readJsonSync', 'readJSON']);
const ARGV_PARSERS = new Set(['parseArgs', 'yargs', 'minimist', 'mri', 'arg', 'meow', 'yargsParser']);

function memberName(n: any): string | undefined {
  if (!n || (n.type !== 'MemberExpression' && n.type !== 'OptionalMemberExpression')) return undefined;
  if (!n.computed && n.property?.type === 'Identifier') return n.property.name;
  if (n.property?.type === 'StringLiteral') return n.property.value;
  return undefined;
}
const isProcessMember = (n: any, prop: string): boolean =>
  (n?.type === 'MemberExpression' || n?.type === 'OptionalMemberExpression') && n.object?.type === 'Identifier' && n.object.name === 'process' && memberName(n) === prop;

/** Does `n` contain `process.<prop>` anywhere (bounded walk)? */
function mentionsProcess(n: any, prop: string, depth = 0): boolean {
  if (!n || typeof n !== 'object' || depth > 6) return false;
  if (isProcessMember(n, prop)) return true;
  for (const k of ['object', 'callee', 'argument', 'left', 'right', 'test', 'consequent', 'alternate', 'expression']) if (mentionsProcess(n[k], prop, depth + 1)) return true;
  if (Array.isArray(n.arguments)) for (const a of n.arguments) if (mentionsProcess(a, prop, depth + 1)) return true;
  return false;
}

/** The fs read a call performs, when it is one: `fs.readFileSync(p)`, `readFile(p)`, `fsp.readFile(p)`. */
function fsReadName(call: any, fsNames: Set<string>, fsFns: Set<string>): string | undefined {
  const c = call?.callee;
  if (c?.type === 'Identifier' && fsFns.has(c.name)) return c.name;
  if (c?.type === 'MemberExpression' && !c.computed && c.property?.type === 'Identifier' && FS_READ.has(c.property.name)) {
    let root = c.object;
    while (root?.type === 'MemberExpression') root = root.object; // fs.promises.readFile
    if (root?.type === 'Identifier' && fsNames.has(root.name)) return c.property.name;
  }
  return undefined;
}

/** Detect the script sources of one file's text. */
export function detectScriptSourcesInCode(code: string, file: string): TaintSourceHit[] {
  const ast = parseModule(code);
  if (!ast) return [];
  // readline interfaces created over stdin: `const rl = readline.createInterface({ input: process.stdin })`.
  const stdinReaders = new Set<string>();
  for (const m of code.matchAll(/(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*[\w.]*createInterface\s*\(\s*\{[^}]*\binput\s*:\s*process\.stdin/g)) stdinReaders.add(m[1]!);
  const hits: TaintSourceHit[] = [];
  const seen = new Set<string>();
  const push = (h: TaintSourceHit) => {
    const k = `${h.taxonomy}|${h.line}|${h.col}|${h.name ?? ''}|${h.anchor ?? ''}`;
    if (!seen.has(k)) {
      seen.add(k);
      hits.push(h);
    }
  };
  const at = (n: any) => ({ file, line: n.loc.start.line as number, col: (n.loc.start.column as number) + 1 });
  /** Names bound to the fs module / to fs read functions in this file. */
  const fsNames = new Set<string>(['fs', 'fsp', 'fsPromises']);
  const fsFns = new Set<string>();
  const bindPattern = (id: any, taxonomy: ScriptTaxonomy, label: string) => {
    if (id?.type === 'Identifier' && id.loc) push({ ...at(id), name: id.name, taxonomy, label });
    else if (id?.type === 'ObjectPattern') {
      for (const p of id.properties) {
        const v = p.type === 'RestElement' ? p.argument : p.value?.type === 'AssignmentPattern' ? p.value.left : p.value;
        if (v?.type === 'Identifier' && v.loc) push({ ...at(v), name: v.name, taxonomy, label });
      }
    } else if (id?.type === 'ArrayPattern') {
      for (const e of id.elements) {
        const v = e?.type === 'RestElement' ? e.argument : e?.type === 'AssignmentPattern' ? e.left : e;
        if (v?.type === 'Identifier' && v.loc) push({ ...at(v), name: v.name, taxonomy, label });
      }
    }
  };
  const unwrap = (n: any): any => {
    while (n && (n.type === 'AwaitExpression' || n.type === 'TSAsExpression' || n.type === 'TSNonNullExpression' || n.type === 'ParenthesizedExpression')) n = n.argument ?? n.expression;
    return n;
  };
  /** The script-source kind an initialiser carries, if any. */
  const kindOf = (initRaw: any): { taxonomy: ScriptTaxonomy; label: string } | undefined => {
    const init = unwrap(initRaw);
    if (!init) return undefined;
    if (init.type === 'CallExpression' || init.type === 'NewExpression') {
      const read = fsReadName(init, fsNames, fsFns);
      if (read) return { taxonomy: 'fs:read', label: `${read}() (file contents)` };
      const callee = init.callee;
      const calleeName = callee?.type === 'Identifier' ? callee.name : memberName(callee);
      // `parseArgs({ args })`, `minimist(process.argv.slice(2))`, `yargs(hideBin(process.argv)).argv`
      if (calleeName && ARGV_PARSERS.has(calleeName)) return { taxonomy: 'cli:argv', label: `${calleeName}() (parsed command line)` };
    }
    if (mentionsProcess(init, 'argv')) return { taxonomy: 'cli:argv', label: 'process.argv' };
    if (mentionsProcess(init, 'env')) return { taxonomy: 'env', label: 'process.env' };
    return undefined;
  };

  traverse(ast, {
    ImportDeclaration(p: any) {
      const src = p.node.source.value as string;
      if (!/^(node:)?fs(\/promises)?$|^fs-extra$|^graceful-fs$/.test(src)) return;
      for (const s of p.node.specifiers) {
        if (s.type === 'ImportSpecifier') {
          const imported = s.imported.type === 'Identifier' ? s.imported.name : s.imported.value;
          if (FS_READ.has(imported)) fsFns.add(s.local.name);
          if (imported === 'promises') fsNames.add(s.local.name);
        } else fsNames.add(s.local.name);
      }
    },
    VariableDeclarator(p: any) {
      const init = unwrap(p.node.init);
      // `const fs = require('fs')` / `const { readFileSync } = require('node:fs')`
      if (init?.type === 'CallExpression' && init.callee?.type === 'Identifier' && init.callee.name === 'require' && init.arguments[0]?.type === 'StringLiteral' && /^(node:)?fs(\/promises)?$|^fs-extra$|^graceful-fs$/.test(init.arguments[0].value)) {
        if (p.node.id.type === 'Identifier') fsNames.add(p.node.id.name);
        else if (p.node.id.type === 'ObjectPattern')
          for (const pr of p.node.id.properties) if (pr.key?.type === 'Identifier' && FS_READ.has(pr.key.name) && pr.value?.type === 'Identifier') fsFns.add(pr.value.name);
        return;
      }
      const k = kindOf(p.node.init);
      if (k) bindPattern(p.node.id, k.taxonomy, k.label);
    },
    MemberExpression(p: any) {
      const n = p.node;
      if (!n.loc) return;
      if (isProcessMember(n, 'argv')) push({ ...at(n), taxonomy: 'cli:argv', label: 'process.argv' });
      // `process.env.X` / `process.env[k]`: the read of one variable.
      if (isProcessMember(n.object, 'env')) push({ ...at(n), taxonomy: 'env', label: `process.env.${memberName(n) ?? '[…]'}` });
    },
    CallExpression(p: any) {
      const n = p.node;
      if (!n.loc) return;
      const read = fsReadName(n, fsNames, fsFns);
      if (read) {
        push({ ...at(n), taxonomy: 'fs:read', label: `${read}() (file contents)`, anchor: 'call' });
        // Callback form: `fs.readFile(path, (err, data) => …)` — the data parameter.
        const cb = n.arguments[n.arguments.length - 1];
        const data = (cb?.type === 'ArrowFunctionExpression' || cb?.type === 'FunctionExpression') && cb.params[1];
        if (data?.type === 'Identifier' && data.loc) push({ ...at(data), name: data.name, taxonomy: 'fs:read', label: `${read}() callback data` });
      }
      // `process.stdin.on('data', (chunk) => …)` / `rl.on('line', (line) => …)` over stdin.
      const c = n.callee;
      if (c?.type === 'MemberExpression' && memberName(c) === 'on' && n.arguments[0]?.type === 'StringLiteral' && (n.arguments[0].value === 'data' || n.arguments[0].value === 'line')) {
        const stdin = isProcessMember(c.object, 'stdin') || (c.object?.type === 'Identifier' && stdinReaders.has(c.object.name));
        const cb = n.arguments[1];
        const param = (cb?.type === 'ArrowFunctionExpression' || cb?.type === 'FunctionExpression') && cb.params[0];
        if (stdin && param?.type === 'Identifier' && param.loc) push({ ...at(param), name: param.name, taxonomy: 'stdin', label: `stdin '${n.arguments[0].value}' event` });
      }
    },
    ForOfStatement(p: any) {
      // `for await (const chunk of process.stdin)` / `for await (const line of rl)`
      const right = p.node.right;
      const stdin = isProcessMember(right, 'stdin') || (right?.type === 'Identifier' && stdinReaders.has(right.name));
      const decl = p.node.left?.type === 'VariableDeclaration' ? p.node.left.declarations[0]?.id : p.node.left;
      if (stdin && decl?.type === 'Identifier' && decl.loc) push({ ...at(decl), name: decl.name, taxonomy: 'stdin', label: 'stdin chunk' });
    },
  });
  return hits;
}

/** Detect script sources across files. */
export async function detectScriptSources(files: string[]): Promise<TaintSourceHit[]> {
  const out: TaintSourceHit[] = [];
  for (const file of files) {
    let code: string;
    try {
      code = await fs.readFile(file, 'utf8');
    } catch {
      continue;
    }
    out.push(...detectScriptSourcesInCode(code, file));
  }
  return out;
}
