import path from 'node:path';

/**
 * The shell-command reader shared by the script contexts and the browser-only
 * test: a script split into segments, a segment into words, and what the HEAD
 * of a segment runs. A leaf module (no analysis imports).
 */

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
export const PACKAGE_MANAGERS = new Set(['npm', 'yarn', 'pnpm', 'bun']);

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

export type Parsed =
  | { kind: 'none' }
  | { kind: 'npm-run'; script: string }
  | { kind: 'file'; runner: string; file: string }
  | { kind: 'bin'; cmd: string }
  | { kind: 'opaque' };

/** The words of a segment with leading `VAR=value` assignments and env wrappers (`cross-env NODE_ENV=x …`) removed. */
export function commandWords(segment: string): string[] {
  let w = words(segment);
  for (;;) {
    while (w.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(w[0]!)) w = w.slice(1);
    if (w.length && ENV_WRAPPERS.has(w[0]!)) {
      w = w.slice(1);
      continue;
    }
    break;
  }
  return w;
}

/** What one command segment runs. */
export function parseSegment(segment: string): Parsed {
  const w = commandWords(segment);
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
