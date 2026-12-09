import { describe, expect, it } from 'vitest';
import { detectScriptSourcesInCode, SCRIPT_SOURCE_TRUST, SCRIPT_TAXONOMIES } from '../../src/reachability/taint/script-sources.js';

/** Script-context sources (phase B, 2026-12-07): one test per source kind. */
const hits = (code: string) => detectScriptSourcesInCode(code, '/p/scripts/x.mjs').map((h) => `${h.taxonomy}|${h.name ?? (h.anchor ?? 'expr')}|${h.line}`);

describe('script sources', () => {
  it('cli:argv — process.argv, a binding derived from it, and a parsed command line', () => {
    const h = hits("const args = process.argv.slice(2);\nconst [, , out] = process.argv;\nconst opts = minimist(process.argv.slice(2));\n");
    expect(h).toContain('cli:argv|args|1');
    expect(h).toContain('cli:argv|out|2');
    expect(h).toContain('cli:argv|opts|3');
    expect(h).toContain('cli:argv|expr|1');
  });

  it('env — a read of one variable and the binding it initialises', () => {
    const h = hits("const token = process.env.API_TOKEN;\nrun(process.env['TARGET']);\nconst { HOME, ...rest } = process.env;\n");
    expect(h).toContain('env|token|1');
    expect(h).toContain('env|expr|1');
    expect(h).toContain('env|expr|2');
    expect(h).toContain('env|HOME|3');
  });

  it('fs:read — sync, promise, callback and stream reads, through any fs import form', () => {
    const h = hits(
      "import { readFile } from 'node:fs/promises';\nimport fs from 'fs';\nconst a = await readFile('a.txt', 'utf8');\nconst b = fs.readFileSync('b.txt');\nfs.readFile('c.txt', (err, data) => use(data));\nconst s = fs.createReadStream('d.txt');\nconst c = await fs.promises.readFile('e.txt');\n",
    );
    for (const want of ['fs:read|a|3', 'fs:read|call|3', 'fs:read|b|4', 'fs:read|data|5', 'fs:read|s|6', 'fs:read|c|7']) expect(h).toContain(want);
    // An unrelated `readFile` (not from fs) is not a source.
    expect(hits("import { readFile } from './store.js';\nconst x = await readFile('k');\n")).toEqual([]);
  });

  it('stdin — data events, async iteration and a readline interface over stdin', () => {
    const h = hits(
      "process.stdin.on('data', (chunk) => use(chunk));\nfor await (const piece of process.stdin) use(piece);\nconst rl = readline.createInterface({ input: process.stdin });\nrl.on('line', (line) => use(line));\n",
    );
    expect(h).toContain('stdin|chunk|1');
    expect(h).toContain('stdin|piece|2');
    expect(h).toContain('stdin|line|4');
  });

  it('every taxonomy has a trust note saying who controls it', () => {
    for (const t of SCRIPT_TAXONOMIES) expect(SCRIPT_SOURCE_TRUST[t].length).toBeGreaterThan(10);
  });
});
