import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const read = (p: string): string => fs.readFileSync(path.join(root, p), 'utf8');

/**
 * `dist/` is the PACKAGED CLI (package.json `bin`), not what the server runs: the
 * 2026-12-02 audit found it 51 commits behind while README, sintaxe.txt and
 * CLAUDE.md all told users to run it. Two guarantees pin the fix: the server's
 * entry point compiles it on every start, and the docs lead with the source CLI.
 */
describe('scripts/marabou.sh keeps the packaged CLI current', () => {
  const script = read('scripts/marabou.sh');

  it('compiles dist/ on `up` and on `rebuild`', () => {
    expect(script).toMatch(/^ensure_dist\(\) \{/m);
    expect(script).toMatch(/npm run --silent build/);
    expect(script).toMatch(/^\s+up\)\s+db_up; ensure_dist; server_up ;;/m);
    expect(script).toMatch(/^web_build\(\) \{\n\s+ensure_dist/m);
  });

  it('can be skipped explicitly, like the web build', () => {
    expect(script).toMatch(/MARABOU_SKIP_BUILD/);
  });
});

describe('the docs recommend the source CLI for development', () => {
  it.each(['README.md', 'sintaxe.txt', 'CLAUDE.md', 'SETUP.md'])('%s mentions `npx tsx src/cli.ts` before `node dist/cli.js`', (file) => {
    const text = read(file);
    const src = text.indexOf('npx tsx src/cli.ts');
    const dist = text.indexOf('node dist/cli.js');
    expect(src).toBeGreaterThan(-1);
    if (dist !== -1) expect(src).toBeLessThan(dist);
  });
});
