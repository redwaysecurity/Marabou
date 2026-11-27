import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { MarabouError } from '../../src/core/index.js';
import { listDir, readFileWithin, resolveWithin, searchSource } from '../../src/server/source-access.js';

const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/rn-vulnerable-app',
);

describe('source-access sandbox', () => {
  it('resolves a path inside the root', () => {
    expect(resolveWithin(fixture, 'src/greeting.js')).toBe(path.join(fixture, 'src/greeting.js'));
    expect(resolveWithin(fixture, '')).toBe(fixture);
  });

  it('rejects `../` traversal', () => {
    expect(() => resolveWithin(fixture, '../secret')).toThrow(MarabouError);
    expect(() => resolveWithin(fixture, 'src/../../secret')).toThrow(MarabouError);
  });

  it('rejects an absolute path outside the root', () => {
    expect(() => resolveWithin(fixture, '/etc/passwd')).toThrow(MarabouError);
  });

  it('lists a directory (dirs first, node_modules hidden)', async () => {
    const entries = await listDir(fixture, '');
    const names = entries.map((e) => e.name);
    expect(names).toContain('src');
    expect(names).not.toContain('node_modules');
    // dirs sort before files
    const firstFileIdx = entries.findIndex((e) => e.type === 'file');
    const lastDirIdx = entries.map((e) => e.type).lastIndexOf('dir');
    if (firstFileIdx !== -1 && lastDirIdx !== -1) expect(lastDirIdx).toBeLessThan(firstFileIdx);
  });

  it('reads a file with a language hint', async () => {
    const f = await readFileWithin(fixture, 'src/greeting.js');
    expect(f.language).toBe('javascript');
    expect(f.content).toContain('renderGreeting');
  });

  it('throws a clean MarabouError (not a raw ENOENT) for a missing in-project file', async () => {
    // A deep-analysis evidence path can point at a dependency-internal, package
    // -relative location that isn't at this project-relative path — must not leak
    // a raw "ENOENT ... stat" as a 500.
    await expect(readFileWithin(fixture, 'ext/descriptor/index.js')).rejects.toBeInstanceOf(MarabouError);
    await expect(readFileWithin(fixture, 'ext/descriptor/index.js')).rejects.toThrow(/not found/i);
  });

  it('searches source and returns file + line matches (skipping node_modules)', async () => {
    const res = await searchSource(fixture, 'renderGreeting');
    expect(res.matches.length).toBeGreaterThan(0);
    const hit = res.matches.find((m) => m.file === 'src/greeting.js');
    expect(hit).toBeDefined();
    expect(hit!.line).toBeGreaterThan(0);
    expect(hit!.preview).toContain('renderGreeting');
    // Never leaks node_modules paths.
    expect(res.matches.every((m) => !m.file.includes('node_modules'))).toBe(true);
  });

  it('is case-insensitive and returns empty for a miss', async () => {
    expect((await searchSource(fixture, 'RENDERGREETING')).matches.length).toBeGreaterThan(0);
    expect((await searchSource(fixture, 'zzz-not-present-zzz')).matches).toHaveLength(0);
  });
});
