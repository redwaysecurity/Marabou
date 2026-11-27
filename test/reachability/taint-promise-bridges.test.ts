import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { detectSources } from '../../src/reachability/taint/sources.js';

/**
 * Detection half of the promise bridge (pure Babel, no Jelly). What matters is
 * the SPAN: the engine finds the `%PROMISE_FULFILLED_VALUES` variable by the
 * allocating node's exact source span, so an off-by-one here silently produces
 * no bridge at all rather than a wrong one.
 */
describe('detectSources — promise continuations', () => {
  let tmp: string;
  beforeEach(async () => {
    tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-promise-'));
  });
  afterEach(async () => {
    await fs.rm(tmp, { recursive: true, force: true });
  });

  async function write(rel: string, content: string): Promise<string> {
    const abs = path.join(tmp, rel);
    await fs.mkdir(path.dirname(abs), { recursive: true });
    await fs.writeFile(abs, content, 'utf8');
    return abs;
  }

  it('records Promise.resolve(v) with the span of the resolve call', async () => {
    // Single line so the span is easy to state exactly.
    const file = await write('a.ts', `export const p = Promise.resolve(userInput);\n`);
    const { promiseBridges } = await detectSources([file]);
    expect(promiseBridges).toHaveLength(1);
    const b = promiseBridges[0]!;
    // `Promise.resolve(userInput)` starts at column 18 (1-based) and ends after
    // the closing paren — Jelly prints the same span inside the token repr.
    expect(b.promise).toMatchObject({ line: 1, col: 18, endLine: 1, endCol: 44 });
    expect(b.from).toHaveLength(1);
    expect(b.from[0]).toMatchObject({ line: 1, name: 'userInput' });
  });

  it('records a .then callback\'s returns against the promise .then allocates', async () => {
    const file = await write(
      'b.ts',
      `p.then((v) => {\n  const w = v;\n  return w;\n});\n`,
    );
    const { promiseBridges } = await detectSources([file]);
    const b = promiseBridges.find((x) => x.promise.line === 1);
    expect(b).toBeDefined();
    expect(b!.from).toHaveLength(1);
    expect(b!.from[0]).toMatchObject({ line: 3, name: 'w' });
  });

  it('records a concise arrow body', async () => {
    const file = await write('c.ts', `p.then((v) => transform(v));\n`);
    const { promiseBridges } = await detectSources([file]);
    expect(promiseBridges).toHaveLength(1);
    expect(promiseBridges[0]!.from[0]).toMatchObject({ line: 1, col: 15 });
  });

  it('ignores a NESTED function\'s return — it fulfils its own caller, not this promise', async () => {
    const file = await write(
      'd.ts',
      `p.then((v) => {\n  const inner = () => { return leaked; };\n  return kept;\n});\n`,
    );
    const { promiseBridges } = await detectSources([file]);
    const b = promiseBridges.find((x) => x.promise.line === 1)!;
    const names = b.from.map((f) => f.name);
    expect(names).toContain('kept');
    expect(names).not.toContain('leaked');
  });

  it('emits nothing for an imported (non-inline) .then callback', async () => {
    // Cross-file binding resolution is out of this per-file pass's reach; the
    // Promise.resolve half still carries the common case.
    const file = await write('e.ts', `q.then(handler);\n`);
    const { promiseBridges } = await detectSources([file]);
    expect(promiseBridges).toHaveLength(0);
  });
});
