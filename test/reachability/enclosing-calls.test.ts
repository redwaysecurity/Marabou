import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { attachEnclosingCalls } from '../../src/reachability/taint/enclosing-calls.js';
import type { TaintPathNode } from '../../src/reachability/taint/types.js';

const SRC = [
  'export function run(input: string) {', // 1
  '  const trimmed = input.trim();', // 2
  '  const built = wrap(trimmed);', // 3
  '  log(`prefix ${built}`);', // 4
  '  return apiClient.get(built);', // 5
  '}', // 6
].join('\n');

/** A path node at a variable binding (name in `label` as `'name'`). */
function node(name: string | null, line: number, col = 1): TaintPathNode {
  return { label: name ? `'${name}'` : 'CallExpression', file: 'sample.ts', line, col };
}

describe('attachEnclosingCalls', () => {
  let dir: string;

  beforeAll(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-ec-'));
    await fs.writeFile(path.join(dir, 'sample.ts'), SRC, 'utf8');
  });
  afterAll(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  async function enrich(nodes: TaintPathNode[]): Promise<TaintPathNode[]> {
    await attachEnclosingCalls([{ path: nodes }], dir);
    return nodes;
  }

  it('resolves a variable submitted as a DIRECT argument', async () => {
    const [n] = await enrich([node('trimmed', 3)]);
    expect(n!.call).toBe('wrap(trimmed)');
  });

  it('records WHERE the call is, separately from where the variable is declared', async () => {
    // `built` is declared on line 3 and submitted on line 5. Jelly anchors the
    // hop on the declaration; the reader wants the use. Both must be present —
    // pairing line 3 with the text of line 5 is what read as a wrong hop.
    const [n] = await enrich([node('built', 3)]);
    expect(n!.call).toBe('apiClient.get(built)');
    expect(n!.line).toBe(3);
    expect(n!.callLine).toBe(5);
    expect(n!.callCol).toBe(10); // 1-based column of `apiClient` in `  return apiClient.get(built);`
  });

  it('records the call line even when it is the declaration line', async () => {
    const [n] = await enrich([node('input', 1)]);
    expect(n!.call).toBe('input.trim()');
    expect(n!.callLine).toBe(2);
  });

  it('resolves a variable used as a member-call RECEIVER', async () => {
    const [n] = await enrich([node('input', 1)]);
    expect(n!.call).toBe('input.trim()');
  });

  it('prefers a DIRECT argument over a nested (template) occurrence', async () => {
    // `built` appears in both `log(`…${built}`)` (nested) and `apiClient.get(built)`
    // (direct) — the direct submission wins.
    const [n] = await enrich([node('built', 3)]);
    expect(n!.call).toBe('apiClient.get(built)');
  });

  it('resolves an unnamed call-result node by position', async () => {
    const [n] = await enrich([node(null, 2, 20)]); // inside `input.trim()`
    expect(n!.call).toBe('input.trim()');
  });

  it('leaves a variable that is never submitted to a call untouched', async () => {
    const [n] = await enrich([node('nowhere', 3)]);
    expect(n!.call).toBeUndefined();
  });

  it('skips modeled/synthetic nodes (no real source file)', async () => {
    const [n] = await enrich([{ label: 'value', file: '(unknown)', line: -1, col: -1 }]);
    expect(n!.call).toBeUndefined();
  });
});
