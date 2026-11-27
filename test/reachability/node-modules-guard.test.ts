import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { ensureNodeModules } from '../../src/reachability/index.js';
import { MarabouError } from '../../src/core/index.js';

describe('ensureNodeModules', () => {
  let tmp: string;
  beforeEach(async () => {
    tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-nm-'));
  });
  afterEach(async () => {
    await fs.rm(tmp, { recursive: true, force: true });
  });

  it('throws an actionable MarabouError when node_modules is missing', async () => {
    await expect(ensureNodeModules(tmp)).rejects.toBeInstanceOf(MarabouError);
    await ensureNodeModules(tmp).catch((e: MarabouError) => {
      expect(e.message).toContain('node_modules not found');
      expect(e.hint).toMatch(/npm install|yarn install/);
    });
  });

  it('passes when node_modules exists', async () => {
    await fs.mkdir(path.join(tmp, 'node_modules'));
    await expect(ensureNodeModules(tmp)).resolves.toBeUndefined();
  });
});
