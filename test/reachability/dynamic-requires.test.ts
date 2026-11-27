import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { classifyDynamicLoadSites } from '../../src/reachability/analysis/dynamic-requires.js';

describe('classifyDynamicLoadSites', () => {
  let dir: string;
  let file: string;

  beforeAll(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-dr-'));
    file = path.join(dir, 'a.js');
    await fs.writeFile(
      file,
      [
        "const x = 'y';", // 1
        "require('./' + x);", // 2  local (relative concat)
        'require(`./sub/${x}`);', // 3  local (relative template)
        'require(x);', // 4  external (bare identifier)
        "require('some-pkg/' + x);", // 5  external (non-relative prefix)
        'import(`${x}/lib`);', // 6  external (dynamic import, empty prefix)
      ].join('\n'),
      'utf8',
    );
  });

  afterAll(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  it('classifies relative specifiers as local and the rest as external-capable', async () => {
    const sites = [2, 3, 4, 5, 6].map((ln) => `${file}:${ln}:1`);
    const res = await classifyDynamicLoadSites(sites);
    expect(res.local).toBe(2); // lines 2, 3
    expect(res.externalCapable).toBe(3); // lines 4, 5, 6
  });

  it('is empty for no sites', async () => {
    expect(await classifyDynamicLoadSites([])).toEqual({ externalCapable: 0, local: 0 });
  });

  it('counts an unreadable location as external (conservative)', async () => {
    const res = await classifyDynamicLoadSites([`${dir}/missing.js:3:1`]);
    expect(res.externalCapable).toBe(1);
    expect(res.local).toBe(0);
  });
});
