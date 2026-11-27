import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { detectSources } from '../../src/reachability/taint/sources.js';

/**
 * Generic auto sink-alias detection is pure (Babel, no Jelly), so the receiver-
 * proving that keeps it SOUND (no false-confirmed on an unrelated `.get`) is
 * tested hermetically here. The end-to-end value-flow is covered by
 * `auto-sink-alias.e2e.test.ts`.
 */
describe('detectSources — auto sink-alias (generic, sound)', () => {
  let tmp: string;
  beforeEach(async () => {
    tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-auto-alias-'));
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

  it('anchors a wrapper with detached lowercase methods (factory + var-bound receivers)', async () => {
    const api = await write(
      'api.ts',
      `import axios from 'axios';
       export const Client = (b) => {
         const api = axios.create({ baseURL: b });
         return { get: api.get, post: api.post };
       };`,
    );
    const app = await write(
      'App.tsx',
      `import { Client } from './api';
       export function run(q) {
         const direct = Client('https://x').get(q);   // factory-call receiver
         const c = Client('https://x');
         const bound = c.post(q);                       // same-file var bound to factory
         return [direct, bound];
       }`,
    );
    const { autoSinkAliasHits } = await detectSources([api, app], { autoSinkAlias: true });

    // Both receivers resolve to the axios wrapper; the URL arg (index 0) is `q`.
    const getHit = autoSinkAliasHits.find((h) => h.method === 'get' && h.via === 'Client');
    const postHit = autoSinkAliasHits.find((h) => h.method === 'post' && h.via === 'c');
    expect(getHit).toBeDefined();
    expect(getHit!.package).toBe('axios');
    expect(getHit!.args[0]?.name).toBe('q');
    expect(postHit).toBeDefined();
    expect(postHit!.package).toBe('axios');
  });

  it('does NOT anchor an unrelated `.get` (Map/cache collision stays sound)', async () => {
    const api = await write(
      'api.ts',
      `import axios from 'axios';
       export const Client = (b) => {
         const api = axios.create({ baseURL: b });
         return { get: api.get };   // a lowercase 'get' wrapper method exists...
       };`,
    );
    // ...but this `get` is on a plain Map, not the wrapper — must NOT be a sink.
    const app = await write(
      'App.tsx',
      `export function run(u) {
         const cache = new Map();
         return cache.get(u);
       }`,
    );
    const { autoSinkAliasHits } = await detectSources([api, app], { autoSinkAlias: true });
    expect(autoSinkAliasHits.some((h) => h.via === 'cache')).toBe(false);
    // No wrapper call exists in the app, so nothing is anchored at all.
    expect(autoSinkAliasHits.length).toBe(0);
  });

  it('is off by default (no autoSinkAlias option → no hits)', async () => {
    const api = await write(
      'api.ts',
      `import axios from 'axios';
       export const Client = (b) => { const api = axios.create({ baseURL: b }); return { get: api.get }; };`,
    );
    const app = await write(
      'App.tsx',
      `import { Client } from './api';
       export function run(q) { return Client('https://x').get(q); }`,
    );
    const { autoSinkAliasHits } = await detectSources([api, app]);
    expect(autoSinkAliasHits.length).toBe(0);
  });
});
