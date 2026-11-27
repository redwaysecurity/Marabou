import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  detectEntryPoints,
  EntryPointError,
} from '../../src/reachability/entrypoints/detect.js';

const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/rn-vulnerable-app',
);

describe('detectEntryPoints', () => {
  it('detects the file calling AppRegistry.registerComponent', async () => {
    const eps = await detectEntryPoints(fixture);
    expect(eps).toHaveLength(1);
    expect(path.basename(eps[0]!)).toBe('index.js');
  });

  it('does not scan node_modules', async () => {
    const eps = await detectEntryPoints(fixture);
    expect(eps.every((e) => !e.includes('node_modules'))).toBe(true);
  });

  it('uses explicit overrides verbatim and resolves them', async () => {
    const eps = await detectEntryPoints(fixture, { entryPoints: ['index.js'] });
    expect(eps).toEqual([path.join(fixture, 'index.js')]);
  });

  it('throws EntryPointError for a non-existent override', async () => {
    await expect(
      detectEntryPoints(fixture, { entryPoints: ['does-not-exist.js'] }),
    ).rejects.toBeInstanceOf(EntryPointError);
  });

  it('throws EntryPointError when nothing can be detected', async () => {
    await expect(detectEntryPoints(path.join(fixture, 'src'))).rejects.toBeInstanceOf(
      EntryPointError,
    );
  });
});

describe('detectEntryPoints — other registration APIs', () => {
  let tmp: string;
  beforeEach(async () => {
    tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-ep-'));
  });
  afterEach(async () => {
    await fs.rm(tmp, { recursive: true, force: true });
  });

  async function write(rel: string, content: string): Promise<void> {
    const abs = path.join(tmp, rel);
    await fs.mkdir(path.dirname(abs), { recursive: true });
    await fs.writeFile(abs, content, 'utf8');
  }

  it('detects AppRegistry.registerHeadlessTask', async () => {
    await write(
      'taskIndex.js',
      "import {AppRegistry} from 'react-native';\nAppRegistry.registerHeadlessTask('Bg', () => require('./task'));\n",
    );
    const eps = await detectEntryPoints(tmp);
    expect(eps.map((e) => path.basename(e))).toEqual(['taskIndex.js']);
  });

  it('detects AppRegistry.registerRunnable', async () => {
    await write('run.js', "AppRegistry . registerRunnable('r', () => {});\n");
    const eps = await detectEntryPoints(tmp);
    expect(eps.map((e) => path.basename(e))).toEqual(['run.js']);
  });

  it('detects the Expo registerRootComponent entry point', async () => {
    await write(
      'index.js',
      "import { registerRootComponent } from 'expo';\nimport App from './App';\nregisterRootComponent(App);\n",
    );
    const eps = await detectEntryPoints(tmp);
    expect(eps.map((e) => path.basename(e))).toEqual(['index.js']);
  });

  it('finds a registration file in a subdirectory (walk)', async () => {
    await write('index.js', "console.log('no registration here');\n");
    await write(
      'src/bootstrap/entry.js',
      "import {AppRegistry} from 'react-native';\nAppRegistry.registerComponent('App', () => App);\n",
    );
    const eps = await detectEntryPoints(tmp);
    expect(eps.map((e) => path.basename(e))).toContain('entry.js');
  });

  it('collects multiple entry points (component + headless task)', async () => {
    await write('index.js', "AppRegistry.registerComponent('App', () => App);\n");
    await write('bg.js', "AppRegistry.registerHeadlessTask('Bg', () => require('./t'));\n");
    const eps = await detectEntryPoints(tmp);
    expect(eps.map((e) => path.basename(e)).sort()).toEqual(['bg.js', 'index.js']);
  });

  it('falls back to the file the `start` script runs (node server.js)', async () => {
    // A plain backend: no registration marker, no `main` — the entry is the file
    // its start script runs. `server.js` is NOT a conventional fallback name, so
    // this exercises the start-script path specifically.
    await write(
      'package.json',
      JSON.stringify({ name: 'be', scripts: { start: 'node server.js' }, dependencies: { express: '4.18.0' } }),
    );
    await write('server.js', "const express = require('express');\nexpress();\n");
    const eps = await detectEntryPoints(tmp);
    expect(eps.map((e) => path.basename(e))).toEqual(['server.js']);
  });

  it('parses an env-prefixed start script with a ts runner', async () => {
    await write(
      'package.json',
      JSON.stringify({
        name: 'be',
        scripts: { start: 'NODE_OPTIONS=--openssl-legacy-provider ts-node src/main.ts' },
        dependencies: { express: '4.18.0' },
      }),
    );
    await write('src/main.ts', 'export const x = 1;\n');
    const eps = await detectEntryPoints(tmp);
    expect(eps.map((e) => path.basename(e))).toEqual(['main.ts']);
  });
});
