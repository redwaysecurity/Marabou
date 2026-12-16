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

describe('detectEntryPoints — a mount call is found through the BINDING of the module, not the usual spelling (audit item 6)', () => {
  let tmp: string;
  beforeEach(async () => {
    tmp = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-ep6-')));
  });
  afterEach(async () => {
    await fs.rm(tmp, { recursive: true, force: true });
  });
  const write = async (files: Record<string, string>): Promise<void> => {
    for (const [rel, content] of Object.entries(files)) {
      await fs.mkdir(path.dirname(path.join(tmp, rel)), { recursive: true });
      await fs.writeFile(path.join(tmp, rel), content);
    }
  };
  const detect = async (platform: 'web' | 'react-native') => (await detectEntryPoints(tmp, { platform })).map((f) => path.relative(tmp, f)).sort();
  // A second file that mounts in the usual spelling: without it the conventional fallbacks would rescue the app.
  const WIDGET = "import { createRoot } from 'react-dom/client';\ncreateRoot(document.getElementById('w')).render(null);\n";
  const PKG = JSON.stringify({ dependencies: { react: '18.0.0', 'react-dom': '18.0.0' } });

  it('web: a named import, a renamed default, a require and Preact are mounts', async () => {
    const forms: Record<string, string> = {
      'a named import': "import { render } from 'react-dom';\nrender(null, document.body);\n",
      'an aliased named import': "import { hydrate as boot } from 'react-dom';\nboot(null, document.body);\n",
      'a default import under another name': "import ReactDom from 'react-dom';\nReactDom.render(null, document.body);\n",
      'a namespace import': "import * as Dom from 'react-dom/client';\nDom['createRoot'](document.body).render(null);\n",
      'a destructured require': "const { render: mount } = require('react-dom');\nmount(null, document.body);\n",
      'Preact': "import { render, h } from 'preact';\nrender(h('div'), document.body);\n",
    };
    for (const [name, code] of Object.entries(forms)) {
      await write({ 'package.json': PKG, 'app/boot.js': code, 'widgets/w.js': WIDGET });
      expect(await detect('web'), name).toEqual(['app/boot.js', 'widgets/w.js']);
    }
  });

  it('web: a function that merely shares the name, or a binding that is never called, is not a mount', async () => {
    await write({
      'package.json': PKG,
      'widgets/w.js': WIDGET,
      'app/chart.js': "import { render } from './canvas';\nrender(null);\n",
      'app/portal.js': "import { createPortal } from 'react-dom';\nexport const p = (n) => createPortal(n, document.body);\n",
      'app/types.ts': "import type { render } from 'react-dom';\nexport type R = typeof render;\n",
    });
    expect(await detect('web')).toEqual(['widgets/w.js']);
  });

  it('react-native: AppRegistry under another name, destructured, or through the namespace', async () => {
    const forms: Record<string, string> = {
      'an aliased import': "import { AppRegistry as Registry } from 'react-native';\nRegistry.registerComponent('a', () => null);\n",
      'a destructured method': "import { AppRegistry } from 'react-native';\nconst { registerComponent } = AppRegistry;\nregisterComponent('a', () => null);\n",
      'the namespace': "import * as RN from 'react-native';\nRN.AppRegistry.registerComponent('a', () => null);\n",
      'Expo under another name': "import { registerRootComponent as boot } from 'expo';\nboot(() => null);\n",
    };
    const TASK = "import { AppRegistry } from 'react-native';\nAppRegistry.registerHeadlessTask('t', () => async () => {});\n";
    for (const [name, code] of Object.entries(forms)) {
      await write({ 'package.json': '{}', 'src/boot.js': code, 'src/task.js': TASK });
      expect(await detect('react-native'), name).toEqual(['src/boot.js', 'src/task.js']);
    }
  });
});
