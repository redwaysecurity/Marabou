import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { detectBundlers, detectBundleScope, nodeImportIn } from '../../src/reachability/analysis/bundle-scope.js';

describe('nodeImportIn: which Node-only imports survive compilation', () => {
  const erased: Record<string, string> = {
    'import type': "import type { RequestOptions } from 'http';\nexport const f = (o: RequestOptions) => o;\n",
    'export type from': "export type { RequestOptions } from 'http';\n",
    'a binding used only as an annotation': "import { RequestOptions } from 'http';\nexport function f(o: RequestOptions): void {}\n",
    'a binding used only in generics, typeof types and interfaces':
      "import fs, { Stats } from 'fs';\ninterface A extends Stats { x: Array<Stats>; y: typeof fs }\nconst v = {} as Stats;\nexport type B = A;\nexport { v };\n",
    'an inline type specifier': "import { type Server } from 'node:http';\nlet s: Server;\n",
    'the text only in a comment or a string': "// import fs from 'fs'\nexport const s = \"require('fs')\";\n",
    'a property spelled like the binding': "import { Stats } from 'fs';\nexport const o = { Stats: 1 };\nlet t: Stats;\nconsole.log(o.Stats);\n",
  };
  const real: Record<string, string> = {
    'a binding called': "import { request } from 'http';\nrequest('x');\n",
    'a binding used as a value and as a type': "import { Agent } from 'https';\nlet a: Agent = new Agent();\n",
    'a side-effect import': "import 'node:fs';\n",
    'require': "const fs = require('fs');\n",
    'import()': "export const load = () => import('node:child_process');\n",
    'a value re-export': "export { readFile } from 'fs';\n",
    'export *': "export * from 'os';\n",
    'a binding re-exported': "import { Stats } from 'fs';\nexport { Stats };\n",
    'a binding in a shorthand property': "import { Stats } from 'fs';\nexport const o = { Stats };\n",
    'a class that extends it': "import { Agent } from 'http';\nexport class A extends Agent {}\n",
    "a server renderer's Node build": "import { renderToPipeableStream } from 'react-dom/server.node';\nrenderToPipeableStream(null);\n",
  };

  it('erased imports are not counted in a TypeScript file', () => {
    for (const [name, code] of Object.entries(erased)) expect(nodeImportIn(code, '/p/a.ts', false), name).toBeUndefined();
  });

  it('imports with a run-time effect are counted', () => {
    for (const [name, code] of Object.entries(real)) expect(nodeImportIn(code, '/p/a.ts', false), name).toBeDefined();
  });

  it('when the configuration keeps unused imports, only `import type` is erased', () => {
    expect(nodeImportIn(erased['import type']!, '/p/a.ts', true)).toBeUndefined();
    expect(nodeImportIn(erased['export type from']!, '/p/a.ts', true)).toBeUndefined();
    expect(nodeImportIn(erased['a binding used only as an annotation']!, '/p/a.ts', true)).toBe('http');
    // `import { type X } from 'm'` is kept as `import {} from 'm'` under verbatimModuleSyntax.
    expect(nodeImportIn(erased['an inline type specifier']!, '/p/a.ts', true)).toBe('node:http');
  });

  it('the plain server-renderer entry is not a Node-only import: it has a browser build', () => {
    expect(nodeImportIn("import ReactDOMServer from 'react-dom/server';\nReactDOMServer.renderToString(null);\n", '/p/a.tsx', false)).toBeUndefined();
  });

  it('a JavaScript file erases nothing but `import type`', () => {
    expect(nodeImportIn("import { Stats } from 'fs';\n", '/p/a.js', false)).toBe('fs');
    expect(nodeImportIn("import type { Stats } from 'fs';\n", '/p/a.js', false)).toBeUndefined();
  });
});

describe('detectBundleScope: an import used only as a type', () => {
  async function scope(extra: Record<string, string>) {
    const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-bscope-')));
    const files: Record<string, string> = {
      'package.json': '{"dependencies":{"react-dom":"18.0.0"},"devDependencies":{"webpack":"5.0.0"}}',
      'src/index.tsx': "import { createRoot } from 'react-dom/client';\nimport './q';\ncreateRoot(el).render(null);\n",
      'src/q.ts': "import { RequestOptions } from 'http';\nexport const f = (o: RequestOptions) => o;\n",
      ...extra,
    };
    for (const [f, c] of Object.entries(files)) {
      await fs.mkdir(path.dirname(path.join(root, f)), { recursive: true });
      await fs.writeFile(path.join(root, f), c);
    }
    return detectBundleScope(root, [path.join(root, 'src/index.tsx'), path.join(root, 'src/q.ts')], { platform: 'web' });
  }

  it('does not make the app Node code by default', async () => {
    expect((await scope({})).browserOnly).toBe(true);
    expect((await scope({ 'tsconfig.json': '{ "compilerOptions": { "strict": true, "verbatimModuleSyntax": false } }' })).browserOnly).toBe(true);
  });

  it('does when the configuration keeps the import in the output', async () => {
    const kept: Record<string, Record<string, string>> = {
      verbatimModuleSyntax: { 'tsconfig.json': '{ "compilerOptions": { /* c */ "verbatimModuleSyntax": true, } }' },
      preserveValueImports: { 'tsconfig.json': '{ "compilerOptions": { "preserveValueImports": true } }' },
      'importsNotUsedAsValues: preserve': { 'tsconfig.json': '{ "compilerOptions": { "importsNotUsedAsValues": "preserve" } }' },
      'an extended tsconfig': {
        'tsconfig.json': '{ "extends": "./tsconfig.base.json" }',
        'tsconfig.base.json': '{ "compilerOptions": { "verbatimModuleSyntax": true } }',
      },
      'a nearer tsconfig': { 'src/tsconfig.json': '{ "compilerOptions": { "verbatimModuleSyntax": true } }' },
      'Babel onlyRemoveTypeImports': {
        'babel.config.js': "module.exports = { presets: [['@babel/preset-typescript', { onlyRemoveTypeImports: true }]] };\n",
      },
      'Babel config in package.json': {
        'package.json':
          '{"dependencies":{"react-dom":"18.0.0"},"devDependencies":{"webpack":"5.0.0"},"babel":{"presets":[["@babel/preset-typescript",{"onlyRemoveTypeImports":true}]]}}',
      },
    };
    for (const [name, extra] of Object.entries(kept)) {
      const s = await scope(extra);
      expect(s.browserOnly, name).toBe(false);
      expect(s.reason, name).toContain('imports http');
    }
  });
});

describe('detectBundleScope: a custom server-rendered app is not browser-only', () => {
  // The client: a bundled SPA that hydrates. The server (server.js) renders the same
  // components with react-dom/server and is NOT in the client's import closure.
  const client = {
    'src/index.tsx': "import { hydrateRoot } from 'react-dom/client';\nimport { App } from './App';\nhydrateRoot(el, <App />);\n",
    'src/App.tsx': 'export const App = () => null;\n',
    'server.js':
      "const express = require('express');\nconst { renderToString } = require('react-dom/server');\nconst { App } = require('./dist/App');\nexpress().get('*', (q, s) => s.send(renderToString(App()))).listen(3000);\n",
  };
  async function scope(pkg: object, files: Record<string, string> = client, appFiles = ['src/index.tsx', 'src/App.tsx']) {
    const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-ssr-')));
    for (const [f, c] of Object.entries({ ...files, 'package.json': JSON.stringify(pkg) })) {
      await fs.mkdir(path.dirname(path.join(root, f)), { recursive: true });
      await fs.writeFile(path.join(root, f), c);
    }
    return detectBundleScope(root, appFiles.map((f) => path.join(root, f)), { platform: 'web' });
  }
  const dev = { webpack: '^5.0.0' };

  it('Express + react-dom/server: caught by the server-framework dependency', async () => {
    const s = await scope({ dependencies: { express: '^4.0.0', 'react-dom': '18.0.0' }, devDependencies: dev, scripts: { start: 'node server.js' } });
    expect(s).toEqual({ browserOnly: false, reason: 'the project depends on express, which runs code in Node' });
  });

  it('a server on bare node:http with no framework: caught by the start script that runs it', async () => {
    const s = await scope({ dependencies: { 'react-dom': '18.0.0' }, devDependencies: dev, scripts: { build: 'webpack', start: 'NODE_ENV=production node server.js' } });
    expect(s).toEqual({ browserOnly: false, reason: 'the "start" script runs server.js in Node' });
  });

  it('a server file inside the analysed closure: caught by its Node-only import', async () => {
    const s = await scope(
      { dependencies: { 'react-dom': '18.0.0' }, devDependencies: dev },
      { ...client, 'src/render.ts': "import { createServer } from 'node:http';\ncreateServer(() => {}).listen(3000);\n" },
      ['src/index.tsx', 'src/App.tsx', 'src/render.ts'],
    );
    expect(s.browserOnly).toBe(false);
    expect(s.reason).toBe('src/render.ts imports node:http, which only Node provides');
  });

  it('declared runtime scripts: caught before anything is read', async () => {
    const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-ssr-')));
    expect(await detectBundleScope(root, [], { platform: 'web', hasRuntimeScripts: true })).toEqual({
      browserOnly: false,
      reason: 'the project declares runtime scripts, which Node executes',
    });
  });

  // The command HEAD decides, never a word somewhere in the command.
  const base = { dependencies: { 'react-dom': '18.0.0' }, devDependencies: dev };
  const nodeRuns: Record<string, Record<string, string>> = {
    'a server file named like a static server (node serve.js)': { start: 'node serve.js' },
    'a path that contains a tool name': { 'serve:ssr': 'node dist/my-ng-app/server/server.mjs' },
    'a build followed by a server': { start: 'vite build && node server.js' },
    'a flag spelled like a tool': { start: 'node server.js --turbo' },
    'a script name outside the usual ones': { ssr: 'node ssr.js' },
    'another script name': { api: 'tsx api/index.ts' },
    'reached through npm run': { start: 'npm run boot', boot: 'node server.js' },
    'a process manager': { start: 'pm2 start server.js' },
    'a watcher': { dev: 'nodemon server.js' },
    'several commands at once': { dev: 'concurrently "vite" "node server.js"' },
    'a shell script': { start: './run.sh' },
    'a command this reader does not know': { start: 'my-launcher --prod' },
  };
  for (const [name, scripts] of Object.entries(nodeRuns)) {
    it(`not browser-only: ${name}`, async () => {
      const s = await scope({ ...base, scripts: { build: 'webpack', ...scripts } }, { ...client, 'server.js': '' });
      expect(s.browserOnly, s.reason).toBe(false);
    });
  }

  const browserBuilds: Record<string, Record<string, string>> = {
    'bundler dev servers': { start: 'webpack serve --mode development', dev: 'vite', preview: 'vite preview' },
    'a static file server': { serve: 'serve -s build', start: 'cross-env PORT=3000 react-scripts start' },
    'tooling scripts that run Node files': { build: 'node scripts/build.js', postinstall: 'node scripts/patch.js', lint: 'eslint .', test: 'jest', 'test:e2e': 'node e2e/run.js' },
    'known tools under any name': { validate: 'tsc --noEmit && eslint . && prettier --check .', tidy: 'rimraf dist && echo done' },
    'npm run to a bundler': { start: 'npm run dev', dev: 'vite' },
  };
  for (const [name, scripts] of Object.entries(browserBuilds)) {
    it(`still browser-only: ${name}`, async () => {
      const s = await scope({ ...base, scripts: { build: 'webpack', ...scripts } }, { ...client, 'server.js': '' });
      expect(s.browserOnly, s.reason).toBe(true);
    });
  }

  it('the same client with a bundler start script and no server is browser-only', async () => {
    const s = await scope({ dependencies: { 'react-dom': '18.0.0' }, devDependencies: dev, scripts: { start: 'webpack serve', build: 'webpack' } }, { ...client, 'server.js': '' });
    expect(s.browserOnly).toBe(true);
  });
});

describe('detectBundlers: only bundlers whose handling of a dynamic request is documented', () => {
  async function support(deps: Record<string, string>, installed: Record<string, string> = {}) {
    const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-bundlers-')));
    await fs.writeFile(path.join(root, 'package.json'), JSON.stringify({ devDependencies: deps }));
    for (const [name, version] of Object.entries(installed)) {
      await fs.mkdir(path.join(root, 'node_modules', name), { recursive: true });
      await fs.writeFile(path.join(root, 'node_modules', name, 'package.json'), JSON.stringify({ name, version }));
    }
    return detectBundlers(root);
  }

  it('webpack 5, Rollup, Vite 7 or earlier and esbuild qualify', async () => {
    expect(await support({ webpack: '^5.0.0' }, { webpack: '5.97.1' })).toEqual({ supported: true, why: 'webpack 5.97.1' });
    expect((await support({ vite: '^7.1.0', esbuild: '0.25.0' }, { vite: '7.1.2' })).supported).toBe(true);
    expect((await support({ rollup: '^4.0.0' })).supported).toBe(true);
    expect((await support({ 'react-scripts': '5.0.1' }, { webpack: '5.88.0' })).supported).toBe(true);
  });

  it('everything else keeps the rule for code Node runs', async () => {
    const no: Record<string, [Record<string, string>, Record<string, string>]> = {
      'no bundler': [{}, {}],
      'webpack 4': [{ webpack: '^4.46.0' }, { webpack: '4.46.0' }],
      'the installed webpack decides, not the declared range': [{ webpack: '^5.0.0' }, { webpack: '4.47.0' }],
      'Vite 8': [{ vite: '^8.0.0' }, { vite: '8.4.1' }],
      Parcel: [{ parcel: '^2.12.0' }, {}],
      'Parcel beside webpack 5': [{ webpack: '^5.0.0', parcel: '^2.0.0' }, { webpack: '5.97.1' }],
      Rspack: [{ '@rspack/core': '^1.0.0' }, {}],
      'a wrapper whose webpack is not installed': [{ 'react-scripts': '5.0.1' }, {}],
      'esbuild with a loader that defines a global require': [{ esbuild: '0.25.0', requirejs: '2.3.6' }, {}],
    };
    for (const [name, [deps, installed]] of Object.entries(no)) expect((await support(deps, installed)).supported, name).toBe(false);
  });
});
