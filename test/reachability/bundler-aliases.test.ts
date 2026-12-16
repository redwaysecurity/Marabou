import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { bundlerAliasTargets, loadBundlerAliases } from '../../src/reachability/entrypoints/bundler-aliases.js';

async function project(files: Record<string, string>) {
  const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-balias-')));
  for (const [f, c] of Object.entries(files)) {
    await fs.mkdir(path.dirname(path.join(root, f)), { recursive: true });
    await fs.writeFile(path.join(root, f), c);
  }
  return { root, aliases: await loadBundlerAliases(root) };
}

describe('loadBundlerAliases', () => {
  it('reads a webpack config assembled from several files, without executing it', async () => {
    const { root, aliases } = await project({
      'package.json': '{"scripts":{"build":"NODE_ENV=production webpack --config scripts/webpack/webpack.prod.js --progress"}}',
      'scripts/webpack/webpack.prod.js':
        "const { merge } = require('webpack-merge');\nconst common = require('./webpack.common.js');\nprocess.exit(1);\nmodule.exports = (env) => merge(common, { mode: 'production' });\n",
      'scripts/webpack/webpack.common.js': `const path = require('path');
module.exports = {
  resolve: {
    alias: {
      prismjs: require.resolve('prismjs'),
      '@app': path.resolve(__dirname, '../../src'),
      exact$: path.join(__dirname, 'shim.js'),
      react: 'preact/compat',
      fs: false,
    },
    modules: ['node_modules', path.resolve('node_modules'), path.resolve('public')],
  },
};
`,
    });
    expect(aliases.complete).toBe(true);
    expect(aliases.files.map((f) => path.relative(root, f)).sort()).toEqual(['scripts/webpack/webpack.common.js', 'scripts/webpack/webpack.prod.js']);
    expect(aliases.roots).toEqual([path.join(root, 'public')]);
    expect(bundlerAliasTargets('@app/core/x', aliases, true)).toEqual({ paths: [path.join(root, 'src/core/x'), path.join(root, 'public/@app/core/x')], bare: [] });
    expect(bundlerAliasTargets('exact', aliases, false).paths).toEqual([path.join(root, 'scripts/webpack/shim.js')]);
    expect(bundlerAliasTargets('exact/sub', aliases, false).paths).toEqual([]);
    expect(bundlerAliasTargets('react/jsx-runtime', aliases, false).bare).toEqual(['preact/compat/jsx-runtime']);
    expect(bundlerAliasTargets('fs', aliases, false)).toEqual({ paths: [], bare: [] });
  });

  it('reads Vite object and array aliases', async () => {
    const object = await project({
      'vite.config.ts': "import path from 'node:path';\nexport default defineConfig({ resolve: { alias: { '@': path.resolve(__dirname, './src'), '~lib': `${__dirname}/lib` } } });\n",
    });
    expect(object.aliases.complete).toBe(true);
    expect(bundlerAliasTargets('@/a', object.aliases, false).paths).toEqual([path.join(object.root, 'src/a')]);
    expect(bundlerAliasTargets('~lib', object.aliases, false).paths).toEqual([path.join(object.root, 'lib')]);
    const array = await project({
      'vite.config.mjs': "export default { resolve: { alias: [{ find: '@', replacement: new URL('./src', import.meta.url).pathname }] } };\n",
    });
    expect(bundlerAliasTargets('@/a', array.aliases, false).paths).toEqual([path.join(array.root, 'src/a')]);
  });

  it('is incomplete when something that redirects requests cannot be read', async () => {
    const cases: Record<string, string> = {
      'a spread': 'module.exports = { resolve: { alias: { ...shared } } };',
      'a computed key': 'module.exports = { resolve: { alias: { [name]: "/x" } } };',
      'a non-literal value': 'module.exports = { resolve: { alias: { a: pick("a") } } };',
      'a non-literal alias object': 'module.exports = { resolve: { alias: makeAliases() } };',
      'a RegExp find': 'export default { resolve: { alias: [{ find: /^~/, replacement: "/x" }] } };',
      'a computed module replacement': 'module.exports = { plugins: [new webpack.NormalModuleReplacementPlugin(/a/, (r) => { r.request = pick(r.request); })] };',
      'a syntax error': 'module.exports = {{{',
    };
    for (const [name, code] of Object.entries(cases)) {
      const { aliases } = await project({ 'webpack.config.js': code });
      expect(aliases.complete, name).toBe(false);
      expect(aliases.why, name).toBeTruthy();
    }
  });

  it('a resolver plugin is found in the AST, wherever it is written', async () => {
    const cases: Record<string, string> = {
      'after a nested alias object': "module.exports = { resolve: { alias: { a: '/x' }, plugins: [new TsconfigPathsPlugin()] } };",
      'pushed onto the config': 'module.exports = { webpack: { configure: (config) => { config.resolve.plugins.push(new Plugin()); return config; } } };',
      'assigned': 'const c = base();\nc.resolve.plugins = [new Plugin()];\nmodule.exports = c;',
      'a plugin list that is not a literal': 'module.exports = { resolve: { plugins: resolverPlugins } };',
      'a Rollup/Vite resolveId hook': "export default { plugins: [{ name: 'x', resolveId(source) { return map[source]; } }] };",
    };
    for (const [name, code] of Object.entries(cases)) {
      const { aliases } = await project({ 'webpack.config.js': code });
      expect(aliases.complete, name).toBe(false);
      expect(aliases.why, name).toBeTruthy();
    }
    const fine: Record<string, string> = {
      'an empty plugin list': "module.exports = { resolve: { alias: { a: '/x' }, plugins: [] } };",
      'the words only in a comment': "// resolve: { plugins: [x] } and resolveId( were removed\nmodule.exports = { resolve: { alias: { a: '/x' } } };",
    };
    for (const [name, code] of Object.entries(fine)) expect((await project({ 'webpack.config.js': code })).aliases.complete, name).toBe(true);
  });

  it('a project with no bundler config has no aliases, and that is complete', async () => {
    const { aliases } = await project({ 'package.json': '{}' });
    expect(aliases).toEqual({
      rules: [], roots: [], complete: true, files: [], rewrites: [], strings: [], dynamicIncludes: [], entries: [],
      entriesComplete: false, entriesWhy: 'no bundler config naming an entry was found', copies: [], copiesComplete: true,
    });
  });

  it('reads a module replacement that only rewrites the request with literals', async () => {
    const { aliases } = await project({
      'webpack.config.js': `const webpack = require('webpack');
module.exports = { plugins: [
  new webpack.NormalModuleReplacementPlugin(/^@acme\\/schema\\/dist\\/esm\\/(.*)$/, (resource) => {
    resource.request = resource.request.replace('@acme/schema/dist/esm', '@acme/schema/src');
  }),
  new webpack.NormalModuleReplacementPlugin(/^legacy-http$/, 'modern-http'),
] };
`,
    });
    expect(aliases.complete).toBe(true);
    expect(bundlerAliasTargets('@acme/schema/dist/esm/a/b', aliases, false).bare).toEqual(['@acme/schema/src/a/b']);
    expect(bundlerAliasTargets('legacy-http', aliases, false).bare).toEqual(['modern-http']);
    expect(bundlerAliasTargets('other', aliases, false)).toEqual({ paths: [], bare: [] });
  });

  it('every build script and every conventional config is read; only a dev-only config is left out', async () => {
    const { root, aliases } = await project({
      'package.json': JSON.stringify({
        scripts: {
          build: 'npm run build:app && npm run build:admin',
          'build:app': 'webpack --config build/app.prod.js',
          'build:admin': 'webpack -c build/admin.prod.js',
          dist: 'rollup --config build/rollup.lib.mjs',
          start: 'webpack serve --config build/dev.js',
          'dev:admin': 'webpack serve --config build/admin.prod.js --hot',
        },
      }),
      'build/app.prod.js': "module.exports = { resolve: { alias: { a: '/abs/a' } } };\n",
      'build/admin.prod.js': "module.exports = { resolve: { alias: { b: '/abs/b' } } };\n",
      'build/rollup.lib.mjs': 'export default { plugins: [commonjs({ dynamicRequireTargets: ["node_modules/x/*.js"] })] };\n',
      'build/dev.js': "module.exports = { resolve: { alias: { linked: findLinkedCheckout() } } };\n",
      'webpack.config.js': "module.exports = { resolve: { alias: { c: '/abs/c' } } };\n",
    });
    expect(aliases.files.map((f) => path.relative(root, f)).sort()).toEqual([
      'build/admin.prod.js', // named by a build script AND a dev script: read
      'build/app.prod.js',
      'build/rollup.lib.mjs',
      'webpack.config.js',
    ]);
    expect(aliases.rules.map((r) => r.key).sort()).toEqual(['a', 'b', 'c']);
    expect(aliases.complete).toBe(true); // build/dev.js, with its computed alias, was not read
    expect(aliases.dynamicIncludes).toEqual(['dynamicRequireTargets']); // a guard found in ANY build config counts
  });

  it('with no build script naming a config, a dev script\'s config is read too', async () => {
    const { root, aliases } = await project({
      'package.json': '{"scripts":{"start":"webpack serve --config build/dev.js"}}',
      'build/dev.js': "module.exports = { resolve: { alias: { linked: findLinkedCheckout() } } };\n",
    });
    expect(aliases.files.map((f) => path.relative(root, f))).toEqual(['build/dev.js']);
    expect(aliases.complete).toBe(false);
  });

  it('records the options that make a bundler include modules for an unreadable request', async () => {
    const { aliases } = await project({
      'webpack.config.js':
        'module.exports = { module: { parser: { javascript: { exprContextRegExp: /^\\.\\// } } }, plugins: [new webpack.ContextReplacementPlugin(/moment[/\\\\]locale$/, /de|fr/)] };\n',
    });
    expect(aliases.dynamicIncludes.sort()).toEqual(['ContextReplacementPlugin', 'exprContextRegExp']);
  });
});

describe('loadBundlerAliases: the build\'s entries', () => {
  const src = { 'src/a.ts': '', 'src/b.tsx': '', 'src/c.js': '', 'src/index.js': '', 'src/admin/main.ts': '' };
  const entriesOf = async (files: Record<string, string>) => {
    const { root, aliases } = await project({ ...src, ...files });
    return { entries: aliases.entries.map((f) => path.relative(root, f)).sort(), complete: aliases.entriesComplete, why: aliases.entriesWhy };
  };

  it('webpack: a string, an array, an object, descriptor objects; extensions resolved; packages skipped', async () => {
    expect((await entriesOf({ 'webpack.config.js': "module.exports = { entry: './src/a.ts' };" })).entries).toEqual(['src/a.ts']);
    expect((await entriesOf({ 'webpack.config.js': "module.exports = { entry: ['core-js/stable', './src/a', './src/b'] };" })).entries).toEqual(['src/a.ts', 'src/b.tsx']);
    const object = await entriesOf({
      'webpack.config.js': `const path = require('path');
const admin = path.resolve(__dirname, 'src/admin/main.ts');
module.exports = { entry: { app: './src/a.ts', multi: ['./src/b.tsx', 'whatwg-fetch'], admin: { import: admin, dependOn: 'app' }, c: { import: ['./src/c.js'] } } };`,
    });
    expect(object).toEqual({ entries: ['src/a.ts', 'src/admin/main.ts', 'src/b.tsx', 'src/c.js'], complete: true, why: undefined });
  });

  it('webpack with no entry uses its default, ./src/index', async () => {
    expect(await entriesOf({ 'webpack.config.js': 'module.exports = { mode: "production" };' })).toEqual({ entries: ['src/index.js'], complete: true, why: undefined });
    expect((await entriesOf({ 'package.json': '{"devDependencies":{"webpack":"^5.0.0"}}' })).entries).toEqual(['src/index.js']);
  });

  it('entries from every build config are united', async () => {
    const r = await entriesOf({
      'package.json': '{"scripts":{"build:app":"webpack --config build/app.js","build:admin":"webpack --config build/admin.js"}}',
      'build/app.js': "module.exports = { entry: { app: './src/a.ts' } };",
      'build/admin.js': "module.exports = { entry: './src/admin/main.ts' };",
    });
    expect(r.entries).toEqual(['src/a.ts', 'src/admin/main.ts']);
  });

  it('Vite: rollupOptions.input, multi-page HTML inputs, the index.html default, lib.entry', async () => {
    const html = (script: string) => `<!doctype html><body><script type="module" src="${script}"></script><script src="https://cdn.example/x.js"></script></body>`;
    expect(
      (await entriesOf({
        'vite.config.ts':
          "import { resolve } from 'node:path';\nexport default defineConfig({ build: { rollupOptions: { input: { main: path.resolve(__dirname, 'index.html'), admin: path.resolve(__dirname, 'admin/index.html') } } } });",
        'index.html': html('/src/a.ts'),
        'admin/index.html': html('../src/admin/main.ts'),
      })).entries,
    ).toEqual(['src/a.ts', 'src/admin/main.ts']);
    expect((await entriesOf({ 'vite.config.ts': 'export default {};', 'index.html': html('/src/b.tsx') })).entries).toEqual(['src/b.tsx']);
    expect((await entriesOf({ 'vite.config.ts': "export default { build: { lib: { entry: './src/c.js' } } };" })).entries).toEqual(['src/c.js']);
    expect((await entriesOf({ 'vite.config.ts': 'export default {};' })).complete).toBe(false);
  });

  it('an HTML entry: every way a page starts a module is read, or the entries are incomplete', async () => {
    const page = (body: string) => ({ 'vite.config.ts': 'export default {};', 'index.html': `<!doctype html><body>${body}</body>` });
    const quoted = '<script type="module" src="/src/a.ts"></script>';
    expect((await entriesOf(page(`${quoted}<script type=module src=/src/b.tsx></script>`))).entries).toEqual(['src/a.ts', 'src/b.tsx']);
    expect((await entriesOf(page(`${quoted}<script type="module">\n  import './src/c.js';\n  import('/src/admin/main.ts');\n</script>`))).entries).toEqual(['src/a.ts', 'src/admin/main.ts', 'src/c.js']);
    const dynamic = await entriesOf(page(`${quoted}<script type="module">import(window.entry);</script>`));
    expect(dynamic.complete).toBe(false);
    expect(dynamic.why).toContain('index.html');
    // A classic inline script imports nothing a bundler follows; JSON and other data blocks are not scripts.
    const inert = await entriesOf(page(`${quoted}<script>window.dataLayer = [];</script><script type="application/ld+json">{"a":1}</script>`));
    expect(inert).toMatchObject({ entries: ['src/a.ts'], complete: true });
  });

  it('a build driven by a Node script: the config it loads is read, or the build is not known', async () => {
    const pkg = (extra = {}) => JSON.stringify({ scripts: { build: 'node scripts/build.js', postinstall: 'node scripts/patch.js' }, devDependencies: { webpack: '5.0.0' }, ...extra });
    const found = await project({
      ...src, 'src/admin.js': '', 'scripts/patch.js': '',
      'package.json': pkg(),
      'scripts/build.js': "const webpack = require('webpack');\nconst config = require('../config/webpack.config');\nwebpack(config).run(() => {});\n",
      'config/webpack.config.js': "module.exports = { entry: { main: './src/index.js', admin: './src/admin.js' }, resolve: { alias: { '@': './src' } } };",
    });
    expect(found.aliases.entries.map((f) => path.relative(found.root, f)).sort()).toEqual(['src/admin.js', 'src/index.js']);
    expect(found.aliases.rules.map((r) => r.key)).toEqual(['@']);
    const hidden = await project({ ...src, 'package.json': pkg(), 'scripts/build.js': "require(process.env.BUILDER)();\n", 'scripts/patch.js': '' });
    expect(hidden.aliases.complete).toBe(false);
    expect(hidden.aliases.entriesComplete).toBe(false);
    expect(hidden.aliases.why).toContain('scripts/build.js');
    // A bundler run from the command line is not a driven build, whatever else the scripts run.
    const cli = await project({ ...src, 'scripts/patch.js': '', 'package.json': JSON.stringify({ scripts: { build: 'webpack', postinstall: 'node scripts/patch.js' }, devDependencies: { webpack: '5.0.0' } }) });
    expect(cli.aliases).toMatchObject({ complete: true, entriesComplete: true });
  });

  it('Rollup input and esbuild entryPoints / command lines', async () => {
    expect((await entriesOf({ 'rollup.config.mjs': "export default { input: ['src/a.ts', 'src/c.js'] };" })).entries).toEqual(['src/a.ts', 'src/c.js']);
    expect((await entriesOf({ 'rollup.config.mjs': "export default [{ input: { a: 'src/a.ts' } }, { input: 'src/b.tsx' }];" })).entries).toEqual(['src/a.ts', 'src/b.tsx']);
    expect(
      (await entriesOf({ 'package.json': '{"scripts":{"build":"esbuild src/a.ts out=src/b.tsx --bundle --outdir=dist && echo done"}}' })).entries,
    ).toEqual(['src/a.ts', 'src/b.tsx']);
    // A program built for Node is not a bundle the browser loads.
    expect((await entriesOf({ 'package.json': '{"scripts":{"gen":"esbuild ./src/c.js --bundle --platform=node | node"}}' })).entries).toEqual([]);
    expect(
      (await entriesOf({ 'webpack.config.js': "require('esbuild').build({ entryPoints: [{ in: './src/a.ts', out: 'a' }, './src/c.js'] });" })).entries,
    ).toEqual(['src/a.ts', 'src/c.js']);
  });

  it('an entry that cannot be read makes the entries incomplete, with the reason', async () => {
    const cases: Record<string, string> = {
      'a function': 'module.exports = { entry: () => ({ app: "./src/a.ts" }) };',
      'a call': "module.exports = { entry: glob.sync('./src/*.ts') };",
      'a computed value in the map': 'module.exports = { entry: { app: "./src/a.ts", other: pick() } };',
      'a spread': 'module.exports = { entry: { ...shared, app: "./src/a.ts" } };',
      'a file that does not exist': 'module.exports = { entry: "./src/gone.ts" };',
    };
    for (const [name, code] of Object.entries(cases)) {
      const r = await entriesOf({ 'webpack.config.js': code });
      expect(r.complete, name).toBe(false);
      expect(r.why, name).toMatch(/entr/);
    }
    expect((await entriesOf({ 'package.json': '{"scripts":{"build":"esbuild src/*.ts --bundle"}}' })).complete).toBe(false);
  });
});

describe("loadBundlerAliases: the build's copy rules", () => {
  const base = { 'node_modules/a/min/x.js': '', 'node_modules/@s/b/dist/y.js': '', 'public/robots.txt': '', 'static/z.js': '' };
  const copiesOf = async (files: Record<string, string>) => {
    const { root, aliases } = await project({ ...base, ...files });
    return { copies: aliases.copies.map((f) => path.relative(root, f)).sort(), complete: aliases.copiesComplete, why: aliases.copiesWhy };
  };

  it('CopyWebpackPlugin: object and legacy array forms, globs, contexts, const patterns', async () => {
    expect(
      await copiesOf({
        'webpack.config.js': `const Copy = require('copy-webpack-plugin');
const patterns = [{ from: 'node_modules/a/min/**/*.js', to: 'a' }, 'static', { from: 'dist', context: 'node_modules/@s/b' }];
module.exports = { plugins: [new Copy({ patterns })] };`,
      }),
    ).toEqual({ copies: ['node_modules/@s/b/dist', 'node_modules/a/min', 'static'], complete: true, why: undefined });
    expect((await copiesOf({ 'webpack.config.js': "const Copy = require('copy-webpack-plugin');\nmodule.exports = { plugins: [new Copy([{ from: 'static' }])] };" })).copies).toEqual(['static']);
  });

  it('Rollup and esbuild copy plugins, Vite publicDir (default, set, disabled), CRA public/', async () => {
    expect((await copiesOf({ 'rollup.config.mjs': "import copy from 'rollup-plugin-copy';\nexport default { input: 'static/z.js', plugins: [copy({ targets: [{ src: ['node_modules/a/min/*', 'static/*'], dest: 'dist' }] })] };" })).copies).toEqual(['node_modules/a/min', 'static']);
    expect((await copiesOf({ 'webpack.config.js': "import { copy } from 'esbuild-plugin-copy';\nbuild({ plugins: [copy({ assets: { from: ['./node_modules/a/min/*'], to: ['./x'] } })] });" })).copies).toEqual(['node_modules/a/min']);
    expect((await copiesOf({ 'vite.config.ts': 'export default {};' })).copies).toEqual(['public']);
    expect((await copiesOf({ 'vite.config.ts': "export default { publicDir: 'static' };" })).copies).toEqual(['static']);
    expect((await copiesOf({ 'vite.config.ts': 'export default { publicDir: false };' })).copies).toEqual([]);
    expect((await copiesOf({ 'package.json': '{"dependencies":{"react-scripts":"5.0.0"}}' })).copies).toEqual(['public']);
  });

  it('a node_modules path an npm script spells is a copy source', async () => {
    const r = await copiesOf({ 'package.json': '{"scripts":{"postinstall":"cp -r node_modules/a/min public/vendor && ./node_modules/.bin/tsc","x":"copyfiles \\"node_modules/@s/b/dist/**\\" out"}}' });
    expect(r.copies).toEqual(['node_modules/@s/b/dist', 'node_modules/a/min']);
  });

  it('a rule that cannot be read makes the copies incomplete, with the reason', async () => {
    const head = "const Copy = require('copy-webpack-plugin');\n";
    const cases: Record<string, string> = {
      'a computed source': head + 'module.exports = { plugins: [new Copy({ patterns: [{ from: dir() }] })] };',
      'computed patterns': head + 'module.exports = { plugins: [new Copy({ patterns: list() })] };',
      'a spread': head + "module.exports = { plugins: [new Copy({ patterns: [...more, 'static'] })] };",
      'never called here': head + 'module.exports = { plugins: make(Copy) };',
    };
    for (const [name, code] of Object.entries(cases)) {
      const r = await copiesOf({ 'webpack.config.js': code });
      expect(r.complete, name).toBe(false);
      expect(r.why, name).toMatch(/copy/);
    }
  });
});
