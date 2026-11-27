import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { resolveAppModuleClosure } from '../../src/reachability/entrypoints/resolve.js';

describe('resolveAppModuleClosure', () => {
  let tmp: string;
  beforeEach(async () => {
    // Canonical: the closure reports real paths, and macOS's temp dir is a symlink.
    tmp = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-resolve-')));
  });
  afterEach(async () => {
    await fs.rm(tmp, { recursive: true, force: true });
  });

  async function write(rel: string, content: string): Promise<void> {
    const abs = path.join(tmp, rel);
    await fs.mkdir(path.dirname(abs), { recursive: true });
    await fs.writeFile(abs, content, 'utf8');
  }
  const rel = (files: string[]): string[] =>
    files.map((f) => path.relative(tmp, f).replace(/\\/g, '/')).sort();

  it('bridges a JS entry into a TS app (the RN index.js → App.tsx pattern)', async () => {
    await write('index.js', "import App from './src/App';\nApp();\n");
    await write('src/App.tsx', "import {x} from './util';\nexport default () => x;\n");
    await write('src/util.ts', 'export const x = 1;\n');
    const closure = await resolveAppModuleClosure([path.join(tmp, 'index.js')], tmp);
    expect(rel(closure)).toEqual(['index.js', 'src/App.tsx', 'src/util.ts']);
  });

  it('follows require(), side-effect imports, and dynamic import()', async () => {
    await write(
      'index.js',
      "import './polyfill';\nconst a = require('./a');\nimport('./b');\n",
    );
    await write('polyfill.ts', 'globalThis.p = 1;\n');
    await write('a.tsx', 'export const a = 1;\n');
    await write('b.ts', 'export const b = 2;\n');
    const closure = await resolveAppModuleClosure([path.join(tmp, 'index.js')], tmp);
    expect(rel(closure)).toEqual(['a.tsx', 'b.ts', 'index.js', 'polyfill.ts']);
  });

  it('resolves a directory index and RN platform variants', async () => {
    await write('index.js', "import './feature';\nimport './comp';\n");
    await write('feature/index.tsx', 'export const f = 1;\n');
    await write('comp.native.tsx', 'export const c = 1;\n');
    const closure = await resolveAppModuleClosure([path.join(tmp, 'index.js')], tmp);
    expect(rel(closure)).toContain('feature/index.tsx');
    expect(rel(closure)).toContain('comp.native.tsx');
  });

  it('does not follow bare package imports or escape the project', async () => {
    await write('index.js', "import 'lodash';\nimport rn from 'react-native';\nimport './local';\n");
    await write('local.ts', 'export const l = 1;\n');
    const closure = await resolveAppModuleClosure([path.join(tmp, 'index.js')], tmp);
    expect(rel(closure)).toEqual(['index.js', 'local.ts']); // no lodash / react-native
  });

  it('follows tsconfig paths/baseUrl aliases into local files', async () => {
    await write(
      'tsconfig.json',
      '{ "compilerOptions": { "baseUrl": ".", "paths": { "*": ["src/*"] } } } // jsonc ok\n',
    );
    await write('index.js', "import App from './src/App';\n");
    await write(
      'src/App.tsx',
      "import { helper } from 'utils/helper';\nimport Comp from 'components';\nexport default () => helper() + Comp;\n",
    );
    await write('src/utils/helper.ts', 'export const helper = () => 1;\n');
    await write('src/components/index.tsx', 'export default 1;\n');
    const closure = await resolveAppModuleClosure([path.join(tmp, 'index.js')], tmp);
    expect(rel(closure)).toContain('src/utils/helper.ts'); // via paths '*' → src/*
    expect(rel(closure)).toContain('src/components/index.tsx'); // + directory index
    expect(rel(closure)).not.toContain('lodash'); // real package still skipped
  });

  it('follows babel-plugin-module-resolver root + alias', async () => {
    await write(
      'babel.config.js',
      "module.exports = { presets: [], plugins: [['module-resolver', { root: ['./src'], alias: { '@svc': './src/services' } }], 'other'] };\n",
    );
    await write('index.js', "import App from './src/App';\n");
    await write(
      'src/App.tsx',
      "import { u } from 'utils';\nimport { s } from '@svc/api';\nexport default () => u + s;\n",
    );
    await write('src/utils.ts', 'export const u = 1;\n');
    await write('src/services/api.ts', 'export const s = 1;\n');
    const closure = await resolveAppModuleClosure([path.join(tmp, 'index.js')], tmp);
    expect(rel(closure)).toContain('src/utils.ts'); // via root ['./src']
    expect(rel(closure)).toContain('src/services/api.ts'); // via alias '@svc'
  });

  it('never pulls JSON/asset imports into the closure', async () => {
    await write('tsconfig.json', '{ "compilerOptions": { "baseUrl": ".", "paths": { "*": ["src/*"] } } }\n');
    await write('index.js', "import App from './src/App';\n");
    await write(
      'src/App.tsx',
      "import data from 'data.json';\nimport icon from 'assets/icon.svg';\nimport { u } from 'util';\nexport default () => u;\n",
    );
    await write('src/data.json', '{ "a": 1 }\n');
    await write('src/assets/icon.svg', '<svg></svg>\n');
    await write('src/util.ts', 'export const u = 1;\n');
    const closure = await resolveAppModuleClosure([path.join(tmp, 'index.js')], tmp);
    expect(rel(closure)).toContain('src/util.ts');
    expect(rel(closure).some((f) => f.endsWith('.json') || f.endsWith('.svg'))).toBe(false);
  });

  it('follows tsconfig `extends` for baseUrl + paths (monorepo base config)', async () => {
    // paths live in the EXTENDED base; the child only extends it.
    await write(
      'tsconfig.base.json',
      '{ "compilerOptions": { "baseUrl": ".", "paths": { "@app/*": ["src/*"], "@exact": ["src/thing"] } } }',
    );
    await write('tsconfig.json', '{ "extends": "./tsconfig.base.json" }');
    await write('index.js', "import App from './src/App';\n");
    await write('src/App.tsx', "import { u } from '@app/util';\nimport { t } from '@exact';\nexport default () => u + t;\n");
    await write('src/util.ts', 'export const u = 1;\n');
    await write('src/thing.ts', 'export const t = 2;\n');
    const closure = await resolveAppModuleClosure([path.join(tmp, 'index.js')], tmp);
    expect(rel(closure)).toContain('src/util.ts'); // wildcard alias via extends
    expect(rel(closure)).toContain('src/thing.ts'); // non-wildcard (exact) alias
  });

  it('reads aliases from jsconfig.json when there is no tsconfig', async () => {
    await write('jsconfig.json', '{ "compilerOptions": { "baseUrl": ".", "paths": { "~/*": ["lib/*"] } } }');
    await write('index.js', "import { m } from '~/mod';\n");
    await write('lib/mod.ts', 'export const m = 1;\n');
    const closure = await resolveAppModuleClosure([path.join(tmp, 'index.js')], tmp);
    expect(rel(closure)).toContain('lib/mod.ts');
  });

  it('resolves .ios / .android platform variants', async () => {
    await write('index.js', "import './a';\nimport './b';\n");
    await write('a.ios.ts', 'export const a = 1;\n');
    await write('b.android.tsx', 'export const b = 2;\n');
    const closure = await resolveAppModuleClosure([path.join(tmp, 'index.js')], tmp);
    expect(rel(closure)).toContain('a.ios.ts');
    expect(rel(closure)).toContain('b.android.tsx');
  });

  it('terminates on a circular import graph', async () => {
    await write('index.js', "import './a';\n");
    await write('a.ts', "import './b';\nexport const a = 1;\n");
    await write('b.ts', "import './a';\nexport const b = 2;\n"); // cycle back to a
    const closure = await resolveAppModuleClosure([path.join(tmp, 'index.js')], tmp);
    expect(rel(closure)).toEqual(['a.ts', 'b.ts', 'index.js']);
  });

  /**
   * A micro-frontend shell: the app is a wrapper and its whole UI ships as a private
   * package. The dependency boundary is the right default, but a package named by
   * `--analyze-packages` must be descended into — that list also feeds the taint
   * pass's `appFiles`, so this is what makes the UI's sources and sinks visible.
   */
  describe('includePackages', () => {
    beforeEach(async () => {
      await write('index.js', "import '@acme/ui';\nimport 'other-dep';\n");
      await write(
        'node_modules/@acme/ui/package.json',
        JSON.stringify({ name: '@acme/ui', main: 'dist/index.js' }),
      );
      await write('node_modules/@acme/ui/dist/index.js', "require('./page');\n");
      await write('node_modules/@acme/ui/dist/page.js', "require('@acme/common');\n");
      await write(
        'node_modules/@acme/common/package.json',
        JSON.stringify({ name: '@acme/common', main: 'index.js' }),
      );
      await write('node_modules/@acme/common/index.js', 'module.exports = 1;\n');
      await write(
        'node_modules/other-dep/package.json',
        JSON.stringify({ name: 'other-dep', main: 'index.js' }),
      );
      await write('node_modules/other-dep/index.js', 'module.exports = 2;\n');
    });

    it('stops at the dependency boundary by default', async () => {
      const closure = await resolveAppModuleClosure([path.join(tmp, 'index.js')], tmp);
      expect(rel(closure)).toEqual(['index.js']);
    });

    it('descends into an included package and follows its own relative imports', async () => {
      const closure = await resolveAppModuleClosure([path.join(tmp, 'index.js')], tmp, [
        '@acme/ui',
      ]);
      expect(rel(closure)).toContain('node_modules/@acme/ui/dist/index.js');
      expect(rel(closure)).toContain('node_modules/@acme/ui/dist/page.js');
    });

    it('does not leak into packages that were not included', async () => {
      const closure = await resolveAppModuleClosure([path.join(tmp, 'index.js')], tmp, [
        '@acme/ui',
      ]);
      // `@acme/ui` requires `@acme/common`, and the app imports `other-dep` — neither
      // was asked for, so both stay behind the boundary (Jelly's job).
      expect(rel(closure)).not.toContain('node_modules/@acme/common/index.js');
      expect(rel(closure)).not.toContain('node_modules/other-dep/index.js');
    });

    it('follows a cross-package import when both packages are included', async () => {
      const closure = await resolveAppModuleClosure([path.join(tmp, 'index.js')], tmp, [
        '@acme/ui',
        '@acme/common',
      ]);
      expect(rel(closure)).toContain('node_modules/@acme/common/index.js');
    });

    /** A micro-frontend ships a whole scope; naming ten packages by hand invites a
     *  typo that would silently exclude one. */
    it('accepts a scope wildcard (`@acme/*`) covering every package in the scope', async () => {
      const closure = await resolveAppModuleClosure([path.join(tmp, 'index.js')], tmp, [
        '@acme/*',
      ]);
      expect(rel(closure)).toContain('node_modules/@acme/ui/dist/index.js');
      expect(rel(closure)).toContain('node_modules/@acme/ui/dist/page.js');
      expect(rel(closure)).toContain('node_modules/@acme/common/index.js'); // same scope
      expect(rel(closure)).not.toContain('node_modules/other-dep/index.js'); // different scope
    });

    it('a scope wildcard does not match a look-alike scope', async () => {
      const closure = await resolveAppModuleClosure([path.join(tmp, 'index.js')], tmp, [
        '@acmecorp/*',
      ]);
      expect(rel(closure)).toEqual(['index.js']);
    });

    it('ignores a bare `*` rather than treating all of node_modules as app code', async () => {
      const closure = await resolveAppModuleClosure([path.join(tmp, 'index.js')], tmp, ['*']);
      expect(rel(closure)).toEqual(['index.js']);
    });
  });
});
