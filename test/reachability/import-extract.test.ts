import { describe, expect, it } from 'vitest';
import { extractImports } from '../../src/reachability/analysis/import-extract.js';

/**
 * The shared import extractor is the single source of truth for every module-graph
 * walker (app closure, load closure, dynamic-site classifier). These lock in the
 * behavior the three used to implement separately.
 */
describe('extractImports', () => {
  it('captures every literal static form (import/export-from/side-effect/require/dynamic-import)', () => {
    const code = `
      import a from './a';
      import { b } from 'pkg-b';
      export { c } from './c';
      export * from './d';
      import './side-effect';
      const e = require('pkg-e');
      const f = await import('pkg-f');
    `;
    const { statics } = extractImports(code);
    expect(new Set(statics)).toEqual(
      new Set(['./a', 'pkg-b', './c', './d', './side-effect', 'pkg-e', 'pkg-f']),
    );
  });

  it('skips type-only imports/exports (erased at runtime, never loaded)', () => {
    const code = `
      import type { T } from './types';
      import { type Only } from './inline-types-only';
      export type { U } from './more-types';
      import { type Mixed, real } from './mixed';
    `;
    const { statics } = extractImports(code);
    // whole \`import type\`/\`export type\` dropped; a value import that merely carries
    // an inline \`type\` specifier is kept (it still loads the module at runtime).
    expect(statics).not.toContain('./types');
    expect(statics).not.toContain('./more-types');
    expect(statics).toContain('./mixed');
  });

  /**
   * Flow, not TypeScript. React Native's own `index.js` opens with ~70 of these,
   * and Babel cannot enable the `flow` and `typescript` plugins together — so a
   * single TS pass hard-fails on RN core, which is why `parseModule` retries with
   * the Flow dialect. If that retry regressed, RN's entry file would fall back to
   * the regex scan, where `import typeof` DOES look like a real import: every one
   * of those ~70 component modules would be recorded as loadable.
   */
  it('skips Flow `import typeof` (type-only, erased at runtime)', () => {
    const code = `
      import typeof Button from './Libraries/Components/Button';
      import typeof Clipboard from './Libraries/Components/Clipboard/Clipboard';
      import typeof TextInput from './Libraries/Components/TextInput/TextInput';
      import typeof {Named} from './Libraries/Named';
      import realThing from './runtime/thing';
      const lazy = require('./runtime/lazy');
    `;
    const { statics } = extractImports(code);
    expect(statics).toEqual(['./runtime/thing', './runtime/lazy']);
  });

  it('parses a Flow module at all — the dialect retry behind the RN entry file', () => {
    // Flow-only syntax that the TypeScript plugin rejects outright. Reaching the
    // regex fallback here would still "work", so the assertion is on the RESULT
    // the fallback cannot produce: the type-only import excluded.
    const code = `
      import typeof Thing from './type-only';
      type Props = {+readOnly: string, ...};
      function f(x: ?string): Props %checks { return x; }
      const real = require('./real');
    `;
    const { statics } = extractImports(code);
    expect(statics).toEqual(['./real']);
  });

  it('survives a malformed line without inventing a load', () => {
    // A truncated paste (`port typeof` for `import typeof`). Babel runs with
    // errorRecovery, so the broken line becomes an expression statement rather
    // than taking the whole file down.
    const code = `
      port typeof Button from './Libraries/Components/Button';
      import typeof Clipboard from './Libraries/Components/Clipboard';
      import real from './real';
    `;
    const { statics } = extractImports(code);
    expect(statics).toContain('./real');
    expect(statics).not.toContain('./Libraries/Components/Clipboard');
  });

  it('does NOT match import/require text inside comments or strings', () => {
    const code = `
      // import x from './commented-out';
      const s = "require('./in-a-string')";
      import real from './real';
    `;
    const { statics } = extractImports(code);
    expect(statics).toEqual(['./real']);
  });

  it('flags a bare/computed dynamic require as external-capable', () => {
    const { hasExternalDynamic, hasLocalDynamic } = extractImports('const m = require(name);');
    expect(hasExternalDynamic).toBe(true);
    expect(hasLocalDynamic).toBe(false);
  });

  it('flags a relative-prefixed dynamic require/import as local-only', () => {
    const r = extractImports("const m = require('./' + name);");
    expect(r.hasLocalDynamic).toBe(true);
    expect(r.hasExternalDynamic).toBe(false);
    const t = extractImports('const m = await import(`../mods/${name}`);');
    expect(t.hasLocalDynamic).toBe(true);
    expect(t.hasExternalDynamic).toBe(false);
  });

  it('treats a spread require(...args) as opaque/external', () => {
    expect(extractImports('require(...args);').hasExternalDynamic).toBe(true);
  });

  it('falls back to a regex scan when Babel cannot parse the file', () => {
    // Deliberately unparseable under both TS and Flow, but literal imports remain
    // extractable and a non-literal require is conservatively flagged.
    const code = `
      import x from './still-visible';
      const y = require(dynamicName);
      @@@ this is not valid js @@@ <<< >>>
    `;
    const { statics, hasExternalDynamic } = extractImports(code);
    expect(statics).toContain('./still-visible');
    expect(hasExternalDynamic).toBe(true);
  });
});
