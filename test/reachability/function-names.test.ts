import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { FunctionNamer, MODULE_FUNCTION_NAME } from '../../src/reachability/analysis/function-names.js';

/**
 * Names are looked up by the function's WHOLE span in JELLY's coordinates:
 * 1-based lines and columns, the end column one past the last character. Each
 * case names a single-line function by its exact source text, from which the
 * span is computed — a column off by one would name nothing at all.
 */
function namerFor(code: string): { at: (line: number, fnText: string) => string | undefined } {
  const dir = mkdtempSync(path.join(tmpdir(), 'marabou-names-'));
  const file = path.join(dir, 'App.tsx');
  writeFileSync(file, code);
  const lines = code.split('\n');
  const namer = new FunctionNamer();
  return {
    at: (line, fnText) => {
      const idx = lines[line - 1]!.indexOf(fnText);
      if (idx < 0) throw new Error(`"${fnText}" not on line ${line}`);
      const startCol = idx + 1;
      return namer.nameAt(file, { startLine: line, startCol, endLine: line, endCol: startCol + fnText.length });
    },
  };
}

describe('FunctionNamer', () => {
  const src = [
    'function load() {}', //                                   1
    'const save = () => {};', //                               2
    'const onSave = useCallback(() => {}, []);', //            3
    'useEffect(() => {}, []);', //                             4
    'class Api { get(url) {} handle = () => {}; }', //         5
    'export default function () {}', //                       6
    'const el = <Button onPress={() => {}} />;', //            7
    'obj.run = function () {};', //                            8
    'const o = { submit() {}, reset: () => {} };', //          9
    '(function () {})();', //                                  10
  ].join('\n');
  const n = namerFor(src);

  it('names declarations and the bindings holding a function', () => {
    expect(n.at(1, 'function load() {}')).toBe('load');
    expect(n.at(2, '() => {}')).toBe('save');
    expect(n.at(8, 'function () {}')).toBe('obj.run');
  });

  it('names a hook-wrapped callback by its variable, a bare one by its call', () => {
    expect(n.at(3, '() => {}')).toBe('onSave');
    expect(n.at(4, '() => {}')).toBe('useEffect(…) callback');
  });

  it('qualifies class members; object members are named by key alone', () => {
    expect(n.at(5, 'get(url) {}')).toBe('Api.get');
    expect(n.at(5, '() => {}')).toBe('Api.handle');
    expect(n.at(9, 'submit() {}')).toBe('submit');
    expect(n.at(9, '() => {}')).toBe('reset');
  });

  it('names a JSX handler by its element and attribute', () => {
    expect(n.at(7, '() => {}')).toBe('<Button onPress>');
  });

  it('names the default export', () => {
    expect(n.at(6, 'export default function () {}'.slice('export default '.length))).toBe('default export');
  });

  it('returns nothing for a nameless IIFE, a wrong span or a missing file', () => {
    expect(n.at(10, 'function () {}')).toBeUndefined();
    expect(n.at(2, 'save = () => {}')).toBeUndefined();
    expect(
      new FunctionNamer().nameAt('/no/such/file.js', { startLine: 1, startCol: 1, endLine: 1, endCol: 2 }),
    ).toBeUndefined();
  });

  it('tells the module apart from a function starting at the same position', () => {
    const code = 'function f() {}\nf();\n';
    const dir = mkdtempSync(path.join(tmpdir(), 'marabou-names-'));
    const file = path.join(dir, 'm.js');
    writeFileSync(file, code);
    const namer = new FunctionNamer();
    // Program spans the whole file (Babel end = line 3, col 0 → Jelly col 1).
    expect(namer.nameAt(file, { startLine: 1, startCol: 1, endLine: 3, endCol: 1 })).toBe(MODULE_FUNCTION_NAME);
    expect(namer.nameAt(file, { startLine: 1, startCol: 1, endLine: 1, endCol: 16 })).toBe('f');
  });

  it('writes signatures without type annotations', () => {
    const code = [
      'function load(path: string, opts = {}, ...rest: any[]) {}', // 1
      'const f = ({ a, b }: Props, [x]: number[], c?: number) => {};', // 2
      '<Button onPress={(e) => {}} />;', // 3
      'function method(this: Foo, n) {}', // 4
    ].join('\n');
    const dir = mkdtempSync(path.join(tmpdir(), 'marabou-names-'));
    const file = path.join(dir, 'a.tsx');
    writeFileSync(file, code);
    const lines = code.split('\n');
    const namer = new FunctionNamer();
    const at = (line: number, fnText: string) => {
      const startCol = lines[line - 1]!.indexOf(fnText) + 1;
      return { startLine: line, startCol, endLine: line, endCol: startCol + fnText.length };
    };
    expect(namer.signatureAt(file, at(1, lines[0]!))).toBe('load(path, opts = {}, ...rest)');
    expect(namer.signatureAt(file, at(2, '({ a, b }: Props, [x]: number[], c?: number) => {}'))).toBe(
      'f({ a, b }, [x], c?)',
    );
    expect(namer.signatureAt(file, at(3, '(e) => {}'))).toBe('<Button onPress> (e)');
    expect(namer.signatureAt(file, at(4, lines[3]!))).toBe('method(n)');
    // The module has no parameters.
    expect(namer.signatureAt(file, { startLine: 1, startCol: 1, endLine: 4, endCol: 33 })).toBe(
      MODULE_FUNCTION_NAME,
    );
  });

  it('quotes the source inside a span, whitespace collapsed', () => {
    const code = 'const r = load(\n  "abcd",\n  cfg\n);\n';
    const dir = mkdtempSync(path.join(tmpdir(), 'marabou-names-'));
    const file = path.join(dir, 'b.js');
    writeFileSync(file, code);
    const namer = new FunctionNamer();
    // `load(` starts at column 11 of line 1; `)` ends at column 1 of line 4.
    expect(namer.textAt(file, { startLine: 1, startCol: 11, endLine: 4, endCol: 2 })).toBe(
      'load( "abcd", cfg )',
    );
    // A span with no columns quotes nothing rather than guessing.
    expect(namer.textAt(file, { startLine: 1, startCol: 0, endLine: 1, endCol: 0 })).toBeUndefined();
  });
});
