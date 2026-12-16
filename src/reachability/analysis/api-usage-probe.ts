import fs from 'node:fs';
import path from 'node:path';
import type { Node } from '@babel/types';

/**
 * The API-usage PROBE: while the static load closure walks every file the app
 * can load (and already Babel-parses each one for its imports), it also notes
 * where a handful of member NAMES are spelled. The names are the terminal
 * members of the run's spec patterns (`rename` for `call <joi>**.rename`).
 *
 * This is the evidence for the API-absence proof (`api-absence.ts`): a method
 * whose name is spelled nowhere in the bounded closure outside the package
 * itself cannot be called by anything that can run — except through dynamic
 * dispatch (`obj[k]()`, `eval`), which the probe records as a blocker.
 *
 * What counts as "spelled": the name as a PROPERTY (member access `.rename`,
 * object/class key, destructuring key, import/export specifier) or as a STRING
 * (`'rename'`, a template chunk), because any of those can become a property
 * key. A plain local variable called `rename` does not count: it cannot name
 * a property of a package's value. Over-approximate on purpose — a form that
 * might be a key IS a key here.
 *
 * Conservative scope (a deliberate first version): dynamic dispatch and
 * `eval`-like constructs block the proof only in files that IMPORT a probed
 * package. Counting `obj[k]()` across all of `node_modules` would block the
 * proof on nearly every real app and make it useless; a file that holds no
 * value of the package has nothing of the package to dispatch on.
 *
 * Two more ways a name can reach a method without being spelled, both
 * blockers for the package concerned (and both ignored inside the package's
 * own files, which may re-export and pass their own namespace freely):
 *
 * - `export * from '<pkg>'` outside the package: every name is re-exported
 *   wholesale, and the files importing the re-exporting module are not
 *   importers of the package, so their computed accesses would go unnoticed.
 * - a package-derived BINDING escaping the literal-member discipline: a
 *   namespace (`import * as x`), default or `require()`/`await import()`
 *   binding used as a plain value (`Object.values(x)`, `fn(x)`, `const o = x`,
 *   `export { x }`), or ANY import binding (named ones too) accessed with a
 *   computed non-literal key (`x[k]`, `x.sub[k]`), as a read or a call. A
 *   value that is only ever called, or member-accessed with literal keys down
 *   to a call, cannot name a method the text does not spell.
 *
 * An escaped whole-module value stays accounted for while it only flows into
 * object/array literals, `const`/`let` bindings whose references are themselves
 * fine, or arguments of calls on the same package's bindings (handed back to the
 * package: `forge.asn1.Class.UNIVERSAL` inside a schema object passed to
 * `forge.asn1.validate(…)`) — the package's own code is already outside the
 * proof's concern. Any other escape is opaque.
 *
 * BINDING facts (the binding-absence proof, for patterns with no member name to
 * spell: `call <axios>`, `call <lodash/template>`, `component <next/script>`):
 * every binding derived from a module specifier — a default/namespace/named
 * import, `import x = require()`, `require()`/`import()` anywhere, interop
 * wrappers (`__importDefault(require(x))`), destructuring, `const` aliases,
 * `import(x).then(m => …)` — is followed to its uses and classified: the module
 * itself CALLED (also `.default(…)`, `.call/.apply/.bind`, `new`, a tagged
 * template), RENDERED as a JSX element, used as a plain value (ESCAPE), or one
 * of its members taken. A file's re-exports from a package and a bundler
 * runtime (`__webpack_require__`, esbuild/rollup module wrappers) are recorded
 * too: both hide how the binding is used, so both block that proof.
 *
 * Residual risks the proof cannot see, documented rather than modelled: a
 * compiled package whose PROPERTY names were mangled (terser's
 * `mangle.properties`, off by default), and a NAMED import whose value is
 * passed around and indexed by a computed key elsewhere (`fn(sub)` with
 * `sub[k]()` inside `fn`) — named-import values are allowed to flow because
 * blocking every `arr.map(parse)` would make the proof useless.
 */
export interface ApiProbe {
  /** Packages whose importers (and their dynamic dispatch) are tracked. */
  packages: Set<string>;
  /** Member names to look for. */
  names: Set<string>;
}

/** What one file contributed. */
export interface FileProbe {
  /** Probed names spelled in this file as a property or a string. */
  names: Set<string>;
  /** A computed member CALL with a non-literal key (`obj[k](...)`). */
  dynamicDispatch: boolean;
  /** `eval(...)`, `new Function(...)` or `Function(...)`. */
  evalLike: boolean;
  /** Specifiers re-exported wholesale: `export * from 'x'`. */
  exportAllFrom: string[];
  /**
   * Per import specifier, how a binding derived from it escaped the literal-
   * member discipline (`computed-access`, `opaque-use`, `unparsed`).
   */
  opaque: Record<string, string[]>;
  /** Per import specifier, how its bindings are used (the binding-absence proof's evidence). */
  bindings: Record<string, BindingUse>;
  /** Specifiers this file re-exports from (`export { x } from 'p'`, `export * as n from 'p'`). */
  reexportFrom: string[];
  /** The file carries a bundler runtime (webpack/esbuild/rollup/parcel module table). */
  bundlerRuntime: boolean;
}

/** How one file uses the bindings derived from one module specifier. */
export interface BindingUse {
  /** The module itself is invoked: `m()`, `m.default()`, `new m()`, `m.call(…)`, a tagged template. */
  call: boolean;
  /** The module itself is rendered as a JSX element: `<M/>`, `<M.default/>`. */
  render: boolean;
  /** The module itself is used as a plain value or indexed by a computed key. */
  escape: boolean;
  /** The first member taken off the module (`default` skipped): `m.get(…)`, `<M.Link/>`, `import { Link }`. */
  members: string[];
}

/** What the probe found for one package, aggregated over the closure. */
export interface PackageBindings {
  /** Per NORMALISED specifier of the package (`lodash/template.js` → `lodash/template`). */
  specs: Record<string, SpecBindings>;
  /** Files outside the package that re-export from it. */
  reexport?: NameOccurrences;
  /** Files importing the package that carry a bundler runtime. */
  bundler?: NameOccurrences;
  /** The package's package.json declares an `exports` map (subpath aliases are possible). */
  hasExportsMap: boolean;
}

export interface SpecBindings {
  call?: NameOccurrences;
  render?: NameOccurrences;
  escape?: NameOccurrences;
  members: Record<string, NameOccurrences>;
}

/** Where a name is spelled, per package (`<app>` for the app's own code). */
export interface NameOccurrences {
  count: number;
  /** A few example files (capped), relative to the project root. */
  files: string[];
  /** For a blocker entry: which constructs were seen (`computed-call`, `eval`, `export-all`, `computed-access`, `opaque-use`). */
  kinds?: string[];
}

/**
 * The probe's result in a plain, IPC-friendly shape (the per-package
 * orchestrator ships the load closure to each fork once).
 */
export interface ApiUsageIndex {
  /** How many closure files were inspected (parsed or regex-scanned). */
  filesScanned: number;
  /** name → package (or `<app>`) → where it is spelled. */
  names: Record<string, Record<string, NameOccurrences>>;
  /**
   * name → probed package → where the name is spelled by files OUTSIDE that
   * package that IMPORT it. A member that hangs directly off the module path
   * (`<pkg>.tls.createConnection`) is reachable only through a binding of the
   * module, so only the app and the package's importers can call it; a spelling
   * in an unrelated package (react-dom's element tags) says nothing about it.
   */
  namesInImporters: Record<string, Record<string, NameOccurrences>>;
  /**
   * Per probed package, how the files outside it use the bindings of its
   * modules. Absent from a probe built before the binding-absence proof, which
   * then is not applicable.
   */
  bindings?: Record<string, PackageBindings>;
  /**
   * Per probed package: files that import it AND contain dynamic dispatch, an
   * `eval`-like construct, a wholesale re-export of it, or a binding of it
   * used opaquely (`kinds` says which). Any entry blocks that package's proof.
   */
  dynamicDispatch: Record<string, NameOccurrences>;
  /** Per probed package: how many closure files import it. */
  importers: Record<string, number>;
  /**
   * What the probe LOOKED FOR: the member names and the packages it tracked
   * (sorted). Everything above is silent about anything else — a name that was
   * never searched has no entry in `names`, exactly like a name searched and
   * not found — so a proof may only read this index for names and packages
   * listed here. An index without it does not say what it looked for, and
   * proves nothing.
   */
  probed?: { names: string[]; packages: string[] };
}

export const APP_FILES = '<app>';
const MAX_EXAMPLE_FILES = 3;
const NODE_MODULES = `${path.sep}node_modules${path.sep}`;

/** The package a file belongs to, from its LAST `node_modules/` segment; `<app>` otherwise. */
/** The package a bare specifier names (`@a/b/c` → `@a/b`, `lodash/template` → `lodash`). */
export function specPackage(spec: string): string {
  const parts = spec.split('/');
  return spec.startsWith('@') ? `${parts[0]}/${parts[1] ?? ''}` : parts[0]!;
}

/** One name per module: extension, `/index` and a trailing slash dropped. */
export function normaliseSpecifier(spec: string): string {
  let s = spec.replace(/\/+$/, '');
  s = s.replace(/\/index(\.(?:[cm]?js|jsx|tsx?))?$/, '');
  s = s.replace(/\.(?:[cm]?js|jsx|tsx?)$/, '');
  return s;
}

export function packageOfFile(file: string): string {
  const idx = file.lastIndexOf(NODE_MODULES);
  if (idx < 0) return APP_FILES;
  const parts = file.slice(idx + NODE_MODULES.length).split(path.sep);
  return parts[0]!.startsWith('@') ? `${parts[0]}/${parts[1] ?? ''}` : parts[0]!;
}

/** Accumulates per-file probe results into an {@link ApiUsageIndex}. */
export class ApiUsageCollector {
  private readonly names = new Map<string, Map<string, NameOccurrences>>();
  private readonly namesInImporters = new Map<string, Map<string, NameOccurrences>>();
  private readonly bindings = new Map<string, { specs: Map<string, { call?: NameOccurrences; render?: NameOccurrences; escape?: NameOccurrences; members: Map<string, NameOccurrences> }>; reexport?: NameOccurrences; bundler?: NameOccurrences }>();
  /** Probed package → its directory, learned from the package's own files in the closure. */
  private readonly packageDirs = new Map<string, string>();
  private readonly dynamic = new Map<string, NameOccurrences>();
  private readonly importers = new Map<string, number>();
  private filesScanned = 0;

  constructor(
    private readonly probe: ApiProbe,
    private readonly projectRoot: string,
  ) {}

  /**
   * Record one file. `importedPackages` are the bare packages the file imports
   * (used to scope the dynamic-dispatch blocker to the probed packages' own
   * consumers).
   */
  record(file: string, result: FileProbe, importedPackages: Iterable<string>, specToPkg?: (spec: string) => string): void {
    this.filesScanned++;
    const owner = packageOfFile(file);
    const rel = path.relative(this.projectRoot, file) || file;
    const imported = new Set<string>();
    for (const pkg of importedPackages) if (this.probe.packages.has(pkg) && pkg !== owner) imported.add(pkg);
    for (const name of result.names) {
      const byPkg = this.names.get(name) ?? this.names.set(name, new Map()).get(name)!;
      bump(byPkg, owner, rel);
      if (imported.size) {
        const byImported = this.namesInImporters.get(name) ?? this.namesInImporters.set(name, new Map()).get(name)!;
        for (const pkg of imported) bump(byImported, pkg, rel);
      }
    }
    // One blocker entry per (package, file), carrying every construct seen.
    const blockers = new Map<string, Set<string>>();
    const note = (pkg: string, kinds: string[]) => {
      if (!this.probe.packages.has(pkg)) return;
      const set = blockers.get(pkg) ?? blockers.set(pkg, new Set()).get(pkg)!;
      for (const k of kinds) set.add(k);
    };
    for (const pkg of importedPackages) {
      if (!this.probe.packages.has(pkg)) continue;
      // A package's own files are not its importers: react-native's renderer
      // requires 'react-native' by name, and its computed dispatch blocked the
      // react-native proof on every RN app (corpus CVE-2020-1920, 2026-12-04).
      if (pkg === owner) continue;
      this.importers.set(pkg, (this.importers.get(pkg) ?? 0) + 1);
      note(pkg, [...(result.dynamicDispatch ? ['computed-call'] : []), ...(result.evalLike ? ['eval'] : [])]);
    }
    // Wholesale re-exports and opaque uses of a package's bindings — outside
    // the package itself, whose own files may do both freely.
    if (specToPkg) {
      for (const spec of result.exportAllFrom) {
        const pkg = specToPkg(spec);
        if (pkg !== owner) note(pkg, ['export-all']);
      }
      for (const [spec, kinds] of Object.entries(result.opaque)) {
        const pkg = specToPkg(spec);
        if (pkg !== owner) note(pkg, kinds);
      }
    }
    for (const [pkg, kinds] of blockers) if (kinds.size) bump(this.dynamic, pkg, rel, [...kinds]);

    // Binding facts — outside the package only: its own files use their own
    // module freely, and their uses are consequences of the app's.
    if (this.probe.packages.has(owner) && !this.packageDirs.has(owner)) {
      const idx = file.lastIndexOf(NODE_MODULES);
      if (idx >= 0) this.packageDirs.set(owner, path.join(file.slice(0, idx + NODE_MODULES.length), owner));
    }
    const pkgEntry = (pkg: string) => {
      let e = this.bindings.get(pkg);
      if (!e) this.bindings.set(pkg, (e = { specs: new Map() }));
      return e;
    };
    const bumpOne = (cur: NameOccurrences | undefined): NameOccurrences => {
      if (!cur) return { count: 1, files: [rel] };
      cur.count++;
      if (cur.files.length < MAX_EXAMPLE_FILES && !cur.files.includes(rel)) cur.files.push(rel);
      return cur;
    };
    for (const [spec, use] of Object.entries(result.bindings ?? {})) {
      if (spec.startsWith('.') || spec.startsWith('/')) continue;
      const pkg = specPackage(spec);
      if (!this.probe.packages.has(pkg) || pkg === owner) continue;
      const e = pkgEntry(pkg);
      const key = normaliseSpecifier(spec);
      let sb = e.specs.get(key);
      if (!sb) e.specs.set(key, (sb = { members: new Map() }));
      if (use.call) sb.call = bumpOne(sb.call);
      if (use.render) sb.render = bumpOne(sb.render);
      if (use.escape) sb.escape = bumpOne(sb.escape);
      for (const m of use.members) sb.members.set(m, bumpOne(sb.members.get(m)));
    }
    for (const spec of result.reexportFrom ?? []) {
      if (spec.startsWith('.') || spec.startsWith('/')) continue;
      const pkg = specPackage(spec);
      if (!this.probe.packages.has(pkg) || pkg === owner) continue;
      const e = pkgEntry(pkg);
      e.reexport = bumpOne(e.reexport);
    }
    if (result.bundlerRuntime) {
      for (const pkg of importedPackages) {
        if (!this.probe.packages.has(pkg) || pkg === owner) continue;
        const e = pkgEntry(pkg);
        e.bundler = bumpOne(e.bundler);
      }
    }
  }

  private hasExportsMap(pkg: string): boolean {
    const dir = this.packageDirs.get(pkg) ?? path.join(this.projectRoot, 'node_modules', pkg);
    return readHasExportsMap(dir);
  }

  toIndex(): ApiUsageIndex {
    const names: ApiUsageIndex['names'] = {};
    for (const [name, byPkg] of this.names) names[name] = Object.fromEntries(byPkg);
    const namesInImporters: ApiUsageIndex['namesInImporters'] = {};
    for (const [name, byPkg] of this.namesInImporters) namesInImporters[name] = Object.fromEntries(byPkg);
    const bindings: Record<string, PackageBindings> = {};
    for (const pkg of this.probe.packages) {
      const e = this.bindings.get(pkg);
      const specs: Record<string, SpecBindings> = {};
      for (const [k, v] of e?.specs ?? []) {
        specs[k] = {
          ...(v.call ? { call: v.call } : {}),
          ...(v.render ? { render: v.render } : {}),
          ...(v.escape ? { escape: v.escape } : {}),
          members: Object.fromEntries(v.members),
        };
      }
      bindings[pkg] = {
        specs,
        ...(e?.reexport ? { reexport: e.reexport } : {}),
        ...(e?.bundler ? { bundler: e.bundler } : {}),
        hasExportsMap: this.hasExportsMap(pkg),
      };
    }
    return {
      filesScanned: this.filesScanned,
      names,
      namesInImporters,
      bindings,
      dynamicDispatch: Object.fromEntries(this.dynamic),
      importers: Object.fromEntries(this.importers),
      probed: { names: [...this.probe.names].sort(), packages: [...this.probe.packages].sort() },
    };
  }
}

/** An `exports` map can alias subpaths (`./template` → `./dist/t.js`). Unknown counts as yes. */
function readHasExportsMap(dir: string | undefined): boolean {
  if (!dir) return true;
  try {
    const pj = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8')) as { exports?: unknown };
    return pj.exports !== undefined && pj.exports !== null;
  } catch {
    return true;
  }
}

function bump(map: Map<string, NameOccurrences>, key: string, file: string, kinds?: string[]): void {
  const cur = map.get(key);
  if (cur) {
    cur.count++;
    if (cur.files.length < MAX_EXAMPLE_FILES && !cur.files.includes(file)) cur.files.push(file);
    if (kinds) cur.kinds = [...new Set([...(cur.kinds ?? []), ...kinds])];
  } else {
    map.set(key, { count: 1, files: [file], ...(kinds ? { kinds: [...new Set(kinds)] } : {}) });
  }
}

type Key = Node | null | undefined;

/** The literal name a property key spells, when it spells one. */
function keyName(key: Key, computed: boolean): string | undefined {
  if (!key) return undefined;
  if (!computed && key.type === 'Identifier') return key.name;
  if (key.type === 'StringLiteral') return key.value;
  if (key.type === 'TemplateLiteral' && key.expressions.length === 0) {
    return key.quasis[0]?.value.cooked ?? key.quasis[0]?.value.raw;
  }
  return undefined;
}

const CALL_LIKE_MEMBERS = new Set(['call', 'apply', 'bind']);
/** Module interop helpers (TypeScript, Babel, SWC, esbuild) that wrap a `require()` result. */
const INTEROP_WRAPPERS = new Set([
  '__importDefault',
  '__importStar',
  '_interopRequireDefault',
  '_interopRequireWildcard',
  '_interop_require_default',
  '_interop_require_wildcard',
  'interopRequireDefault',
  'interopRequireWildcard',
  '__toESM',
  '__toCommonJS',
]);
/** `f` for `f(…)`, `tslib.__importDefault` → `__importDefault`, `(0, f)(…)` → `f`. */
function calleeName(c: any): string | undefined {
  if (c?.type === 'Identifier') return c.name;
  if ((c?.type === 'MemberExpression' || c?.type === 'OptionalMemberExpression') && !c.computed && c.property?.type === 'Identifier') return c.property.name;
  if (c?.type === 'SequenceExpression') return calleeName(c.expressions[c.expressions.length - 1]);
  return undefined;
}

/** A bundler's module table: the bindings inside it flow through ids the probe cannot follow. */
export const BUNDLER_RUNTIME_RE =
  /__webpack_require__|__webpack_modules__|webpackChunk|webpackJsonp|\b__commonJS\s*\(|\b__toESM\s*\(|\b__require\s*\(|parcelRequire|\bSystem\.register\s*\(|typeof\s+define\s*===?\s*['"]function['"]\s*&&\s*define\.amd/;

/**
 * Babel visitors that fill `out` for one file. Merged into the import
 * extractor's traversal so the closure parses each file ONCE.
 */
export function probeVisitors(names: Set<string>, out: FileProbe): Record<string, any> {
  const hit = (name: string | undefined) => {
    if (name !== undefined && names.has(name)) out.names.add(name);
  };
  // Bindings derived from an import of a package, classified at Program exit:
  // `whole` = a namespace/default/require/dynamic-import binding (the whole
  // module or its default — any opaque use lets names escape); `named` = one
  // export (only a computed access on it can reach a method it does not spell).
  const derived: { binding: any; spec: string; whole: boolean }[] = [];
  /** Every `require('x')` / `import('x')` expression, followed to its uses at Program exit. */
  const moduleCalls: { path: any; spec: string; dynamicImport: boolean }[] = [];
  const bindingUse = (spec: string): BindingUse =>
    out.bindings[spec] ?? (out.bindings[spec] = { call: false, render: false, escape: false, members: [] });
  /** Record one use, given the literal member chain from the module object. */
  const recordUse = (spec: string, chain: string[], end: 'call' | 'render' | 'escape' | 'stmt') => {
    let i = 0;
    while (chain[i] === 'default') i++; // `m.default` IS the module for a CJS/interop default
    const eff = chain.slice(i);
    const u = bindingUse(spec);
    if (eff.length === 0) {
      if (end === 'call') u.call = true;
      else if (end === 'render') u.render = true;
      else if (end === 'escape') u.escape = true;
      return;
    }
    if (end === 'call' && eff.length === 1 && CALL_LIKE_MEMBERS.has(eff[0]!)) {
      u.call = true; // `m.call(…)`, `m.apply(…)`, `m.bind(…)` invoke the module itself
      return;
    }
    if (!u.members.includes(eff[0]!)) u.members.push(eff[0]!);
  };
  /**
   * Follow one reference (or one `require()`/`import()` expression) up its
   * member chain to what consumes it. `const` aliases and literal destructuring
   * are followed into their own references; anything else that is not a call,
   * a render or a bare statement is an escape.
   */
  const followUse = (start: any, spec: string, chain: string[], dynamicImport: boolean, depth: number): void => {
    if (depth > 4) return recordUse(spec, chain, 'escape');
    const ch = [...chain];
    let cur = start;
    for (;;) {
      const parent = cur.parentPath;
      if (!parent) return recordUse(spec, ch, 'escape');
      const pn = parent.node;
      if ((pn.type === 'MemberExpression' || pn.type === 'OptionalMemberExpression') && pn.object === cur.node) {
        const k = keyName(pn.property, pn.computed);
        if (k === undefined) return recordUse(spec, ch, 'escape'); // `m[k]` may be anything, `default` included
        ch.push(k);
        cur = parent;
        continue;
      }
      if (pn.type === 'JSXMemberExpression' && pn.object === cur.node) {
        ch.push(pn.property.name);
        cur = parent;
        continue;
      }
      if (
        pn.type === 'TSNonNullExpression' ||
        pn.type === 'TSAsExpression' ||
        pn.type === 'TSSatisfiesExpression' ||
        pn.type === 'TSTypeAssertion' ||
        pn.type === 'ParenthesizedExpression' ||
        pn.type === 'TypeCastExpression' ||
        (pn.type === 'AwaitExpression' && pn.argument === cur.node)
      ) {
        cur = parent;
        continue;
      }
      // `(0, m.default)(…)`: the last expression of a sequence is its value.
      if (pn.type === 'SequenceExpression' && pn.expressions[pn.expressions.length - 1] === cur.node) {
        cur = parent;
        continue;
      }
      // Interop wrappers return the module (or an object whose `.default` is it).
      if ((pn.type === 'CallExpression' || pn.type === 'OptionalCallExpression') && pn.arguments[0] === cur.node && INTEROP_WRAPPERS.has(calleeName(pn.callee) ?? '')) {
        cur = parent;
        continue;
      }
      if ((pn.type === 'CallExpression' || pn.type === 'OptionalCallExpression' || pn.type === 'NewExpression') && pn.callee === cur.node) {
        // `import('x').then((m) => …)`: the callback's parameter is the namespace.
        if (dynamicImport && ch.length === 1 && ch[0] === 'then' && pn.type !== 'NewExpression') {
          const cb: any = pn.arguments[0];
          if ((cb?.type === 'ArrowFunctionExpression' || cb?.type === 'FunctionExpression') && cb.params.length > 0) {
            return followPattern(parent.get('arguments.0').get('params.0'), spec, [], depth + 1);
          }
          if (cb) return recordUse(spec, [], 'escape');
          return;
        }
        return recordUse(spec, ch, 'call');
      }
      if (pn.type === 'TaggedTemplateExpression' && pn.tag === cur.node) return recordUse(spec, ch, 'call');
      if ((pn.type === 'JSXOpeningElement' || pn.type === 'JSXClosingElement') && pn.name === cur.node) return recordUse(spec, ch, 'render');
      if (pn.type === 'ExpressionStatement') return recordUse(spec, ch, 'stmt');
      if (pn.type === 'VariableDeclarator' && pn.init === cur.node) return followPattern(parent.get('id'), spec, ch, depth + 1);
      return recordUse(spec, ch, 'escape');
    }
  };
  /** A binding pattern that receives a module-derived value: follow what it binds. */
  const followPattern = (idPath: any, spec: string, chain: string[], depth: number): void => {
    const id = idPath?.node;
    if (id?.type === 'AssignmentPattern') return followPattern(idPath.get('left'), spec, chain, depth);
    if (id?.type === 'Identifier') {
      const b = idPath.scope.getBinding(id.name);
      if (!b || b.constantViolations.length > 0) return recordUse(spec, chain, 'escape');
      if (b.referencePaths.length === 0) return recordUse(spec, chain, 'stmt');
      for (const r of b.referencePaths) followUse(r, spec, chain, false, depth);
      return;
    }
    if (id?.type === 'ObjectPattern') {
      id.properties.forEach((pr: any, i: number) => {
        const k = pr.type === 'ObjectProperty' ? keyName(pr.key, pr.computed) : undefined;
        if (k === undefined) return recordUse(spec, chain, 'escape'); // rest element or computed key
        followPattern(idPath.get(`properties.${i}.value`), spec, [...chain, k], depth);
      });
      return;
    }
    recordUse(spec, chain, 'escape'); // an array pattern or anything stranger
  };
  const noteOpaque = (spec: string, kind: string) => {
    const list = out.opaque[spec] ?? (out.opaque[spec] = []);
    if (!list.includes(kind)) list.push(kind);
  };
  const literalSpecifier = (call: any): string | undefined => {
    const a = call?.arguments?.[0];
    return a?.type === 'StringLiteral' ? a.value : a?.type === 'TemplateLiteral' && a.expressions.length === 0 ? a.quasis[0]?.value.cooked : undefined;
  };
  /** `require('x')`, `import('x')` or `await import('x')` → the specifier. */
  const moduleSpecifierOf = (init: any): string | undefined => {
    let n = init;
    if (n?.type === 'AwaitExpression') n = n.argument;
    if (n?.type !== 'CallExpression') return undefined;
    const c = n.callee;
    if ((c.type === 'Identifier' && c.name === 'require') || c.type === 'Import') return literalSpecifier(n);
    return undefined;
  };
  /**
   * How a reference to a package-derived binding is used: `ok` (called, or
   * member-accessed with literal keys down to a call or a statement),
   * `computed-access` (a non-literal key somewhere on the chain) or
   * `opaque-use` (the value escapes: argument, assignment, spread, export, …).
   */
  /** The base identifier's binding of a callee chain (`forge.asn1.validate` → `forge`). */
  const rootBinding = (callee: any, scope: any): any => {
    let n = callee;
    while (n && (n.type === 'MemberExpression' || n.type === 'OptionalMemberExpression')) n = n.object;
    return n?.type === 'Identifier' ? scope.getBinding(n.name) : undefined;
  };
  /**
   * Where a value that ESCAPED the literal-member discipline goes. It stays
   * accounted for when it only flows into (a) an object/array literal, (b) a
   * `const`/`let` binding whose every reference is itself fine, or (c) an
   * argument of a call on a binding derived from the SAME specifier — handed
   * back to the package, whose own code the proof already treats as a
   * consequence of app-level calls. `forge.asn1.Class.UNIVERSAL` in a schema
   * object passed to `forge.asn1.validate(…)` is the corpus shape. Anything
   * else (a foreign call, an export, a return, a spread) is opaque.
   */
  const escapeOf = (cur: any, spec: string, whole: boolean, depth: number): 'ok' | 'computed-access' | 'opaque-use' => {
    if (depth > 3) return 'opaque-use';
    const parent = cur.parentPath;
    if (!parent) return 'opaque-use';
    const pn = parent.node;
    if ((pn.type === 'ObjectProperty' && pn.value === cur.node && !pn.computed) || pn.type === 'ArrayExpression') {
      const literal = pn.type === 'ArrayExpression' ? parent : parent.parentPath; // the ObjectExpression / ArrayExpression
      return literal ? escapeOf(literal, spec, whole, depth) : 'opaque-use'; // a literal climb is free; bindings count
    }
    // `const { get, create } = axios`: literal keys only, no rest — each key is
    // spelled (the `keyed` visitor counts it) and each sub-binding is one member,
    // like a named import. A computed key or a rest element lets any name out.
    if (pn.type === 'VariableDeclarator' && pn.init === cur.node && pn.id.type === 'ObjectPattern') {
      const literal = pn.id.properties.every(
        (pr: any) =>
          pr.type === 'ObjectProperty' &&
          keyName(pr.key, pr.computed) !== undefined &&
          (pr.value?.type === 'Identifier' || (pr.value?.type === 'AssignmentPattern' && pr.value.left?.type === 'Identifier')),
      );
      return literal ? 'ok' : 'opaque-use';
    }
    if (pn.type === 'VariableDeclarator' && pn.init === cur.node && pn.id.type === 'Identifier') {
      const b = parent.scope.getBinding(pn.id.name);
      if (!b || b.constantViolations.length > 0) return 'opaque-use';
      for (const r of b.referencePaths ?? []) {
        const u = useOf(r, spec, whole, depth + 1);
        if (u !== 'ok') return u;
      }
      return 'ok';
    }
    if ((pn.type === 'CallExpression' || pn.type === 'OptionalCallExpression' || pn.type === 'NewExpression') && pn.arguments.includes(cur.node)) {
      const rb = rootBinding(pn.callee, parent.scope);
      if (rb && derived.some((d) => d.binding === rb && d.spec === spec)) return 'ok';
    }
    return 'opaque-use';
  };
  const useOf = (ref: any, spec: string, whole: boolean, depth = 0): 'ok' | 'computed-access' | 'opaque-use' => {
    let cur = ref;
    for (;;) {
      const parent = cur.parentPath;
      if (!parent) return 'opaque-use';
      const pn = parent.node;
      if ((pn.type === 'MemberExpression' || pn.type === 'OptionalMemberExpression') && pn.object === cur.node) {
        if (pn.computed && keyName(pn.property, true) === undefined) return 'computed-access';
        cur = parent;
        continue;
      }
      if (pn.type === 'JSXMemberExpression' && pn.object === cur.node) {
        cur = parent;
        continue;
      }
      if ((pn.type === 'CallExpression' || pn.type === 'OptionalCallExpression' || pn.type === 'NewExpression') && pn.callee === cur.node) return 'ok';
      if (pn.type === 'TaggedTemplateExpression' && pn.tag === cur.node) return 'ok';
      if (pn.type === 'JSXOpeningElement' || pn.type === 'JSXClosingElement') return 'ok'; // a component, rendered by React
      if (pn.type === 'ExpressionStatement') return 'ok';
      if (
        pn.type === 'TSNonNullExpression' ||
        pn.type === 'TSAsExpression' ||
        pn.type === 'TSSatisfiesExpression' ||
        pn.type === 'TSTypeAssertion' ||
        pn.type === 'ParenthesizedExpression' ||
        pn.type === 'TypeCastExpression'
      ) {
        cur = parent;
        continue;
      }
      // The value escapes: a whole-module binding's escape is accounted for only
      // along the paths `escapeOf` can follow; a named import's value may flow.
      return whole ? escapeOf(cur, spec, whole, depth) : 'ok';
    }
  };
  const member = (p: { node: Node; parent?: Node }) => {
    const n = p.node as Extract<Node, { type: 'MemberExpression' | 'OptionalMemberExpression' }>;
    const name = keyName(n.property as Key, n.computed);
    if (name !== undefined) {
      hit(name);
      return;
    }
    if (!n.computed) return; // a PrivateName — cannot name a package's property
    // `obj[k](...)`: a method called by a name the text does not spell.
    const parent = p.parent;
    if (
      parent &&
      (parent.type === 'CallExpression' || parent.type === 'OptionalCallExpression' || parent.type === 'NewExpression') &&
      parent.callee === n
    ) {
      out.dynamicDispatch = true;
    }
  };
  const keyed = (p: { node: Node }) => {
    const n = p.node as { key?: Node; computed?: boolean };
    hit(keyName(n.key, n.computed ?? false));
  };
  return {
    // `const m = require('x')` / `const m = await import('x')`: a whole-module binding;
    // `const { a } = require('x')`: named ones.
    VariableDeclarator(p: any) {
      const spec = moduleSpecifierOf(p.node.init);
      if (!spec) return;
      const id = p.node.id;
      if (id.type === 'Identifier') {
        const b = p.scope.getBinding(id.name);
        if (b) derived.push({ binding: b, spec, whole: true });
      } else if (id.type === 'ObjectPattern') {
        for (const prop of id.properties) {
          const v = prop.type === 'ObjectProperty' ? prop.value : prop.type === 'RestElement' ? prop.argument : undefined;
          if (v?.type === 'Identifier') {
            const b = p.scope.getBinding(v.name);
            if (b) derived.push({ binding: b, spec, whole: prop.type === 'RestElement' });
          }
        }
      }
    },
    Program: {
      exit(p: any) {
        // `export * from 'x'`.
        for (const st of p.node.body) {
          if (st.type === 'ExportAllDeclaration' && st.exportKind !== 'type') out.exportAllFrom.push(st.source.value);
        }
        // Static import bindings (always program-scoped).
        for (const b of Object.values(p.scope.bindings) as any[]) {
          if (b.kind !== 'module') continue;
          const decl = b.path?.parentPath?.node;
          if (decl?.type !== 'ImportDeclaration' || decl.importKind === 'type' || decl.importKind === 'typeof') continue;
          const sp = b.path.node;
          if (sp.importKind === 'type' || sp.importKind === 'typeof') continue;
          derived.push({ binding: b, spec: decl.source.value, whole: sp.type !== 'ImportSpecifier' });
        }
        for (const { binding, spec, whole } of derived) {
          for (const ref of binding.referencePaths ?? []) {
            const use = useOf(ref, spec, whole);
            if (use !== 'ok') noteOpaque(spec, use);
          }
        }
        // Binding facts: static imports (and TS `import x = require('y')`) …
        for (const b of Object.values(p.scope.bindings) as any[]) {
          if (b.kind !== 'module') continue;
          const decl = b.path?.parentPath?.node;
          if (decl?.type !== 'ImportDeclaration' || decl.importKind === 'type' || decl.importKind === 'typeof') continue;
          const sp = b.path.node;
          if (sp.importKind === 'type' || sp.importKind === 'typeof') continue;
          const spec = decl.source.value as string;
          const chain = sp.type === 'ImportSpecifier' ? [sp.imported.type === 'Identifier' ? sp.imported.name : sp.imported.value] : [];
          if (b.referencePaths.length === 0) recordUse(spec, chain, 'stmt');
          for (const r of b.referencePaths) followUse(r, spec, chain, false, 0);
        }
        p.get('body').forEach((st: any) => {
          const n = st.node;
          const eq = n.type === 'ExportNamedDeclaration' && n.declaration?.type === 'TSImportEqualsDeclaration' ? st.get('declaration') : n.type === 'TSImportEqualsDeclaration' ? st : undefined;
          if (eq && eq.node.importKind !== 'type' && eq.node.moduleReference?.type === 'TSExternalModuleReference') {
            const spec = eq.node.moduleReference.expression.value as string;
            if (n.type === 'ExportNamedDeclaration') recordUse(spec, [], 'escape'); // `export import x = require()` re-exports it
            else followPattern(eq.get('id'), spec, [], 0);
          }
          // … re-exports, which hand the module to files that never import it …
          if ((n.type === 'ExportNamedDeclaration' || n.type === 'ExportAllDeclaration') && n.source && n.exportKind !== 'type') {
            out.reexportFrom.push(n.source.value);
          }
        });
        // … and every `require()` / `import()` expression, wherever it sits.
        for (const { path: callPath, spec, dynamicImport } of moduleCalls) followUse(callPath, spec, [], dynamicImport, 0);
      },
    },
    MemberExpression: member,
    OptionalMemberExpression: member,
    ObjectProperty: keyed,
    ObjectMethod: keyed,
    ClassMethod: keyed,
    ClassProperty: keyed,
    ClassAccessorProperty: keyed,
    StringLiteral(p: any) {
      hit((p.node as Extract<Node, { type: 'StringLiteral' }>).value);
    },
    TemplateElement(p: any) {
      const v = (p.node as Extract<Node, { type: 'TemplateElement' }>).value;
      hit(v.cooked ?? v.raw);
    },
    ImportSpecifier(p: any) {
      const imported = (p.node as Extract<Node, { type: 'ImportSpecifier' }>).imported;
      hit(imported.type === 'Identifier' ? imported.name : imported.value);
    },
    ExportSpecifier(p: any) {
      const n = p.node as Extract<Node, { type: 'ExportSpecifier' }>;
      hit(n.local.name);
      hit(n.exported.type === 'Identifier' ? n.exported.name : n.exported.value);
    },
    CallExpression(p: any) {
      const n = p.node as Extract<Node, { type: 'CallExpression' }>;
      const callee = n.callee;
      if (callee.type === 'Identifier' && (callee.name === 'eval' || callee.name === 'Function')) out.evalLike = true;
      if ((callee.type === 'Identifier' && callee.name === 'require') || callee.type === 'Import') {
        const spec = literalSpecifier(n);
        if (spec !== undefined) moduleCalls.push({ path: p, spec, dynamicImport: callee.type === 'Import' });
      }
      // `import('x').then((m) => …)`: the callback's first parameter is the module.
      if (
        callee.type === 'MemberExpression' &&
        !callee.computed &&
        callee.property.type === 'Identifier' &&
        callee.property.name === 'then' &&
        callee.object.type === 'CallExpression' &&
        callee.object.callee.type === 'Import'
      ) {
        const spec = literalSpecifier(callee.object);
        const cb: any = n.arguments[0];
        const param = cb?.params?.[0];
        if (spec && param?.type === 'Identifier' && (cb.type === 'ArrowFunctionExpression' || cb.type === 'FunctionExpression')) {
          const b = (p.get('arguments.0') as any)?.scope?.getBinding(param.name);
          if (b) derived.push({ binding: b, spec, whole: true });
        }
      }
    },
    NewExpression(p: any) {
      const callee = (p.node as Extract<Node, { type: 'NewExpression' }>).callee;
      if (callee.type === 'Identifier' && callee.name === 'Function') out.evalLike = true;
    },
  };
}

const DYNAMIC_MEMBER_CALL_RE = /\]\s*\(/;
const EVAL_LIKE_RE = /\beval\s*\(|\bnew\s+Function\b|(?<![\w$.])Function\s*\(/;
const EXPORT_ALL_RE = /\bexport\s*\*\s*(?:as\s+\w+\s+)?from\s*['"]([^'"]+)['"]/g;
/** `export { a, b as c } from 'x'` — a named re-export (a `type` one is erased and does not count). */
const EXPORT_NAMED_FROM_RE = /\bexport\s*\{[^}]*\}\s*from\s*['"]([^'"]+)['"]/g;
const ANY_IMPORT_RE = /\bimport\s+[^'";]*?from\s*['"]([^'"]+)['"]|\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)|\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)/g;

/**
 * The fallback for a file Babel could not parse: a whole-word text scan. Reads
 * more than the AST form would (a comment or a local variable counts), which
 * only ever BLOCKS more proofs — the sound direction.
 */
export function probeByRegex(code: string, names: Set<string>, out: FileProbe): void {
  for (const name of names) {
    const re = new RegExp(`(?<![\\w$])${name.replace(/[$]/g, '\\$')}(?![\\w$])`);
    if (re.test(code)) out.names.add(name);
  }
  if (DYNAMIC_MEMBER_CALL_RE.test(code)) out.dynamicDispatch = true;
  if (EVAL_LIKE_RE.test(code)) out.evalLike = true;
  let m: RegExpExecArray | null;
  EXPORT_ALL_RE.lastIndex = 0;
  while ((m = EXPORT_ALL_RE.exec(code)) !== null) out.exportAllFrom.push(m[1]!);
  EXPORT_NAMED_FROM_RE.lastIndex = 0;
  while ((m = EXPORT_NAMED_FROM_RE.exec(code)) !== null) {
    out.reexportFrom.push(m[1]!);
    (out.opaque[m[1]!] ?? (out.opaque[m[1]!] = [])).push('unparsed');
  }
  // Unparsed: how its imports are used is unknown, so every one is opaque.
  ANY_IMPORT_RE.lastIndex = 0;
  while ((m = ANY_IMPORT_RE.exec(code)) !== null) {
    const spec = m[1] ?? m[2] ?? m[3];
    if (spec) (out.opaque[spec] ?? (out.opaque[spec] = [])).push('unparsed');
  }
}

export function emptyFileProbe(): FileProbe {
  return { names: new Set(), dynamicDispatch: false, evalLike: false, exportAllFrom: [], opaque: {}, bindings: {}, reexportFrom: [], bundlerRuntime: false };
}
