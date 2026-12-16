import { specPatterns, type VulnerableFunctionSpec } from '../spec/schema.js';
import { APP_FILES, normaliseSpecifier, specPackage, type ApiUsageIndex, type NameOccurrences } from './api-usage-probe.js';

/**
 * The API-ABSENCE proof: the second — and only other — sound source of
 * `not-reachable`, one level below the load-closure proof.
 *
 * The load-closure proof answers "can this PACKAGE load at all?". When it can,
 * and Jelly saw no call of the vulnerable API, the verdict used to stop at
 * `unknown` (`loaded-no-match`), because Jelly's call graph is unsound and a
 * missing match proves nothing. But the question "can this METHOD be called?"
 * has a static answer of its own: a method is invoked by NAME, and the name
 * has to be spelled somewhere in code that can run — as a property access, an
 * object or destructuring key, an import specifier, or a string that becomes
 * a key. The load closure is a superset of the code that can run. So if the
 * closure is bounded and the name is spelled in none of its files outside the
 * package itself, nothing can call it. The package's own files are excluded
 * because they DEFINE the method (and call it internally); an internal call is
 * only ever a consequence of an app-level call, which would have been spelled.
 *
 * What defeats it, and is therefore a blocker: dynamic dispatch (`obj[k]()`),
 * `eval`/`new Function` in a file that imports the package, an unbounded
 * closure, and a pattern that does not end in a member name (`call <pkg>`,
 * `**`, a call result) — those are simply not applicable.
 *
 * Presentation of the evidence matters as much as the verdict: the reason
 * names the members and the file count, and a BLOCKED proof names the file
 * that spelled the name, so the reader can check either claim in seconds.
 */
export type ApiAbsenceResult =
  | {
      kind: 'proven';
      names: string[];
      filesScanned: number;
      /**
       * Which proof decided: `api-absence` (every pattern ends in a member name,
       * spelled nowhere) or `binding-absence` (at least one pattern names a
       * module binding — `call <axios>`, `component <next/script>` — whose uses
       * were followed and none matches).
       */
      by: 'api-absence' | 'binding-absence';
      /** The bindings the binding-absence proof checked, as prose. Empty for `api-absence`. */
      bindings: string[];
    }
  | { kind: 'blocked'; names: string[]; blocker: string }
  | { kind: 'not-applicable'; why: string };

/**
 * A pattern the BINDING-absence proof can decide: the module itself invoked
 * (`call <axios>`, `call <lodash/template>`), the module rendered
 * (`component <next/script>`) or one member of it rendered
 * (`component <react-router/dom>.HydratedRouter`). Anything with a wildcard,
 * a call result or a deeper path is not one.
 */
export interface BindingPattern {
  /** The specifier as written: `axios`, `lodash/template`. */
  spec: string;
  pkg: string;
  shape: 'call' | 'render';
  member?: string;
}

export function bindingPattern(pattern: string): BindingPattern | undefined {
  const m = /^(call|callR|component)\s+<([^<>*{}\s]+)>(?:\.([A-Za-z_$][\w$]*))?(?:\s|$)/.exec(pattern.trim());
  if (!m) return undefined;
  const kind = m[1]!;
  // `<P>.default` is the module's default EXPORT — the module itself for this proof, which follows
  // `m()`, `m.default()` and `<M />` alike. It is not a member called `default`: `import x from 'P';
  // x()` and `<X />` never spell the word.
  const member = m[3] === 'default' ? undefined : m[3];
  if (kind !== 'component' && member !== undefined) return undefined; // a member call is a NAME pattern
  return { spec: m[2]!, pkg: specPackage(m[2]!), shape: kind === 'component' ? 'render' : 'call', ...(member ? { member } : {}) };
}

/** `lodash/{trim,toNumber}` → `lodash/trim`, `lodash/toNumber` (every group, cartesian). */
export function expandBraces(spec: string): string[] {
  const m = /\{([^{}]*)\}/.exec(spec);
  if (!m) return [spec];
  const out: string[] = [];
  for (const alt of m[1]!.split(',')) out.push(...expandBraces(spec.slice(0, m.index) + alt + spec.slice(m.index + m[0].length)));
  return out;
}

/** {@link bindingPattern}, with brace alternation in the specifier expanded: one pattern per module. */
export function bindingPatterns(pattern: string): BindingPattern[] | undefined {
  const m = /^(\w+\s+)<([^<>*\s]+)>(.*)$/.exec(pattern.trim());
  if (!m || !m[2]!.includes('{')) {
    const one = bindingPattern(pattern);
    return one ? [one] : undefined;
  }
  const out: BindingPattern[] = [];
  for (const spec of expandBraces(m[2]!)) {
    const one = bindingPattern(`${m[1]}<${spec}>${m[3]}`);
    if (!one) return undefined;
    out.push(one);
  }
  return out;
}

function describeBinding(b: BindingPattern): string {
  if (b.member) return `\`${b.member}\` of "${b.spec}" rendered`;
  return b.shape === 'render' ? `"${b.spec}" rendered` : `"${b.spec}" called`;
}

const IDENT = /^[A-Za-z_$][\w$]*$/;

/**
 * The last member name of an access-path pattern, or `undefined` when the
 * pattern does not end in one. `call <joi>**.rename` → `rename`;
 * `call <joi>.default.object().rename` → `rename`; `read <x>.y [1,]` → `y`;
 * `call <pkg>` / `call <pkg>.f()` / `call <pkg>**` / `import <pkg>` /
 * `call <pkg>.default` → none.
 */
export function terminalMember(pattern: string): string | undefined {
  let p = pattern.trim();
  // The detection kind (`call`, `callR`, `read`, `write`, `import`, `component`).
  const kind = /^(\w+)\s+/.exec(p);
  if (!kind) return undefined;
  if (kind[1]!.toLowerCase() === 'import' || kind[1]!.toLowerCase() === 'component') return undefined;
  p = p.slice(kind[0].length).trim();
  // Trailing filters: ` [2,]`, ` 0: string`, …  — anything after the path.
  const closeGlob = p.indexOf('>');
  if (closeGlob < 0) return undefined;
  const pathEnd = p.slice(closeGlob + 1).search(/\s/);
  const accessPath = pathEnd < 0 ? p : p.slice(0, closeGlob + 1 + pathEnd);
  const dot = accessPath.lastIndexOf('.');
  if (dot < 0) return undefined;
  const last = accessPath.slice(dot + 1);
  // `.default` is the default EXPORT, not a name anybody spells: `import x from 'p'; x()` calls
  // it, so a name scan would "prove" it absent. `call <P>.default` is a BINDING pattern
  // (`bindingPattern`); a deeper or wildcard path ending there is read by neither proof.
  if (last === 'default') return undefined;
  return IDENT.test(last) ? last : undefined;
}

/**
 * Whether a pattern's terminal member hangs off a CALL RESULT or a wildcard
 * (`<joi>.object().rename`, `<joi>**.rename`) rather than off the module path
 * itself (`<node-forge>.tls.createConnection`). A result can flow anywhere —
 * a schema handed to a plugin that calls `.rename` on it — so its member must
 * be absent from EVERY loadable file; a module-path member is reachable only
 * through a binding of the module, i.e. from the app or a file importing it.
 */
export function memberOffResult(pattern: string): boolean {
  const p = pattern.trim().replace(/^\w+\s+/, '');
  const closeGlob = p.indexOf('>');
  if (closeGlob < 0) return false;
  const rest = p.slice(closeGlob + 1);
  const pathEnd = rest.search(/\s/);
  const accessPath = pathEnd < 0 ? rest : rest.slice(0, pathEnd);
  const dot = accessPath.lastIndexOf('.');
  const before = dot < 0 ? accessPath : accessPath.slice(0, dot);
  return before.includes('(') || before.includes('**');
}

/** The terminal members of ALL patterns, or `undefined` if any pattern has none. */
export function terminalMembers(patterns: string[]): string[] | undefined {
  const out = new Set<string>();
  for (const p of patterns) {
    const m = terminalMember(p);
    if (!m) return undefined;
    out.add(m);
  }
  return [...out];
}

/**
 * The patterns of a spec, split between the two proofs, or `undefined` when one
 * pattern fits neither (a wildcard end, a call result, `import`).
 */
export function splitPatterns(patterns: string[]): { names: string[]; bindings: BindingPattern[] } | undefined {
  const names = new Set<string>();
  const bindings: BindingPattern[] = [];
  for (const p of patterns) {
    const m = terminalMember(p);
    if (m) {
      names.add(m);
      continue;
    }
    const bs = bindingPatterns(p);
    if (!bs) return undefined;
    bindings.push(...bs);
  }
  return { names: [...names], bindings };
}

/** Run the proof for one spec against the closure's probe. */
export function proveApiAbsent(spec: VulnerableFunctionSpec, usage: ApiUsageIndex | undefined, bounded: boolean): ApiAbsenceResult {
  const split = splitPatterns(specPatterns(spec));
  if (!split) return { kind: 'not-applicable', why: 'a pattern neither ends in a member name nor names a module binding' };
  const { names, bindings } = split;
  if (!usage) return { kind: 'not-applicable', why: 'no API-usage probe was collected' };
  if (!bounded) return { kind: 'not-applicable', why: 'the load closure is unbounded' };
  if (bindings.length > 0 && !usage.bindings) return { kind: 'not-applicable', why: 'the API-usage probe carries no binding facts' };
  // The index answers only for what its probe looked for. A name it never
  // searched, or a package whose importers it never tracked, has no entry —
  // which reads exactly like "searched and absent". That holds for a probe
  // built from another spec set (a closure shared between analyses, a cached
  // script analysis), so the proof refuses instead of proving from silence.
  const uncovered = notProbed(usage, names, [spec.package, ...bindings.map((b) => b.pkg)]);
  if (uncovered) return { kind: 'not-applicable', why: uncovered };
  // A name is checked everywhere when some pattern reaches it through a call
  // result or a wildcard; a name only ever reached off the module path is
  // checked in the app and in the files that import the package (an older
  // probe without `namesInImporters` keeps the everywhere rule).
  const everywhere = new Set<string>();
  for (const p of specPatterns(spec)) {
    const m = terminalMember(p);
    if (m && memberOffResult(p)) everywhere.add(m);
  }
  const scoped = usage.namesInImporters !== undefined;
  for (const name of names) {
    const byPkg = usage.names[name];
    if (!byPkg) continue;
    const app = byPkg[APP_FILES];
    if (app) return { kind: 'blocked', names, blocker: `\`${name}\` is spelled in the app${cite(app)}` };
    if (!scoped || everywhere.has(name)) {
      for (const [owner, occ] of Object.entries(byPkg)) {
        if (owner === spec.package) continue; // the package defines (and may call) its own API
        return { kind: 'blocked', names, blocker: `\`${name}\` is spelled in ${owner}${cite(occ)}` };
      }
      continue;
    }
    const inImporter = usage.namesInImporters[name]?.[spec.package];
    if (inImporter) {
      return { kind: 'blocked', names, blocker: `\`${name}\` is spelled in a file that imports "${spec.package}"${cite(inImporter)}` };
    }
  }
  for (const b of bindings) {
    const why = bindingBlocker(b, usage);
    if (why) return { kind: 'blocked', names, blocker: why };
  }
  for (const pkg of new Set([spec.package, ...bindings.map((b) => b.pkg)])) {
    const dyn = usage.dynamicDispatch[pkg];
    if (dyn && dyn.count > 0) {
      return {
        kind: 'blocked',
        names,
        blocker: `a file that imports "${pkg}" ${describeDynamic(dyn.kinds)} (${dyn.files[0] ?? '?'}${dyn.count > 1 ? `, +${dyn.count - 1} more` : ''})`,
      };
    }
  }
  return {
    kind: 'proven',
    names,
    filesScanned: usage.filesScanned,
    by: bindings.length > 0 ? 'binding-absence' : 'api-absence',
    bindings: bindings.map(describeBinding),
  };
}

/**
 * Why `usage` cannot answer for these member names and packages, or `undefined`
 * when its probe looked for all of them.
 */
export function notProbed(usage: ApiUsageIndex, names: Iterable<string>, packages: Iterable<string>): string | undefined {
  if (!usage.probed) return 'the API-usage probe does not say which names and packages it looked for';
  const probedNames = new Set(usage.probed.names);
  const probedPackages = new Set(usage.probed.packages);
  for (const name of names) if (!probedNames.has(name)) return `the API-usage probe did not look for \`${name}\``;
  for (const pkg of packages) if (!probedPackages.has(pkg)) return `the API-usage probe did not track "${pkg}"`;
  return undefined;
}

const cite = (occ: NameOccurrences) => (occ.files[0] ? ` (${occ.files[0]}${occ.count > 1 ? `, +${occ.count - 1} more` : ''})` : '');

/**
 * What blocks one binding pattern, or `undefined`. Only files OUTSIDE the
 * package are counted (the collector drops the package's own), and every one
 * of them that could hold the module does so through a binding the probe
 * followed — unless it re-exports the package, carries a bundler runtime, or
 * the package's exports map can alias the subpath, which block outright.
 */
function bindingBlocker(b: BindingPattern, usage: ApiUsageIndex): string | undefined {
  const pk = usage.bindings?.[b.pkg];
  if (pk?.reexport) return `"${b.pkg}" is re-exported by a file outside it${cite(pk.reexport)}, so its bindings reach files that never import it`;
  if (pk?.bundler) return `a file that imports "${b.pkg}" carries a bundler runtime, whose module table hides how the binding is used${cite(pk.bundler)}`;
  const isSub = b.spec !== b.pkg;
  if (isSub && pk?.hasExportsMap) return `"${b.pkg}" declares an exports map, so another specifier may name the same module as "${b.spec}"`;
  const entries = Object.entries(pk?.specs ?? {});
  const target = normaliseSpecifier(b.spec);
  // A bare `<pkg>` pattern is the package's main module, but a deep import of the
  // same package may return the same value (`axios/dist/node/axios.cjs`): every
  // specifier of the package counts. A subpath pattern counts its own module only.
  const relevant = isSub ? entries.filter(([k]) => k === target) : entries;
  for (const [k, u] of relevant) {
    if (u.escape) return `the binding of "${k}" is used as a plain value${cite(u.escape)}, so it can be ${b.shape === 'render' ? 'rendered' : 'called'} out of sight`;
    if (!b.member) {
      if (u.call) return `the binding of "${k}" is called${cite(u.call)}`;
      if (u.render) return `the binding of "${k}" is rendered${cite(u.render)}`;
      continue;
    }
    const m = u.members[b.member];
    if (m) return `\`${b.member}\` is taken from "${k}"${cite(m)}`;
  }
  if (b.member && !isSub) {
    // `import X from 'pkg/X'` may be the very component `<pkg>.X` names.
    for (const [k, u] of entries) {
      if (k === b.pkg) continue;
      const hit = u.call ?? u.render;
      if (hit) return `the module "${k}" of the same package is ${u.call ? 'called' : 'rendered'}${cite(hit)} and may be \`${b.member}\``;
    }
  }
  return undefined;
}

const DYNAMIC_KIND_TEXT: Record<string, string> = {
  'computed-call': 'calls a method by a computed name',
  eval: 'uses eval',
  'export-all': 're-exports it wholesale (export *)',
  'computed-access': 'accesses one of its values by a computed name',
  'opaque-use': 'passes its namespace around as a value',
  unparsed: 'could not be parsed, so its imports are opaque',
};

/** The blocker constructs a file was seen using, as prose. */
function describeDynamic(kinds: string[] | undefined): string {
  const parts = (kinds ?? ['computed-call', 'eval']).map((k) => DYNAMIC_KIND_TEXT[k] ?? k);
  return parts.length <= 1 ? (parts[0] ?? 'calls a method by a computed name or uses eval') : `${parts.slice(0, -1).join(', ')} or ${parts[parts.length - 1]}`;
}

/** The probe to request from the load closure for a run's specs. */
export function apiProbeFor(specs: Iterable<VulnerableFunctionSpec>): { packages: Set<string>; names: Set<string> } {
  const packages = new Set<string>();
  const names = new Set<string>();
  for (const spec of specs) {
    const split = splitPatterns(specPatterns(spec));
    if (!split) continue;
    packages.add(spec.package);
    for (const m of split.names) names.add(m);
    for (const b of split.bindings) packages.add(b.pkg);
  }
  return { packages, names };
}
