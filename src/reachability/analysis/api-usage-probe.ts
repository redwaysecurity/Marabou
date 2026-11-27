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
}

/** Where a name is spelled, per package (`<app>` for the app's own code). */
export interface NameOccurrences {
  count: number;
  /** A few example files (capped), relative to the project root. */
  files: string[];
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
   * Per probed package: files that import it AND contain dynamic dispatch or an
   * `eval`-like construct. Any entry blocks that package's proof.
   */
  dynamicDispatch: Record<string, NameOccurrences>;
  /** Per probed package: how many closure files import it. */
  importers: Record<string, number>;
}

export const APP_FILES = '<app>';
const MAX_EXAMPLE_FILES = 3;
const NODE_MODULES = `${path.sep}node_modules${path.sep}`;

/** The package a file belongs to, from its LAST `node_modules/` segment; `<app>` otherwise. */
export function packageOfFile(file: string): string {
  const idx = file.lastIndexOf(NODE_MODULES);
  if (idx < 0) return APP_FILES;
  const parts = file.slice(idx + NODE_MODULES.length).split(path.sep);
  return parts[0]!.startsWith('@') ? `${parts[0]}/${parts[1] ?? ''}` : parts[0]!;
}

/** Accumulates per-file probe results into an {@link ApiUsageIndex}. */
export class ApiUsageCollector {
  private readonly names = new Map<string, Map<string, NameOccurrences>>();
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
  record(file: string, result: FileProbe, importedPackages: Iterable<string>): void {
    this.filesScanned++;
    const owner = packageOfFile(file);
    const rel = path.relative(this.projectRoot, file) || file;
    for (const name of result.names) {
      const byPkg = this.names.get(name) ?? this.names.set(name, new Map()).get(name)!;
      bump(byPkg, owner, rel);
    }
    for (const pkg of importedPackages) {
      if (!this.probe.packages.has(pkg)) continue;
      this.importers.set(pkg, (this.importers.get(pkg) ?? 0) + 1);
      if (result.dynamicDispatch || result.evalLike) bump(this.dynamic, pkg, rel);
    }
  }

  toIndex(): ApiUsageIndex {
    const names: ApiUsageIndex['names'] = {};
    for (const [name, byPkg] of this.names) names[name] = Object.fromEntries(byPkg);
    return {
      filesScanned: this.filesScanned,
      names,
      dynamicDispatch: Object.fromEntries(this.dynamic),
      importers: Object.fromEntries(this.importers),
    };
  }
}

function bump(map: Map<string, NameOccurrences>, key: string, file: string): void {
  const cur = map.get(key);
  if (cur) {
    cur.count++;
    if (cur.files.length < MAX_EXAMPLE_FILES && !cur.files.includes(file)) cur.files.push(file);
  } else {
    map.set(key, { count: 1, files: [file] });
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

/**
 * Babel visitors that fill `out` for one file. Merged into the import
 * extractor's traversal so the closure parses each file ONCE.
 */
export function probeVisitors(names: Set<string>, out: FileProbe): Record<string, (p: { node: Node; parent?: Node }) => void> {
  const hit = (name: string | undefined) => {
    if (name !== undefined && names.has(name)) out.names.add(name);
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
    MemberExpression: member,
    OptionalMemberExpression: member,
    ObjectProperty: keyed,
    ObjectMethod: keyed,
    ClassMethod: keyed,
    ClassProperty: keyed,
    ClassAccessorProperty: keyed,
    StringLiteral(p) {
      hit((p.node as Extract<Node, { type: 'StringLiteral' }>).value);
    },
    TemplateElement(p) {
      const v = (p.node as Extract<Node, { type: 'TemplateElement' }>).value;
      hit(v.cooked ?? v.raw);
    },
    ImportSpecifier(p) {
      const imported = (p.node as Extract<Node, { type: 'ImportSpecifier' }>).imported;
      hit(imported.type === 'Identifier' ? imported.name : imported.value);
    },
    ExportSpecifier(p) {
      const n = p.node as Extract<Node, { type: 'ExportSpecifier' }>;
      hit(n.local.name);
      hit(n.exported.type === 'Identifier' ? n.exported.name : n.exported.value);
    },
    CallExpression(p) {
      const callee = (p.node as Extract<Node, { type: 'CallExpression' }>).callee;
      if (callee.type === 'Identifier' && (callee.name === 'eval' || callee.name === 'Function')) out.evalLike = true;
    },
    NewExpression(p) {
      const callee = (p.node as Extract<Node, { type: 'NewExpression' }>).callee;
      if (callee.type === 'Identifier' && callee.name === 'Function') out.evalLike = true;
    },
  };
}

const DYNAMIC_MEMBER_CALL_RE = /\]\s*\(/;
const EVAL_LIKE_RE = /\beval\s*\(|\bnew\s+Function\b|(?<![\w$.])Function\s*\(/;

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
}

export function emptyFileProbe(): FileProbe {
  return { names: new Set(), dynamicDispatch: false, evalLike: false };
}
