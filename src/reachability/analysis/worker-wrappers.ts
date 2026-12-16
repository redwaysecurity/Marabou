import { parseModule, traverse } from './import-extract.js';

/**
 * A BLOB-URL WORKER WRAPPER is a class whose constructor starts a worker from a
 * blob it builds out of its own first parameter:
 *
 *   class CorsSharedWorker {
 *     constructor(url: URL, options?: WorkerOptions) {
 *       const objectURL = URL.createObjectURL(new Blob([`importScripts('${url}');`]));
 *       return new SharedWorker(objectURL, options);
 *     }
 *   }
 *
 * `new SharedWorker(objectURL)` is a worker started from a non-literal URL, which
 * the load closure answers by walking the whole package (for an app file, the
 * whole project). Here the script that runs is the caller's argument, so the
 * walk can be dropped — but ONLY when every use of the class, in every file of
 * the closure, is `new W(new URL('<literal>', import.meta.url))`: those literals
 * are load edges already. One use that is anything else (another argument, a
 * subclass, the class stored, passed or re-exported under another name) keeps
 * the walk.
 *
 * Bundler knowledge does not help here: `importScripts(url)` fetches at RUN time,
 * so "a browser bundle can only load what was built" says nothing about which
 * script the blob pulls in. The call sites are the only evidence.
 *
 * Importers are found by RESOLVED FILE: the load closure records, for every file
 * it reads, which file each specifier resolved to — relative, through the app's
 * aliases (tsconfig, Babel, webpack, Vite) or through a package entry — so a file
 * that reaches the wrapper under any name is checked, and a namespace of its
 * module that is indexed by a computed key or used as a value fails the check.
 */

const WORKER_CONSTRUCTORS = new Set(['Worker', 'SharedWorker']);

/** `class X extends Worker` / `extends window.SharedWorker`: its `super(url)` starts a worker. */
export function extendsWorker(cls: any): boolean {
  const sup = cls?.superClass;
  if (sup?.type === 'Identifier') return WORKER_CONSTRUCTORS.has(sup.name);
  return (
    sup?.type === 'MemberExpression' && !sup.computed && sup.property?.type === 'Identifier' && WORKER_CONSTRUCTORS.has(sup.property.name) &&
    sup.object?.type === 'Identifier' && ['window', 'self', 'globalThis'].includes(sup.object.name)
  );
}

/** The `super(...)` calls of a class constructor. */
export function superCalls(cls: any): any[] {
  const ctor = cls?.body?.body?.find((m: any) => m.type === 'ClassMethod' && m.kind === 'constructor');
  const out: any[] = [];
  if (ctor) eachNode(ctor.body, (n) => void (n.type === 'CallExpression' && n.callee?.type === 'Super' && out.push(n)));
  return out;
}

/** `new URL('<literal>', import.meta.url)`. */
export function isLiteralModuleUrl(arg: any): boolean {
  if (arg?.type !== 'NewExpression' || arg.callee?.type !== 'Identifier' || arg.callee.name !== 'URL') return false;
  const base = arg.arguments?.[1];
  return (
    arg.arguments?.[0]?.type === 'StringLiteral' &&
    base?.type === 'MemberExpression' &&
    base.object?.type === 'MetaProperty' &&
    base.property?.type === 'Identifier' &&
    base.property.name === 'url'
  );
}

function eachNode(node: any, fn: (n: any) => void): void {
  if (!node || typeof node.type !== 'string') return;
  fn(node);
  for (const key of Object.keys(node)) {
    if (key === 'loc' || key === 'leadingComments' || key === 'trailingComments' || key === 'innerComments') continue;
    const v = node[key];
    if (Array.isArray(v)) for (const c of v) eachNode(c, fn);
    else if (v && typeof v.type === 'string') eachNode(v, fn);
  }
}

/**
 * The `new Worker(...)` / `new SharedWorker(...)` nodes of a class constructor,
 * when the class is a blob-URL worker wrapper; `null` otherwise. Every worker the
 * constructor starts must take a blob URL, and the blob's text may be built from
 * nothing but literals and the constructor's FIRST parameter. In a class that
 * extends `Worker`/`SharedWorker`, `super(blobUrl)` is such a start.
 */
export function blobWorkerSites(cls: any): any[] | null {
  if (cls?.id?.type !== 'Identifier') return null;
  const ctor = cls.body?.body?.find((m: any) => m.type === 'ClassMethod' && m.kind === 'constructor');
  const p0 = ctor?.params?.[0];
  if (p0?.type !== 'Identifier') return null;
  const param: string = p0.name;

  const consts = new Map<string, any>();
  const sites: any[] = [];
  const subclass = extendsWorker(cls);
  let reassigned = false;
  eachNode(ctor.body, (n) => {
    if (n.type === 'VariableDeclaration') {
      for (const d of n.declarations) {
        if (d.id?.type !== 'Identifier') continue;
        // A name declared twice, or not `const`, has no single value to read.
        if (n.kind !== 'const' || consts.has(d.id.name)) consts.set(d.id.name, null);
        else consts.set(d.id.name, d.init ?? null);
      }
    } else if (n.type === 'AssignmentExpression' && n.left?.type === 'Identifier' && n.left.name === param) reassigned = true;
    else if (n.type === 'UpdateExpression' && n.argument?.type === 'Identifier' && n.argument.name === param) reassigned = true;
    else if (n.type === 'NewExpression' && n.callee?.type === 'Identifier' && WORKER_CONSTRUCTORS.has(n.callee.name)) sites.push(n);
    else if (subclass && n.type === 'CallExpression' && n.callee?.type === 'Super') sites.push(n);
  });
  if (reassigned || sites.length === 0 || consts.has(param)) return null;

  const unwrap = (e: any): any => {
    while (e && (e.type === 'TSAsExpression' || e.type === 'TSNonNullExpression' || e.type === 'TSSatisfiesExpression' || e.type === 'ParenthesizedExpression'))
      e = e.expression;
    return e;
  };
  /** Built from literals and the first parameter only. */
  const derived = (e: any, depth = 0): boolean => {
    e = unwrap(e);
    if (!e || depth > 16) return false;
    switch (e.type) {
      case 'StringLiteral':
      case 'NumericLiteral':
      case 'BooleanLiteral':
      case 'NullLiteral':
        return true;
      case 'TemplateLiteral':
        return e.expressions.every((x: any) => derived(x, depth + 1));
      case 'BinaryExpression':
        return e.operator === '+' && derived(e.left, depth + 1) && derived(e.right, depth + 1);
      case 'Identifier':
        if (e.name === param) return true;
        return consts.get(e.name) ? derived(consts.get(e.name), depth + 1) : false;
      case 'MemberExpression':
        return !e.computed && e.property?.type === 'Identifier' && ['href', 'origin', 'pathname'].includes(e.property.name) && derived(e.object, depth + 1);
      case 'CallExpression': {
        const c = e.callee;
        if (c?.type === 'Identifier' && c.name === 'String') return e.arguments.length === 1 && derived(e.arguments[0], depth + 1);
        // `JSON.stringify(url.toString())`: the quoted form of the same value.
        if (
          c?.type === 'MemberExpression' && !c.computed && c.object?.type === 'Identifier' && c.object.name === 'JSON' &&
          c.property?.type === 'Identifier' && c.property.name === 'stringify'
        )
          return e.arguments.length === 1 && derived(e.arguments[0], depth + 1);
        return (
          c?.type === 'MemberExpression' && !c.computed && c.property?.type === 'Identifier' && c.property.name === 'toString' &&
          e.arguments.length === 0 && derived(c.object, depth + 1)
        );
      }
      case 'NewExpression':
        return e.callee?.type === 'Identifier' && e.callee.name === 'URL' && e.arguments.length > 0 && e.arguments.every((x: any) => derived(x, depth + 1));
      default:
        return false;
    }
  };
  /** `URL.createObjectURL(new Blob([<derived>...], ...))`, inline or through a `const`. */
  const blobUrl = (e: any, depth = 0): boolean => {
    e = unwrap(e);
    if (!e || depth > 4) return false;
    if (e.type === 'Identifier') return consts.get(e.name) ? blobUrl(consts.get(e.name), depth + 1) : false;
    if (e.type !== 'CallExpression') return false;
    const c = e.callee;
    if (c?.type !== 'MemberExpression' || c.computed || c.property?.type !== 'Identifier' || c.property.name !== 'createObjectURL') return false;
    const blob = unwrap(e.arguments[0]);
    if (blob?.type !== 'NewExpression' || blob.callee?.type !== 'Identifier' || blob.callee.name !== 'Blob') return false;
    const parts = blob.arguments?.[0];
    return parts?.type === 'ArrayExpression' && parts.elements.length > 0 && parts.elements.every((x: any) => x && x.type !== 'SpreadElement' && derived(x));
  };
  return sites.every((s) => blobUrl(s.arguments?.[0])) ? sites : null;
}

const TYPE_PARENTS = new Set(['TSTypeReference', 'TSTypeQuery', 'TSQualifiedName', 'TSExpressionWithTypeArguments', 'TSClassImplements', 'TSImportType']);

/**
 * How one file uses wrapper class `name`. `fail` names the first use that is not
 * `new W(new URL('<literal>', import.meta.url))`; `reexports` says the file hands
 * the class on under the same name, so its own importers must be checked too.
 * `specs` are the specifiers of THIS file that resolve to the wrapper's file or to
 * a file that re-exports it; `defines` says this is the file declaring the class.
 */
export function wrapperUseIn(
  code: string,
  name: string,
  specs: ReadonlySet<string>,
  defines: boolean,
): { fail?: string; reexports: boolean } {
  const ast = parseModule(code);
  if (ast === null) return { fail: 'the file could not be parsed', reexports: false };
  const names = (spec: unknown): boolean => typeof spec === 'string' && specs.has(spec);
  const aliases = new Set(defines ? [name] : []);
  const namespaces = new Set<string>();
  const allowed = new WeakSet<object>();
  let fail: string | undefined;
  let reexports = false;
  const failWith = (why: string, node: any): void => {
    fail ??= `${why} (line ${node?.loc?.start?.line ?? '?'})`;
  };

  traverse(ast, {
    ImportDeclaration(p: any) {
      const n = p.node;
      if (n.importKind === 'type' || n.importKind === 'typeof') {
        for (const s of n.specifiers) allowed.add(s.local);
        return;
      }
      for (const s of n.specifiers) {
        if (s.type === 'ImportSpecifier') {
          const imported = s.imported.type === 'Identifier' ? s.imported.name : s.imported.value;
          if (imported === name && s.importKind !== 'type' && names(n.source.value)) aliases.add(s.local.name);
          // The class as a DEFAULT export is refused where it is declared, so `default` here is something else.
        } else if (s.type === 'ImportNamespaceSpecifier' && names(n.source.value)) namespaces.add(s.local.name);
      }
    },
    ExportAllDeclaration(p: any) {
      if (p.node.exportKind === 'type' || !names(p.node.source.value)) return;
      if (p.node.exported) failWith('its module is re-exported as a namespace', p.node);
      else reexports = true;
    },
    ExportNamedDeclaration(p: any) {
      const n = p.node;
      if (!n.source || n.exportKind === 'type' || !names(n.source.value)) return;
      for (const sp of n.specifiers) {
        if (sp.type !== 'ExportSpecifier' || sp.exportKind === 'type') {
          if (sp.type === 'ExportNamespaceSpecifier') failWith('its module is re-exported as a namespace', n);
          continue;
        }
        const local = sp.local.type === 'Identifier' ? sp.local.name : sp.local.value;
        const exported = sp.exported.type === 'Identifier' ? sp.exported.name : sp.exported.value;
        if (local !== name) continue;
        if (exported === name) reexports = true;
        else failWith(`it is re-exported as ${exported}`, n);
      }
    },
    TSImportEqualsDeclaration(p: any) {
      const ref = p.node.moduleReference;
      if (ref?.type === 'TSExternalModuleReference' && names(ref.expression?.value)) failWith('its module is loaded with require', p.node);
    },
    CallExpression(p: any) {
      const n = p.node;
      const loader = n.callee?.type === 'Import' || (n.callee?.type === 'Identifier' && n.callee.name === 'require');
      if (loader && n.arguments[0]?.type === 'StringLiteral' && names(n.arguments[0].value))
        failWith('its module is loaded with require/import(), so the class is reachable as a value', n);
    },
    NewExpression(p: any) {
      const n = p.node;
      if (!isLiteralModuleUrl(n.arguments?.[0])) return;
      if (n.callee?.type === 'Identifier') allowed.add(n.callee);
      else if (n.callee?.type === 'MemberExpression' && !n.callee.computed && n.callee.object?.type === 'Identifier') {
        allowed.add(n.callee.property);
        allowed.add(n.callee.object);
      }
    },
  });
  if (fail) return { fail, reexports };

  const use = (p: any): void => {
    const node = p.node;
    const parent = p.parent;
    const id: string = node.name;
    if (namespaces.has(id)) {
      if (parent?.type === 'ImportNamespaceSpecifier' || allowed.has(node)) return;
      if ((parent?.type === 'MemberExpression' || parent?.type === 'OptionalMemberExpression') && parent.object === node && !parent.computed) return;
      if (parent?.type === 'TSQualifiedName' && parent.left === node) return;
      return failWith(`the namespace ${id} of its module is used as a value`, node);
    }
    if (!aliases.has(id)) return;
    if (allowed.has(node)) return;
    switch (parent?.type) {
      case 'ImportSpecifier':
        return;
      case 'ExportSpecifier': {
        if (parent.exportKind === 'type' || p.parentPath?.parent?.exportKind === 'type') return;
        const exported = parent.exported.type === 'Identifier' ? parent.exported.name : parent.exported.value;
        const local = parent.local.type === 'Identifier' ? parent.local.name : parent.local.value;
        const source = p.parentPath?.parent?.source?.value;
        // `export { X as N } from './other'` exports some other binding under the name.
        if (source !== undefined && local !== name) return;
        if (source === undefined && !aliases.has(local)) return;
        if (exported === name) reexports = true;
        else failWith(`it is re-exported as ${exported}`, node);
        return;
      }
      case 'ClassDeclaration':
        if (parent.id === node && id === name && defines) {
          // A default export is imported under any name: its uses cannot be followed by name.
          if (p.parentPath?.parent?.type === 'ExportDefaultDeclaration') return failWith('it is the default export', node);
          return;
        }
        return failWith(parent.superClass === node ? 'a class extends it' : 'another class takes its name', node);
      case 'NewExpression':
        if (parent.callee === node) return failWith('it is constructed with something other than new URL(<literal>, import.meta.url)', node);
        break;
      case 'MemberExpression':
      case 'OptionalMemberExpression':
        // `x.<name>` on an object that is not its module's namespace: another property.
        if (parent.property === node && !parent.computed) {
          const obj = parent.object;
          if (obj?.type === 'Identifier' && namespaces.has(obj.name)) return failWith('it is read off its module namespace as a value', node);
          if (id !== name) return; // an alias is a local name, never a property
          return failWith(`a property named ${name} is read, which may be the class`, node);
        }
        break;
      case 'ObjectProperty':
      case 'ObjectMethod':
      case 'ClassMethod':
      case 'ClassProperty':
      case 'TSPropertySignature':
      case 'TSMethodSignature':
        if (parent.key === node && !parent.computed && !parent.shorthand) return; // a key, not a reference
        break;
      default:
        if (parent && TYPE_PARENTS.has(parent.type)) return;
    }
    failWith('it is used as a value (stored, passed, extended or called)', node);
  };
  traverse(ast, { Identifier: use, JSXIdentifier: use });
  return { ...(fail ? { fail } : {}), reexports };
}
