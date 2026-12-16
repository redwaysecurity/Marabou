import { toReportPath } from '../../util/report-paths.js';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';
import type { Binding } from '@babel/traverse';
import type { Node } from '@babel/types';
import type { Platform } from '../platform.js';
import { withComponentResolver } from '../framework/invocations.js';
import type {
  BridgeRequest,
  BridgeTechnique,
  CustomTaintSource,
  EndpointRef,
  NodeSpan,
  PromiseValueBridge,
  TaintSourceHit,
} from './types.js';
import {
  CALLBACK_SOURCES,
  JSX_SOURCE_ATTRS,
  PICKER_ARRAY_METHODS,
  PICKER_CHAIN_METHODS,
  PICKER_FIELDS,
  PICKER_LAUNCHERS,
  PICKER_PROMISE_METHODS,
  PRODUCER_SOURCES,
  RN_HANDLER_PATHS,
  RN_URL_OPEN_FIELD_SINKS,
  RN_URL_OPEN_SINKS,
  RN_WEBVIEW_INJECT_METHODS,
  RN_WEBVIEW_INJECT_PROPS,
} from './registry.js';

// @babel/traverse's CJS default is wrapped by Node's ESM interop; unwrap it and
// pin a callable type. Visitor paths are `any` — we runtime-check `node.type`
// (the same style as the Jelly-var code), so static AST narrowing isn't needed.
type TraverseFn = (node: Node, opts: Record<string, (p: any) => void>) => void;
const traverse = ((traverseModule as unknown as { default?: unknown }).default ??
  traverseModule) as unknown as TraverseFn;

/**
 * React Native user-input taxonomy. We locate the *source expressions* in the
 * app AST (independently of Jelly), then the engine maps each location to a
 * Jelly constraint var and runs source→sink data-flow. This keeps the taxonomy
 * declarative and easy to extend; propagation stays Jelly's job.
 *
 * Covered:
 *  - JSX event attrs (see `JSX_SOURCE_ATTRS`): text inputs
 *    (`onChangeText`/`onValueChange`/`onChangeValue`/`onSubmitEditing`/`onEndEditing`),
 *    WebView `onMessage`, scanners (`onBarCodeRead`/`onCodeScanned`) — wired to a
 *    `useState` setter → the paired state var; wired to an inline handler → its
 *    first parameter (Identifier or destructured, e.g. `({ url })`).
 *  - `route.params` / `props.route.params` / `useRoute().params` (react-navigation).
 *  - Producer call results: `Linking.getInitialURL()`/`useURL()`/`parse()`,
 *    `Clipboard.getString()`/`getStringAsync()`, `*.getItem(...)` (AsyncStorage).
 *  - Callback sources (see `CALLBACK_SOURCES`): deep-link `Linking.addEventListener('url', …)`,
 *    push/FCM `messaging().onMessage(…)`, notification listeners — the callback's
 *    first parameter is user input.
 */

function isPickerPromiseCallee(callee: any): boolean {
  if (callee?.type === 'Identifier') return PICKER_PROMISE_METHODS.has(callee.name);
  if (callee?.type === 'MemberExpression' && !callee.computed && callee.property?.type === 'Identifier')
    return PICKER_PROMISE_METHODS.has(callee.property.name);
  return false;
}

// --- Web (browser) user-input taxonomy (platform: 'web') ---------------------

/** JSX input events whose payload is `event.target.value` / `.currentTarget.value`. */
const WEB_INPUT_ATTRS = new Map<string, { taxonomy: string; kind: string }>([
  ['onChange', { taxonomy: 'web-client:dom-input', kind: 'onChange' }],
  ['onInput', { taxonomy: 'web-client:dom-input', kind: 'onInput' }],
]);
/** Property chains off a DOM input event param that carry the typed value. */
const DOM_INPUT_PATHS: string[][] = [['target', 'value'], ['currentTarget', 'value']];
/** `<input type=file>` payload — the picked File(List) off the change event. */
const WEB_FILE_PATHS: string[][] = [['target', 'files'], ['currentTarget', 'files']];
/** Drag-and-drop file payload — `onDrop={e => e.dataTransfer.files}`. */
const WEB_DROP_PATHS: string[][] = [['dataTransfer', 'files']];

/** Element-creation calls a transpiler emits for JSX — the classic and automatic
 *  runtimes. Their second argument is the props object holding the handlers. */
const JSX_FACTORIES = new Set(['createElement', 'jsx', 'jsxs', 'jsxDEV', 'jsxsDEV']);

/** Property reads off browser globals that carry attacker-controllable input. */
const WEB_PROPERTY_SOURCES: Array<{ base: string; props: Set<string>; taxonomy: string }> = [
  { base: 'location', props: new Set(['search', 'hash', 'href', 'pathname']), taxonomy: 'web-client:url' },
  { base: 'document', props: new Set(['URL', 'cookie', 'referrer']), taxonomy: 'web-client:document' },
  { base: 'history', props: new Set(['state']), taxonomy: 'web-client:history' },
  { base: 'window', props: new Set(['name']), taxonomy: 'web-client:window' },
];

/** Router hooks whose result carries URL params (React Router / Next). */
const WEB_HOOKS = new Map<string, string>([
  ['useSearchParams', 'web-client:url'],
  ['useParams', 'web-client:url'],
  ['useLocation', 'web-client:url'],
]);

/**
 * Hooks returning a ROUTER OBJECT rather than the params themselves — Next's
 * `useRouter()` (both `next/router` and `next/navigation`). The object is not a
 * source by itself; the user input is what is read OFF it (`router.query.id`).
 * So the binding is seeded as a raw base and its DERIVED bindings are anchored,
 * exactly like an HTTP request object — see `collectRequestDerivedSources`.
 * This is the primary user input of a Next pages-router app.
 */
const ROUTER_HOOKS = new Set(['useRouter']);
/** Router fields carrying URL-controlled input (the client-side REQUEST_FIELDS). */
const ROUTER_FIELDS = new Set(['query', 'params', 'searchParams', 'asPath', 'pathname', 'route']);

/**
 * react-hook-form: `handleSubmit(cb)` delivers the submitted form values to `cb`
 * as its first arg — attacker-controlled user input (the dominant input pattern
 * in real admin apps). The field names are arbitrary (any `data.<x>` a user typed),
 * so a form base allows ANY field, unlike the fixed router/request field sets.
 * `calleeName` also sees the compiled `_useForm.handleSubmit` / `(0,_rhf.useForm)()`.
 */
const FORM_SUBMIT_HANDLERS = new Set(['handleSubmit']);
/** Sentinel field set for a form base — every property is a submitted value. */
const ANY_FIELD: Set<string> = { has: () => true } as unknown as Set<string>;
/**
 * Formik / react-final-form: the `onSubmit` callback's first arg is the form
 * `values` object — same "form base" shape as react-hook-form. Detected on the
 * config hook (`useFormik({ onSubmit })`) and on the form element
 * (`<Formik onSubmit={…}>` / compiled `jsx(Formik, { onSubmit })`).
 */
const FORM_CONFIG_HOOKS = new Set(['useFormik', 'useForm']);
const FORM_ELEMENTS = new Set(['Formik', 'Form', 'FinalForm']);

/**
 * The name of the function a callee refers to, seeing through the shapes a
 * TRANSPILER emits. Source code says `useRouter()`, but compiled CJS output says
 * `(0, _router.useRouter)()` (the sequence-expression interop guard) or
 * `_router.useRouter()`. A dependency shipping a `dist/` — a micro-frontend, any
 * library analyzed in scope — only ever presents the compiled form, so matching
 * bare identifiers alone silently misses every hook in it.
 */
function calleeName(callee: any): string | undefined {
  let c = callee;
  // `(0, x.hook)()` → the sequence's last expression is the real callee.
  if (c?.type === 'SequenceExpression') c = c.expressions[c.expressions.length - 1];
  if (c?.type === 'Identifier') return c.name;
  if (
    (c?.type === 'MemberExpression' || c?.type === 'OptionalMemberExpression') &&
    !c.computed &&
    c.property?.type === 'Identifier'
  )
    return c.property.name;
  return undefined;
}

// --- Web SERVER (Next.js / Remix route handlers) sources ---------------------
// File-system-routing meta-frameworks run route handlers server-side where the
// untrusted input is the HTTP request. These are detected everywhere under the
// `web` platform (a client component simply has no `req`/`request` reads, and a
// server route has no `onChange`), tagged `web-server:*` so triage can tell the
// runtime apart. Matched as exact member chains off the conventional param name.

/** `<base>.<chain>` request reads that carry user input. */
const WEB_SERVER_SOURCES: Array<{ base: string; chain: string[]; taxonomy: string; paramOnly?: boolean }> = [
  // Next.js pages API: handler(req, res).
  { base: 'req', chain: ['query'], taxonomy: 'web-server:request' },
  { base: 'req', chain: ['body'], taxonomy: 'web-server:request' },
  { base: 'req', chain: ['cookies'], taxonomy: 'web-server:request' },
  { base: 'req', chain: ['headers'], taxonomy: 'web-server:request' },
  { base: 'req', chain: ['params'], taxonomy: 'web-server:request' },
  // The raw request URL of a Node / Express / Connect handler (`createServer((req, res) => …)`,
  // `new URL(req.url, base).searchParams.get('file')`): path and query as the client sent them.
  // Tied to a PARAMETER named `req`, like the Fastify fields below.
  { base: 'req', chain: ['url'], taxonomy: 'web-server:request', paramOnly: true },
  { base: 'req', chain: ['originalUrl'], taxonomy: 'web-server:request', paramOnly: true },
  // Next.js middleware / proxy and route handlers that name the NextRequest `req`: `nextUrl` exists on nothing else.
  { base: 'req', chain: ['nextUrl', 'searchParams'], taxonomy: 'web-server:request' },
  { base: 'req', chain: ['nextUrl'], taxonomy: 'web-server:request' },
  // Next.js app router / Remix: the Web `Request`.
  { base: 'request', chain: ['nextUrl', 'searchParams'], taxonomy: 'web-server:request' },
  { base: 'request', chain: ['nextUrl'], taxonomy: 'web-server:request' },
  { base: 'request', chain: ['url'], taxonomy: 'web-server:request' },
  { base: 'request', chain: ['cookies'], taxonomy: 'web-server:request' },
  { base: 'request', chain: ['headers'], taxonomy: 'web-server:request' },
  // Fastify / Koa-style handlers name the parameter `request`: `(request, reply) => …`.
  // The Web `Request` has no query/body/params FIELDS, so these are tied to a
  // FUNCTION PARAMETER called `request` — a module-level `request` object (a
  // GraphQL client's `request.query` document) is not an HTTP request.
  { base: 'request', chain: ['query'], taxonomy: 'web-server:request', paramOnly: true },
  { base: 'request', chain: ['body'], taxonomy: 'web-server:request', paramOnly: true },
  { base: 'request', chain: ['params'], taxonomy: 'web-server:request', paramOnly: true },
  // Next.js getServerSideProps(context) / getStaticProps.
  { base: 'context', chain: ['query'], taxonomy: 'web-server:request' },
  { base: 'context', chain: ['params'], taxonomy: 'web-server:request' },
  { base: 'ctx', chain: ['query'], taxonomy: 'web-server:request' },
  { base: 'ctx', chain: ['params'], taxonomy: 'web-server:request' },
];
/** Request body reads whose RESULT is user input (`await request.json()`, …). */
const WEB_SERVER_BODY_METHODS = new Set(['json', 'text', 'formData', 'arrayBuffer']);
const WEB_SERVER_REQUEST_RECEIVERS = new Set(['req', 'request']);

/**
 * Exported route handlers whose first argument carries the request. A DESTRUCTURED
 * `params`/`request` binding (`loader({ request, params })` — Remix / Next app
 * route `GET(req, { params })`) is user input, but a bare `params` read isn't
 * matched by a member-chain, so we taint the destructured binding — scoped to
 * these export names so an unrelated `params` variable is not a false source.
 */
const ROUTE_EXPORTS = new Set([
  'loader', 'action', 'getServerSideProps', 'getStaticProps',
  'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'middleware',
  'load', 'actions', // SvelteKit +page.server.ts
]);
/** Destructured bindings of a route handler's first arg that carry user input
 *  (`{ request, params }` Next/Remix; `{ url, cookies }` SvelteKit RequestEvent). */
const ROUTE_PARAM_BINDINGS = new Set(['params', 'request', 'url', 'cookies']);
/** Positional param names of a server handler / action that carry user input. */
const SERVER_PARAM_IDENTS = new Set(['formData', 'request', 'req']);
/** FormData accessor methods whose RESULT is user input (`formData.get('x')`). */
const FORM_DATA_ACCESSORS = new Set(['get', 'getAll']);
/** Coercion wrappers that are taint-transparent (`String(formData.get('x'))`). */
const COERCION_FNS = new Set(['String', 'Number', 'Boolean']);
/** Bare producer calls whose RESULT is server user input (`next/headers`). */
const WEB_SERVER_PRODUCERS = new Set(['cookies', 'headers']);
/**
 * draftjs-to-html turns a rich-text editor's (react-draft-wysiwyg / draft-js)
 * user-authored content into an HTML string — attacker-controlled markup that
 * typically feeds `dangerouslySetInnerHTML` (stored XSS). The call RESULT is the
 * source. `calleeName` also sees the compiled interop form.
 */
const RICH_TEXT_HTML_PRODUCERS = new Set(['draftToHtml', 'draftjsToHtml']);
/** Nuxt/h3 helpers whose RESULT is the untrusted request (`getQuery(event)`, …). */
const NUXT_H3_PRODUCERS = new Set([
  'getQuery', 'getValidatedQuery', 'readBody', 'readValidatedBody', 'readFormData',
  'readRawBody', 'getRouterParam', 'getRouterParams', 'getCookie', 'getHeader', 'getHeaders',
]);

/** Request-object fields that carry user input (the first hop off `req`/`request`/…).
 *  Covers Next/Remix (`query`/`body`/`nextUrl`/…), Koa (`ctx.request.*`, `ctx.query`)
 *  and hapi (`request.payload`). */
const REQUEST_FIELDS = new Set([
  'query', 'body', 'params', 'cookies', 'headers', 'nextUrl', 'url', 'searchParams',
  'request', 'payload', 'rawBody',
]);
/** Conventional identifier names bound to the HTTP request object (Express `req`,
 *  Fastify/Web `request`, Next `context`, Koa `ctx`). */
const CONVENTIONAL_REQUEST_BASES = new Set(['req', 'request', 'context', 'ctx']);
/** `<app|router|server>.<method>(path?, handler)` methods whose handler's first
 *  param is the request (Express/Connect/Fastify/Koa-router). */
const HANDLER_METHODS = new Set([
  'get', 'post', 'put', 'patch', 'delete', 'options', 'head', 'all', 'use', 'route',
]);

/** A function body opening with the `'use server'` directive (a React server action). */
function hasUseServerDirective(fn: any): boolean {
  return Array.isArray(fn?.body?.directives) && fn.body.directives.some((d: any) => d?.value?.value === 'use server');
}

/**
 * The SERVER HANDLER functions of one file: those whose request parameter is an
 * HTTP request by construction, in the three shapes the request-derived fixpoint
 * already trusts (A2/A3) — a route export (`loader`, `GET`, `getServerSideProps`,
 * …) or a `'use server'` action; the default export of a server-convention file
 * (`pages/api/*`, `route.ts`, `*.server.*`, …), also behind a wrapper call
 * (`export default withAuth(handler)`) or `module.exports =`; and a callback
 * registered through `<app|router|server>.get/post/use/route/…` (Express, Koa,
 * Fastify, hapi's `{ handler }`), inline or by name.
 *
 * The G1 middleware-set rule requires its `req`/`request` base to be a parameter
 * of one of these ({@link isServerRequestBinding}): a NAME match alone is not a
 * server context — a client helper may call its argument `request` too, and
 * then `request.fromDate = …` is a field of a query object, not middleware
 * enriching an HTTP request.
 */
function collectServerHandlerFns(ast: any, fileIsServer: boolean, fileUseServer: boolean): Set<any> {
  const out = new Set<any>();
  const isFn = (n: any) =>
    n?.type === 'ArrowFunctionExpression' || n?.type === 'FunctionExpression' || n?.type === 'FunctionDeclaration';
  // Named functions, so a handler registered by reference resolves to its body.
  const named = new Map<string, any>();
  walkNodes(ast, (n: any) => {
    if (n?.type === 'FunctionDeclaration' && n.id?.type === 'Identifier') named.set(n.id.name, n);
    else if (n?.type === 'VariableDeclarator' && n.id?.type === 'Identifier' && isFn(n.init)) named.set(n.id.name, n.init);
  });
  const add = (x: any): void => {
    if (isFn(x)) out.add(x);
    else if (x?.type === 'Identifier' && named.has(x.name)) out.add(named.get(x.name));
  };
  const addHandlerProp = (obj: any): void => {
    for (const prop of obj?.properties ?? [])
      if (prop?.type === 'ObjectProperty' && prop.key?.type === 'Identifier' && prop.key.name === 'handler') add(prop.value);
  };
  const isModuleExports = (l: any): boolean =>
    l?.type === 'MemberExpression' &&
    !l.computed &&
    l.object?.type === 'Identifier' &&
    l.object.name === 'module' &&
    l.property?.type === 'Identifier' &&
    l.property.name === 'exports';
  walkNodes(ast, (n: any) => {
    if (!n || typeof n !== 'object') return;
    if (isFn(n) && (fileUseServer || hasUseServerDirective(n))) out.add(n);
    if (n.type === 'ExportNamedDeclaration') {
      const d = n.declaration;
      if (d?.type === 'FunctionDeclaration' && d.id?.type === 'Identifier' && ROUTE_EXPORTS.has(d.id.name)) out.add(d);
      if (d?.type === 'VariableDeclaration')
        for (const dec of d.declarations ?? [])
          if (dec.id?.type === 'Identifier' && ROUTE_EXPORTS.has(dec.id.name)) add(dec.init);
      for (const sp of n.specifiers ?? [])
        if (sp.type === 'ExportSpecifier' && sp.exported?.type === 'Identifier' && ROUTE_EXPORTS.has(sp.exported.name)) add(sp.local);
    } else if (n.type === 'ExportDefaultDeclaration' && fileIsServer) {
      const d = n.declaration;
      add(d);
      if (d?.type === 'CallExpression') for (const a of d.arguments ?? []) add(a);
    } else if (n.type === 'AssignmentExpression' && fileIsServer && isModuleExports(n.left)) {
      add(n.right);
      if (n.right?.type === 'CallExpression') for (const a of n.right.arguments ?? []) add(a);
    } else if (
      n.type === 'CallExpression' &&
      n.callee?.type === 'MemberExpression' &&
      !n.callee.computed &&
      n.callee.property?.type === 'Identifier' &&
      HANDLER_METHODS.has(n.callee.property.name)
    ) {
      for (const arg of n.arguments ?? []) {
        if (arg?.type === 'ObjectExpression') addHandlerProp(arg);
        else if (arg?.type === 'ArrayExpression')
          for (const el of arg.elements ?? []) {
            if (el?.type === 'ObjectExpression') addHandlerProp(el);
            else add(el);
          }
        else add(arg);
      }
    }
  });
  return out;
}

/**
 * Whether `binding` is a server handler's request PARAMETER, or a plain alias of
 * one (`const r = req`, followed to a small depth). Resolved through Babel's
 * scope, so a shadowing local or a same-named parameter of an ordinary function
 * does not pass.
 */
function isServerRequestBinding(binding: Binding | undefined, handlerFns: Set<any>, depth = 0): boolean {
  if (!binding || depth > 2) return false;
  if (binding.kind === 'param') {
    const fn = binding.path.getFunctionParent()?.node;
    return fn !== undefined && handlerFns.has(fn);
  }
  const bp = binding.path;
  if (bp.isVariableDeclarator()) {
    const init: any = bp.node.init;
    if (init?.type === 'Identifier') return isServerRequestBinding(bp.scope.getBinding(init.name), handlerFns, depth + 1);
  }
  return false;
}

/**
 * Whether `expr` reads request data OTHER than `<base>.<prop>` — the test that
 * makes a custom-prop write `X.prop = expr` request-DERIVED. A self-referential
 * write (`request.fromDate = request.fromDate.replace(…)`, the Babel `?.`
 * lowering writing a field back where it read it) neither adds nor confirms
 * taint; a bare `X` passed along is not a field read either. A computed key
 * whose name the text does not spell counts as another field (it may be one).
 */
function readsOtherRequestField(expr: any, prop: string): boolean {
  let found = false;
  walkNodes(expr, (n: any) => {
    if (found) return;
    if ((n?.type !== 'MemberExpression' && n?.type !== 'OptionalMemberExpression') || n.object?.type !== 'Identifier') return;
    if (!CONVENTIONAL_REQUEST_BASES.has(n.object.name)) return;
    const key =
      !n.computed && n.property?.type === 'Identifier'
        ? n.property.name
        : n.property?.type === 'StringLiteral'
          ? n.property.value
          : undefined;
    if (key !== prop) found = true;
  });
  return found;
}

/** Global objects a browser source's base can be nested under (`window.location`). */
const WEB_GLOBAL_ROOTS = new Set(['window', 'globalThis', 'self']);

/** DOM properties whose assignment interprets HTML (a DOM-XSS sink). */
const DOM_HTML_SINK_PROPS = new Set(['innerHTML', 'outerHTML']);

/** Whether `obj` is the browser base `base` (`location` or `window.location`). */
function isBrowserBase(obj: any, base: string): boolean {
  if (obj?.type === 'Identifier') return obj.name === base;
  if (
    obj?.type === 'MemberExpression' &&
    !obj.computed &&
    obj.property?.type === 'Identifier' &&
    obj.property.name === base
  )
    return obj.object?.type === 'Identifier' && WEB_GLOBAL_ROOTS.has(obj.object.name);
  return false;
}

/** Visit every AST node in a subtree (manual walk — no Babel scope needed). */
function walkNodes(node: any, visit: (n: any, skip: () => void) => void): void {
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node)) {
    for (const c of node) walkNodes(c, visit);
    return;
  }
  if (typeof node.type === 'string') {
    // `skip()` leaves the node's children unvisited (a nested function's body).
    let skipped = false;
    visit(node, () => {
      skipped = true;
    });
    if (skipped) return;
  }
  for (const k in node) {
    if (k === 'loc' || k === 'start' || k === 'end' || k === 'range') continue;
    if (k === 'leadingComments' || k === 'trailingComments') continue;
    const v = node[k];
    if (v && typeof v === 'object') walkNodes(v, visit);
  }
}

/** True if `node` is exactly `<base>.<chain...>` (non-computed member reads). */
function matchesChain(node: any, base: string, chain: string[]): boolean {
  const props: string[] = [];
  let cur = node;
  while (cur?.type === 'MemberExpression' && !cur.computed && cur.property?.type === 'Identifier') {
    props.unshift(cur.property.name);
    cur = cur.object;
  }
  return (
    cur?.type === 'Identifier' &&
    cur.name === base &&
    props.length === chain.length &&
    props.every((p, i) => p === chain[i])
  );
}

/** fetch Response body reads — the RESULT is untrusted network data. */
const NETWORK_BODY_METHODS = new Set(['json', 'text', 'arrayBuffer', 'blob', 'formData']);
/** File/Blob reader methods that return a promise of the file content. */
const FILE_READER_PROMISE_METHODS = new Set(['arrayBuffer', 'text', 'bytes']);
/** Constructors that wrap a buffer without transforming it — `new Uint8Array(buf)`. */
const BUFFER_WRAP_CTORS = new Set([
  'Uint8Array', 'Uint8ClampedArray', 'Uint16Array', 'Uint32Array',
  'Int8Array', 'Int16Array', 'Int32Array', 'Float32Array', 'Float64Array',
  'BigInt64Array', 'BigUint64Array', 'DataView', 'Buffer',
]);
/** HTTP client verbs whose call result's `.data`/`{ data }` is the response body. */
const HTTP_VERBS = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'request']);

/** Options for `detectSources`. */
export interface DetectSourcesOptions {
  /**
   * Treat network RESPONSES as user-input sources (`fetch().json()`, axios
   * `.data`/`{ data }`). OFF by default: it aligns with the CVE library (parsers,
   * tar, form-data are fed downloaded data) but broadens the `confirmed` cut, so
   * it is an opt-in surface decision. Emitted under the `react-native:network`
   * taxonomy so triage can tell network from user input.
   */
  networkSources?: boolean;
  /** Opt-in: `localStorage`/`sessionStorage.getItem()` results, returned apart in `storageHits` (never in `hits`). */
  storageSources?: boolean;
  /**
   * Wrapper method names to locate for the sink-alias mechanism (the union of
   * every advisory's `sinkAliases[].method`). A call `<x>.<method>(...)` in app
   * code is recorded as a candidate sink; the engine anchors the tainted arg.
   */
  sinkAliasMethods?: Set<string>;
  /**
   * Factory/hook names whose RETURNED value is a vulnerable callable (the union of
   * every advisory's `returnedSinks[].factory`). A `const x = <factory>()` binding
   * is tracked and its calls `x(arg)` are recorded as candidate sinks.
   */
  returnedSinkFactories?: Set<string>;
  /**
   * Enable GENERIC, sound auto-detection of app-local HTTP-client/wrapper sinks —
   * the detached-method / factory indirection Jelly can't trace and the manual
   * `sinkAliases` cover by hand. When on, the scan discovers app factories/objects
   * that RE-EXPOSE a detached package method (`{ get: axios.create().get }`) and
   * records call sites whose receiver is PROVABLY such a wrapper (a factory call,
   * or a same-file variable bound to one). Each hit carries the package+method the
   * wrapper forwards to, so the caller anchors it only for the matching advisory —
   * no false-confirmed from an unrelated `.get` (e.g. `Map.get`). Only ADDS sinks.
   */
  autoSinkAlias?: boolean;
  /**
   * Which user-input taxonomy to apply. `react-native` (default) = the RN sources
   * (JSX text inputs, route.params, Linking/Clipboard/storage, deep links/push).
   * `web` = the browser sources (DOM input events, location/document/history,
   * router hooks, postMessage). Network sources (`networkSources`) and the
   * taint-transparency bridges are platform-agnostic and run in both.
   */
  platform?: Platform;
  /**
   * Packages that carry a vulnerability spec in this run. A call whose callee
   * roots at an import of one of these packages propagates its arguments' taint to
   * the RESULT — the "transform inside the vulnerable library" bridge. Restricted
   * to spec'd packages ON PURPOSE: a coarse "call result inherits arg taint" over
   * ALL calls would be very imprecise, but the same rule scoped to a
   * known-vulnerable library is bounded — it only matters when user data crosses
   * that library's own helper (`forge.util.decode64`) on its way to that library's
   * vulnerable sink (`forge.asn1.fromDer`).
   */
  vulnerablePackages?: Set<string>;
  /**
   * Project root — lets the props bridge resolve a component imported through the
   * app's path aliases. Omitted → relative and package imports only.
   */
  projectPath?: string;
}

/** Bridge: a `useState` setter call `setX(arg)` should taint the state var `x`. */
export interface ReactStateBridge {
  /** Argument expression location. */
  argFile: string;
  argLine: number;
  argCol: number;
  argName?: string;
  /** State variable to taint. */
  stateFile: string;
  stateName: string;
  stateLine: number;
}

/** A call to an app-local wrapper method (`<receiver>.<method>(args)`), located
 *  for the sink-alias mechanism. Resolved to a sink var by the engine. */
export interface SinkAliasHit {
  file: string;
  /** 1-based line/col of the call expression. */
  line: number;
  col: number;
  method: string;
  /** Receiver identifier when resolvable (`Api` in `Api(base).GET(x)`). */
  receiver?: string;
  /** Each argument's location + identifier name (0-based index). */
  args: { index: number; line: number; col: number; name?: string }[];
}

/** A call `x(args)` of a binding `const x = <factory>()` whose returned value is
 *  the vulnerable callable (e.g. `useNavigate()`). Resolved to a sink by the engine. */
export interface ReturnedSinkHit {
  file: string;
  /** 1-based line/col of the call expression. */
  line: number;
  col: number;
  /** The factory the callee binding was assigned from. */
  factory: string;
  /** Each argument's location + identifier name (0-based index); `root` is the
   *  base identifier of a member-chain argument (`req` for `req.body`). */
  args: { index: number; line: number; col: number; name?: string; root?: string }[];
}

/** A built-in DOM-XSS sink site (`el.innerHTML = x`, `eval(x)`, …) + its arg. */
/** The identifier a non-computed member chain is read off (`data` in `data.a.b`); undefined for `this.x`, calls, computed reads. */
function memberRoot(node: any): string | undefined {
  let cur = node;
  while (cur?.type === 'MemberExpression' && !cur.computed) cur = cur.object;
  return cur?.type === 'Identifier' ? cur.name : undefined;
}

export interface DomXssHit {
  file: string;
  /** 1-based line/col of the sink expression. */
  line: number;
  col: number;
  /** Human label, e.g. `innerHTML =`, `eval()`, `dangerouslySetInnerHTML`. */
  label: string;
  /** The tainted argument's location + identifier name (+ node type, for a nameless argument such as a call). */
  arg: { line: number; col: number; name?: string; nodeType?: string; /** Root identifier of a member-read argument (`data` in `data.html`). */ rootName?: string };
}

/** A spec-less REACT-NATIVE sink (the RN analog of the built-in DOM-XSS check):
 *  a WebView JS-injection (`injectJavaScript`/`injectedJavaScript`) or an
 *  untrusted URL open (`Linking.openURL`/`InAppBrowser.open`). Structurally a
 *  `DomXssHit` (so it reuses `resolveDomXssSites`) plus a `kind` selecting the
 *  synthetic finding. */
export interface RnSinkHit extends DomXssHit {
  kind: 'webview-inject' | 'open-url' | 'web-navigation';
}

/**
 * A call site PROVEN to go through an app wrapper that re-exposes a detached
 * package method (`Api(base).GET(url)` where `GET` is `axios.create().get`).
 * Discovered generically (any package); `package`+`method` name what the wrapper
 * forwards to, so the caller anchors it only for the matching advisory. This is
 * the auto-detected, over-approximation-safe counterpart to a spec `sinkAlias`.
 */
export interface AutoSinkAliasHit {
  file: string;
  /** 1-based line/col of the wrapper call expression. */
  line: number;
  col: number;
  /** Package the re-exposed method forwards to (e.g. `axios`). */
  package: string;
  /** The vulnerable method it forwards to (e.g. `get`). */
  method: string;
  /** Wrapper factory/object name (for the finding label). */
  via: string;
  /** Each argument's location + identifier name (0-based index). */
  args: { index: number; line: number; col: number; name?: string }[];
}

export interface DetectedSources {
  hits: TaintSourceHit[];
  bridges: ReactStateBridge[];
  /** Synthetic value-flow edges for taint-transparent constructs Jelly misses. */
  passThrough: BridgeRequest[];
  /** Values entering a promise, which Jelly models token-wise (no subset edge). */
  promiseBridges: PromiseValueBridge[];
  /** App wrapper-method call sites matching a spec's `sinkAliases` (opt-in). */
  sinkAliasHits: SinkAliasHit[];
  /** Auto-detected app wrapper call sites (generic detached-method indirection). */
  autoSinkAliasHits: AutoSinkAliasHit[];
  /** Calls of a factory-returned callable matching a spec's `returnedSinks` (opt-in). */
  returnedSinkHits: ReturnedSinkHit[];
  /** Built-in DOM-XSS sink sites (web only): innerHTML/eval/document.write/…. */
  domXssHits: DomXssHit[];
  /**
   * Stored-data sources (`localStorage`/`sessionStorage.getItem()`), only with
   * `storageSources`. Kept OUT of `hits` on purpose: they are a second, lower-trust
   * tier the taint pass consults only for a sink no ordinary source reaches.
   */
  storageHits?: TaintSourceHit[];
  /** Built-in RN sinks (WebView injection / URL open) — spec-less findings. */
  rnSinkHits: RnSinkHit[];
  /**
   * Calls that a request stream is piped DIRECTLY into (`req.pipe(SINK(...))`).
   * The tainted input is the piped stream, not an argument, so `resolveSinkSites`
   * must add such a call's RESULT var as a sink candidate (the source is anchored
   * there too — source == sink → reaches). File + 1-based line of the piped-into
   * call; a line carries at most one matched sink, so the line is a safe key.
   */
  pipeSinkCalls: { file: string; line: number }[];
  /**
   * App files that could NOT be parsed (read error, or a syntax Babel could not
   * recover). Their sources are missed — surfaced (never silently dropped) so a
   * "no source" result can be distinguished from "the file didn't parse".
   */
  skippedFiles: string[];
}

/** Global functions whose (first) argument's taint flows to the result. */
const GLOBAL_TRANSPARENT = new Set([
  'decodeURIComponent', 'encodeURIComponent', 'decodeURI', 'encodeURI', 'escape', 'unescape',
  'String', 'Number', 'parseInt', 'parseFloat', 'atob', 'btoa', 'structuredClone',
]);
/**
 * Methods that STORE their argument in their receiver — the container-mutation
 * half of `element-to-container`.
 *
 * Curated, never "any method": the claim being made is "this value is now inside
 * that container", which only holds for a known mutator. `push`/`unshift`/`splice`/
 * `fill` are Array; `add` is Set; `set` is Map (and Headers); `append`/`set` are
 * FormData / URLSearchParams / Headers — the last group matters because it is how a
 * request body is assembled before it reaches an HTTP sink.
 *
 * `concat` is deliberately absent: it RETURNS a new array rather than mutating the
 * receiver, and it is already bridged receiver→result as `string-concat-method`.
 */
const CONTAINER_MUTATORS = new Set([
  'push', 'unshift', 'splice', 'fill', 'add', 'set', 'append',
  // DOM / xmldom: a node (or attribute value) stored into the tree it is handed to.
  // `doc.documentElement.appendChild(doc.createComment(note))` lands in `doc`, which
  // is what `serializeToString(doc)` / a sanitizer then receives. Jelly has no DOM
  // model, and a userland DOM (xmldom) buries the value in a linked list.
  'appendChild', 'prepend', 'insertBefore', 'replaceChild', 'replaceChildren', 'before', 'after',
  'insertAdjacentElement', 'insertAdjacentText', 'setAttribute', 'setAttributeNS', 'setAttributeNode',
]);
/** Array methods that call their callback with an ELEMENT, and which parameter it is. */
const ARRAY_CALLBACK_ELEMENT: Record<string, number> = {
  map: 0, filter: 0, forEach: 0, flatMap: 0, find: 0, findLast: 0, findIndex: 0, findLastIndex: 0, some: 0, every: 0,
  reduce: 1, reduceRight: 1,
};
/** DOM node factories whose RESULT carries their argument(s) — `dom-node-factory`. */
/** Array methods whose RESULT is built from the callback's RETURN values. */
const ARRAY_CALLBACK_RESULT = new Set(['map', 'flatMap', 'reduce', 'reduceRight']);

/** DOM properties whose value IS the node's content: reading one off a tainted
 *  node yields tainted data (`dom-content-read`). DOM-only names on purpose. */
const DOM_CONTENT_PROPS = new Set([
  'childNodes', 'firstChild', 'lastChild', 'firstElementChild', 'lastElementChild',
  'innerHTML', 'outerHTML', 'textContent', 'innerText', 'nodeValue', 'documentElement',
]);

const DOM_NODE_FACTORIES = new Set([
  'createComment', 'createTextNode', 'createCDATASection', 'createProcessingInstruction',
  'createElement', 'createElementNS', 'createAttribute', 'createAttributeNS',
  // DOMImplementation: the doctype carries its public/system ids, the document
  // its doctype (`impl.createDocumentType('feed', pub, systemId)` → xmldom).
  'createDocumentType', 'createDocument', 'createHTMLDocument',
]);

/** `Obj.method(x)` whose first argument's taint flows to the result. */
const MEMBER_TRANSPARENT: Record<string, Set<string>> = {
  JSON: new Set(['parse', 'stringify']),
  Object: new Set(['values', 'entries', 'fromEntries']),
  // Node streams built from a value: the stream carries what it was built from
  // (`Readable.fromWeb(file.stream())`, `Readable.from(buffer)`).
  Readable: new Set(['from', 'fromWeb']),
  Buffer: new Set(['from', 'concat']),
};
/** `path.<fn>(…segments)` — the result is derived from every argument. */
const PATH_TRANSPARENT = new Set(['resolve', 'join', 'normalize', 'relative', 'basename', 'dirname', 'extname', 'format']);
/** `new URL(x)` / `new URLSearchParams(x)` — the argument's taint flows to the
 *  object. Jelly models neither, so the URL-parsing chain
 *  `new URL(req.url).searchParams.get('q')` would otherwise break the flow. */
const URL_TRANSPARENT_CTORS = new Set(['URL', 'URLSearchParams']);

interface StatePair {
  stateName: string;
  stateLine: number;
  stateCol: number;
}

const BABEL_PLUGINS = [
  'jsx',
  'typescript',
  'classProperties',
  'classPrivateProperties',
  'classPrivateMethods',
  'decorators-legacy', // mobx / older RN codebases
  'objectRestSpread',
  'exportDefaultFrom',
  'dynamicImport',
] as const;

/**
 * The factory/hook name a call's callee refers to, across the shapes a bundler
 * emits: `useNavigate()` (Identifier), `ns.useNavigate()` (MemberExpression), and
 * the compiled interop `(0, _m.useNavigate)()` (SequenceExpression → member).
 */
/** The identifier a callee chain roots at, through members and intermediate
 *  calls (`forge.md.sha256.create` → `forge`, `md.update(x).digest` → `md`). */
function rootIdentifier(callee: any): any | undefined {
  let root: any = callee;
  for (;;) {
    if (root?.type === 'MemberExpression' || root?.type === 'OptionalMemberExpression') root = root.object;
    else if (root?.type === 'CallExpression' || root?.type === 'OptionalCallExpression') root = root.callee;
    // `new XMLParser().parse(x)`: the chain roots at the constructor's callee.
    // Without this the inline form never gets the library-transform bridge while
    // the declarator form (`const p = new XMLParser(); p.parse(x)`) does — six
    // corpus apps written this way read `no-path` on a real flow (2026-12-04).
    else if (root?.type === 'NewExpression') root = root.callee;
    else break;
  }
  return root?.type === 'Identifier' ? root : undefined;
}

/** `JSON.parse(x)` — the one builtin whose RESULT is a fresh, token-less object
 *  that Jelly's model cannot be read from (`parse-result-member`). */
function isJsonParseCall(n: any): boolean {
  return (
    n?.type === 'CallExpression' &&
    n.callee?.type === 'MemberExpression' &&
    !n.callee.computed &&
    n.callee.object?.type === 'Identifier' &&
    n.callee.object.name === 'JSON' &&
    n.callee.property?.type === 'Identifier' &&
    n.callee.property.name === 'parse'
  );
}

/** A declarator's initialiser without the wrappers that do not change the value. */
function unwrapInit(n: any): any {
  while (n && (n.type === 'AwaitExpression' || n.type === 'ParenthesizedExpression' || n.type === 'TSAsExpression' || n.type === 'TSNonNullExpression' || n.type === 'TSSatisfiesExpression'))
    n = n.type === 'AwaitExpression' ? n.argument : n.expression;
  return n;
}

/** Whether a Babel binding is `const x = JSON.parse(…)` (never reassigned). */
function isParseResultBinding(binding: any): boolean {
  const bp = binding?.path;
  if (!bp?.isVariableDeclarator?.() || binding.constantViolations?.length) return false;
  return isJsonParseCall(unwrapInit(bp.node.init));
}

function factoryNameOfCallee(callee: any): string | undefined {
  if (!callee) return undefined;
  if (callee.type === 'Identifier') return callee.name;
  if (callee.type === 'MemberExpression' && !callee.computed && callee.property?.type === 'Identifier')
    return callee.property.name;
  if (callee.type === 'SequenceExpression') {
    const last = callee.expressions[callee.expressions.length - 1];
    return factoryNameOfCallee(last);
  }
  return undefined;
}

/**
 * The relative module and imported name a binding comes from: an ESM import
 * specifier (`import { v } from './m'`, `import v from './m'` → `default`) or a
 * CommonJS destructured require (`const { v } = require('./m')`). Undefined for
 * a bare (package) specifier or any other binding.
 */
function relativeImportOf(binding: any): { specifier: string; importedName: string } | undefined {
  const bp = binding?.path;
  if (!bp) return undefined;
  if (bp.isImportSpecifier() || bp.isImportDefaultSpecifier()) {
    const decl = bp.parentPath?.node;
    const spec = decl?.source?.value;
    if (typeof spec !== 'string' || !spec.startsWith('.')) return undefined;
    const imported = bp.isImportDefaultSpecifier() ? 'default' : bp.node.imported.type === 'Identifier' ? bp.node.imported.name : bp.node.imported.value;
    return { specifier: spec, importedName: imported };
  }
  if (bp.isVariableDeclarator()) {
    const init = bp.node.init;
    const isRequire = init?.type === 'CallExpression' && init.callee.type === 'Identifier' && init.callee.name === 'require' && init.arguments[0]?.type === 'StringLiteral';
    if (!isRequire) return undefined;
    const spec = init.arguments[0].value as string;
    if (!spec.startsWith('.')) return undefined;
    if (bp.node.id.type === 'ObjectPattern') {
      for (const prop of bp.node.id.properties) {
        if (prop.type === 'ObjectProperty' && prop.value.type === 'Identifier' && prop.value.name === binding.identifier.name && prop.key.type === 'Identifier')
          return { specifier: spec, importedName: prop.key.name };
      }
    }
  }
  return undefined;
}

/** Of a file's factory bindings, those it exports — export name → factory (ESM and `module.exports = { x }`). */
function exportedNamesOf(ast: any, factoryBindings: Map<string, string>): Map<string, string> {
  const out = new Map<string, string>();
  for (const st of ast.program?.body ?? []) {
    if (st.type === 'ExportNamedDeclaration') {
      if (st.declaration?.type === 'VariableDeclaration') {
        for (const d of st.declaration.declarations) if (d.id.type === 'Identifier' && factoryBindings.has(d.id.name)) out.set(d.id.name, factoryBindings.get(d.id.name)!);
      }
      for (const sp of st.specifiers ?? []) {
        if (sp.type === 'ExportSpecifier' && factoryBindings.has(sp.local.name)) out.set(sp.exported.type === 'Identifier' ? sp.exported.name : sp.exported.value, factoryBindings.get(sp.local.name)!);
      }
    } else if (st.type === 'ExportDefaultDeclaration' && st.declaration.type === 'Identifier' && factoryBindings.has(st.declaration.name)) {
      out.set('default', factoryBindings.get(st.declaration.name)!);
    } else if (st.type === 'ExpressionStatement' && st.expression.type === 'AssignmentExpression') {
      // module.exports = { x } / module.exports.x = x / exports.x = x
      const { left, right } = st.expression;
      const isModuleExports = left.type === 'MemberExpression' && !left.computed && left.object.type === 'Identifier' && left.object.name === 'module' && left.property.type === 'Identifier' && left.property.name === 'exports';
      if (isModuleExports && right.type === 'ObjectExpression') {
        for (const prop of right.properties) {
          if (prop.type === 'ObjectProperty' && prop.key.type === 'Identifier' && prop.value.type === 'Identifier' && factoryBindings.has(prop.value.name)) out.set(prop.key.name, factoryBindings.get(prop.value.name)!);
        }
      } else if (left.type === 'MemberExpression' && !left.computed && left.property.type === 'Identifier' && right.type === 'Identifier' && factoryBindings.has(right.name)) {
        const obj = left.object;
        const onExports = (obj.type === 'Identifier' && obj.name === 'exports') || (obj.type === 'MemberExpression' && obj.object.type === 'Identifier' && obj.object.name === 'module');
        if (onExports) out.set(left.property.name, factoryBindings.get(right.name)!);
      }
    }
  }
  return out;
}

/** The exporting module of a relative specifier, among the files whose exports were recorded. */
function resolveRelativeModule<T>(fromDir: string, specifier: string, known: Map<string, T>): T | undefined {
  const base = path.resolve(fromDir, specifier);
  const candidates = [base, ...['.js', '.ts', '.tsx', '.jsx', '.mjs', '.cjs'].map((e) => base + e), ...['index.js', 'index.ts', 'index.tsx', 'index.jsx'].map((i) => path.join(base, i))];
  // `./util.js` written for `util.ts` (TS ESM style).
  if (/\.js$/.test(base)) candidates.push(base.replace(/\.js$/, '.ts'), base.replace(/\.js$/, '.tsx'));
  for (const c of candidates) {
    const hit = known.get(c);
    if (hit) return hit;
  }
  return undefined;
}

/** Instance-factory methods that yield a client whose methods forward to the
 *  same package (`axios.create()`, `got.extend()`, `ky.create()`). */
const INSTANCE_FACTORIES = new Set(['create', 'extend']);

/** Name of the function that a path is (directly) inside — for attributing a
 *  returned wrapper object to its factory. Handles `function F(){}`, `const F =
 *  () => {}`, object/class methods, and `{ F() {} }`. */
function enclosingFunctionName(p: any): string | undefined {
  const fn = p.getFunctionParent?.();
  if (!fn) return undefined;
  const node = fn.node;
  if (node.type === 'FunctionDeclaration' && node.id?.type === 'Identifier') return node.id.name;
  if ((node.type === 'ObjectMethod' || node.type === 'ClassMethod') && node.key?.type === 'Identifier')
    return node.key.name;
  const parent = fn.parent;
  if (parent?.type === 'VariableDeclarator' && parent.id?.type === 'Identifier') return parent.id.name;
  if (parent?.type === 'ObjectProperty' && parent.key?.type === 'Identifier') return parent.key.name;
  return undefined;
}

/** Root identifier name of a member/computed access chain (`a.b[0].c` → `a`). */
function chainRootName(node: any): string | undefined {
  let n = node;
  while (n?.type === 'MemberExpression') n = n.object;
  return n?.type === 'Identifier' ? n.name : undefined;
}

/** Root identifier of a `.pipe()` RECEIVER chain, stepping up through inner
 *  `.pipe(...)` calls, parentheses and member reads:
 *  `req.pipe(gunzip()).pipe(tar.x())` → `req`. Used to tell whether a streamed
 *  extraction is fed from the request stream. */
function pipeChainRoot(recv: any): string | undefined {
  let n = recv;
  while (n) {
    if (n.type === 'Identifier') return n.name;
    if (n.type === 'ParenthesizedExpression') { n = n.expression; continue; }
    if (
      (n.type === 'CallExpression' || n.type === 'OptionalCallExpression') &&
      n.callee?.type === 'MemberExpression' &&
      !n.callee.computed &&
      n.callee.property?.type === 'Identifier' &&
      n.callee.property.name === 'pipe'
    ) { n = n.callee.object; continue; } // step up through an inner .pipe(...)
    if (n.type === 'MemberExpression') { n = n.object; continue; }
    break;
  }
  return undefined;
}

/** Root identifier of an array-method RECEIVER, seeing through the `?? []`/`|| []`
 *  fallback, parentheses, AND chained array transforms a picker consumer wraps its
 *  assets in (`(response.assets ?? []).filter(…).map(…)` → `response`). */
function pickerReceiverRoot(node: any): string | undefined {
  let n = node;
  while (n) {
    if (n.type === 'ParenthesizedExpression') n = n.expression;
    else if (n.type === 'LogicalExpression' && (n.operator === '??' || n.operator === '||')) n = n.left;
    else if (
      n.type === 'CallExpression' &&
      n.callee?.type === 'MemberExpression' &&
      !n.callee.computed &&
      n.callee.property?.type === 'Identifier' &&
      PICKER_CHAIN_METHODS.has(n.callee.property.name)
    )
      n = n.callee.object; // `arr.filter(…).map(…)` — pass through the transform chain
    else break;
  }
  return chainRootName(n);
}

/** Detect user-input sources across the given app files. Best-effort per file. */
export async function detectSources(
  appFiles: string[],
  opts: DetectSourcesOptions = {},
): Promise<DetectedSources> {
  const web = opts.platform === 'web';
  const hits: TaintSourceHit[] = [];
  const bridges: ReactStateBridge[] = [];
  const passThrough: BridgeRequest[] = [];
  const promiseBridges: PromiseValueBridge[] = [];
  const sinkAliasHits: SinkAliasHit[] = [];
  const returnedSinkHits: ReturnedSinkHit[] = [];
  // A factory-returned callable crosses files: `export const validate =
  // ajv.compile(schema)` in one module, `validate(req.body)` in another. Each file
  // records the factory bindings it EXPORTS and the calls of bindings it IMPORTS
  // from a relative module; the two are joined after the loop, when every file's
  // exports are known. `module.exports = { x }` / `const { x } = require('./m')`
  // count as exports and imports too.
  const exportedFactories = new Map<string, Map<string, string>>(); // abs file → export name → factory
  const importedFactoryCalls: { file: string; importedName: string; specifier: string; line: number; col: number; args: ReturnedSinkHit['args'] }[] = [];
  const domXssHits: DomXssHit[] = [];
  const storageHits: TaintSourceHit[] = [];
  // Literal-key storage accesses, matched across files after the loop (`storage-key` bridge).
  type StorageAccess = { store: string; key: string; ref: EndpointRef; file: string; line: number };
  const storageWrites: StorageAccess[] = [];
  const storageReads: StorageAccess[] = [];
  const rnSinkHits: RnSinkHit[] = [];
  const pipeSinkCalls: { file: string; line: number }[] = [];
  const skippedFiles: string[] = [];
  // Render sites for the props bridge, resolved after the loop (a render and the
  // component it renders usually live in different files).
  const renderSites: RenderSite[] = [];
  // Per-file useState setter → state map, retained for the cross-file callback-prop
  // bridge: a parent `<Child onX={v => setState(v)}/>` lifts the child's value into
  // the parent's state, so the child's invocation arg is bridged to that STATE.
  const settersByFile = new Map<string, Map<string, StatePair>>();

  // Auto sink-alias (generic, sound). Wrapper factories are GLOBAL (a factory in
  // `api.ts` is used in `App.tsx`), so discovery accumulates across files and
  // resolution is deferred until after the loop. Per file we keep the receiver
  // context (factory-var bindings, wrapper objects, imported names) needed to
  // PROVE a call goes through a wrapper. Only allocated/run when enabled.
  const autoSinkAlias = opts.autoSinkAlias === true;
  const autoSinkAliasHits: AutoSinkAliasHit[] = [];
  type WrapperMethodMap = Map<string, { package: string; method: string }>;
  const wrapperFactories = new Map<string, WrapperMethodMap>();
  interface PerFileAuto {
    file: string;
    varToFactory: Map<string, string>; // const v = Factory()
    varToObject: Map<string, WrapperMethodMap>; // const v = { get: ax.get }
    importedNames: Set<string>;
    localWrapperNames: Set<string>;
    calls: {
      method: string;
      recvKind: 'call' | 'ident';
      recvName: string;
      line: number;
      col: number;
      args: { index: number; line: number; col: number; name?: string }[];
    }[];
  }
  const perFileAuto: PerFileAuto[] = [];

  for (const file of appFiles) {
    let code: string;
    try {
      code = await fs.readFile(file, 'utf8');
    } catch {
      skippedFiles.push(file);
      continue;
    }
    let ast;
    try {
      // errorRecovery keeps a (partial) AST when a stray syntax error would
      // otherwise throw away the whole file's sources.
      ast = parse(code, { sourceType: 'module', errorRecovery: true, plugins: [...BABEL_PLUGINS] });
    } catch {
      skippedFiles.push(file); // unparseable even with recovery — surfaced, not silent
      continue;
    }

    // A file-level `'use server'` marks every exported function as a server
    // action — ALL of its positional params are user input (React's contract: every
    // action argument crosses the client→server boundary), not just `formData`/`request`.
    const fileUseServer =
      Array.isArray((ast as any).program?.directives) &&
      (ast as any).program.directives.some((d: any) => d?.value?.value === 'use server');

    // A server-convention file (Next.js pages API, a `/server/` module, an
    // app-router `route.ts`, SvelteKit `+server`, `*.server.*`, or `'use server'`).
    // In such a file the DEFAULT export is the server handler, so its first param
    // is the request even when renamed (`export default function (httpReq, res)`).
    const fileIsServer =
      fileUseServer ||
      /\/pages\/api\//.test(file) ||
      /\/server\//.test(file) ||
      /(^|\/)route\.(t|j)sx?$/.test(file) ||
      /(^|\/)middleware\.(t|j)sx?$/.test(file) ||
      /(^|\/)\+server\.(t|j)sx?$/.test(file) ||
      /\.server\.(t|j)sx?$/.test(file);

    // Pass 1: map useState setter name → paired state variable, and collect
    // `const r = new FileReader()` instances (their `.result` is file content).
    const settersToState = new Map<string, StatePair>();
    // `useState(v)` makes the state hold `v` from the first render (react-state-init).
    const pushStateInit = (call: any, state: any): void => {
      const arg = stateInitValue(call?.arguments?.[0]);
      if (!arg?.loc || !state?.loc || isConstantNode(arg)) return;
      passThrough.push({
        from: [
          {
            file,
            line: arg.loc.start.line,
            col: arg.loc.start.column + 1,
            ...(arg.type === 'Identifier' ? { name: arg.name } : {}),
          },
        ],
        to: { file, line: state.loc.start.line, col: state.loc.start.column + 1, name: state.name },
        kind: 'react-state-init',
      });
    };
    const fileReaderVars = new Set<string>();
    const pickerResultVars = new Set<string>();
    // Named event handlers: `const h = (e) => …`, `function h(e){…}`, `this.h = (e) => …`
    // (class field). Lets `onChange={handleChange}` / `onChangeText={this.setBody}`
    // resolve to the handler body — the dominant modern-React shape (extracted, not
    // inline). Keyed by the handler's name (last write wins).
    const namedHandlers = new Map<string, any>();
    const isHandlerFn = (n: any) =>
      n?.type === 'ArrowFunctionExpression' || n?.type === 'FunctionExpression';
    traverse(ast, {
      FunctionDeclaration(p) {
        if (p.node.id?.type === 'Identifier') namedHandlers.set(p.node.id.name, p.node);
      },
      // COMPILED `useState`: babel/TS lower `const [x, setX] = useState(v)` to a
      // holder plus indexed reads in ONE declaration — `var _s = (0,
      // _react.useState)(v), x = _s[0], setX = _s[1];` — which the ArrayPattern
      // branch below never sees. Grouped per declaration, not per file: babel
      // reuses `_useState` in every component of a file.
      VariableDeclaration(p) {
        for (const pair of compiledStatePairs(p.node.declarations)) {
          pushStateInit(pair.call, pair.state);
          if (pair.setter)
            settersToState.set(pair.setter, {
              stateName: pair.state.name,
              stateLine: pair.state.loc.start.line,
              stateCol: pair.state.loc.start.column + 1,
            });
        }
      },
      AssignmentExpression(p) {
        const l = p.node.left;
        if (l.type === 'MemberExpression' && !l.computed && l.property.type === 'Identifier' && isHandlerFn(p.node.right))
          namedHandlers.set(l.property.name, p.node.right); // this.h = (e) => …
      },
      VariableDeclarator(p) {
        const init = p.node.init;
        // `const h = (e) => …`, or the memoized `const h = useCallback((e) => …, deps)`
        // (pervasive in modern React) — unwrap useCallback to the inner handler.
        const handlerFn =
          init?.type === 'CallExpression' &&
          calleeName(init.callee) === 'useCallback' &&
          isHandlerFn(init.arguments[0])
            ? init.arguments[0]
            : init;
        if (p.node.id.type === 'Identifier' && isHandlerFn(handlerFn)) namedHandlers.set(p.node.id.name, handlerFn);
        if (
          init?.type === 'NewExpression' &&
          init.callee.type === 'Identifier' &&
          init.callee.name === 'FileReader' &&
          p.node.id.type === 'Identifier'
        )
          fileReaderVars.add(p.node.id.name);
        // const doc = await pick() / const [file] = await pickSingle() — the awaited
        // document-picker result; its `.uri`/`.name`/… fields are user input.
        if (init?.type === 'AwaitExpression' && init.argument.type === 'CallExpression' &&
            isPickerPromiseCallee(init.argument.callee)) {
          if (p.node.id.type === 'Identifier') pickerResultVars.add(p.node.id.name);
          else if (p.node.id.type === 'ArrayPattern')
            for (const el of p.node.id.elements) if (el?.type === 'Identifier') pickerResultVars.add(el.name);
        }
        // Grow: `const asset = r.assets[0]` where r is a picker result — the
        // intermediate binding also carries the picked file (pass-1 is in-order,
        // so the `const r = await pick()` above is already recorded).
        if (p.node.id.type === 'Identifier' && init?.type === 'MemberExpression' &&
            pickerResultVars.has(chainRootName(init) ?? ''))
          pickerResultVars.add(p.node.id.name);
        if (
          init?.type !== 'CallExpression' ||
          !isUseStateCallee(init.callee) ||
          p.node.id.type !== 'ArrayPattern'
        )
          return;
        const [state, setter] = p.node.id.elements;
        if (state?.type !== 'Identifier') return;
        const loc = state.loc;
        if (!loc) return;
        pushStateInit(init, state);
        if (setter?.type !== 'Identifier') return;
        settersToState.set(setter.name, {
          stateName: state.name,
          stateLine: loc.start.line,
          stateCol: loc.start.column + 1,
        });
      },
      // Grow through element-iterating array methods: `(response.assets ?? []).map(
      // image => image.uri)` — a multi-select picker result consumed with `.map`/
      // `.filter`/… The callback's first param IS a picked asset, so record it as a
      // picker root (its `.uri`/`.base64`/… reads are then anchored). The receiver is
      // rooted through the `?? []`/`|| []` fallback and parentheses.
      CallExpression(p) {
        const callee = p.node.callee;
        if (callee.type !== 'MemberExpression' || callee.computed || callee.property.type !== 'Identifier')
          return;
        if (!PICKER_ARRAY_METHODS.has(callee.property.name)) return;
        const root = pickerReceiverRoot(callee.object);
        if (root === undefined || !pickerResultVars.has(root)) return;
        const cb = p.node.arguments[0];
        if (cb && (cb.type === 'ArrowFunctionExpression' || cb.type === 'FunctionExpression')) {
          const p0 = cb.params?.[0];
          if (p0?.type === 'Identifier') pickerResultVars.add(p0.name);
        }
      },
    });

    // Resolve a JSX handler value to its function: an inline arrow/func, or a
    // NAMED handler reference (`onChange={handleChange}` / `onChange={this.h}`) →
    // its definition (Achado #2 of the corpus audit — the dominant extracted shape).
    const resolveHandler = (expr: any): any => {
      if (isHandlerFn(expr)) return expr;
      if (expr?.type === 'Identifier') return namedHandlers.get(expr.name);
      if (expr?.type === 'MemberExpression' && !expr.computed && expr.property?.type === 'Identifier')
        return namedHandlers.get(expr.property.name);
      return undefined;
    };

    const pushStateSource = (setterName: string, via: string, taxonomy: string) => {
      const st = settersToState.get(setterName);
      if (!st) return false;
      hits.push({
        label: `${via} → state '${st.stateName}'`,
        taxonomy,
        file,
        line: st.stateLine,
        col: st.stateCol,
        name: st.stateName,
      });
      return true;
    };

    // Taint a handler's first parameter — an Identifier (`(t) => …`) or the
    // bindings of a destructured object (`({ url }) => …`, `({ nativeEvent }) => …`).
    // A bare handler param (`onChangeText={text => sink(text)}`) gives Jelly NO
    // flow var for the param or its reads — the arrow is never called, so its
    // parameter binding is never materialized. A direct `sink(param)` use is then
    // untraceable from the param. Anchor an extra source on the RESULT var of every
    // call that takes the param DIRECTLY as an argument: if that call IS the
    // vulnerable sink, source == sink → reaches; if it's a transparent wrapper, the
    // result flows onward to the real sink. Over-approximation-safe — only ADDS a
    // source (never hides a path), like the string-method / builtin bridges.
    const pushDirectArgCalls = (body: any, paramName: string, taxonomy: string, label: string) => {
      const seen = new Set<string>();
      walkNodes(body, (n: any) => {
        if (n.type !== 'CallExpression' && n.type !== 'OptionalCallExpression') return;
        if (!n.loc || !Array.isArray(n.arguments)) return;
        if (!n.arguments.some((a: any) => a?.type === 'Identifier' && a.name === paramName)) return;
        const key = `${n.loc.start.line}:${n.loc.start.column}`;
        if (seen.has(key)) return;
        seen.add(key);
        hits.push({
          label: `${label} arg '${paramName}' → call`,
          taxonomy,
          file,
          line: n.loc.start.line,
          col: n.loc.start.column + 1,
          anchor: 'call',
        });
      });
    };

    // Anchor the RESULT var of every method call on a binding (`formData.get('x')`,
    // `request.json()`): a property read on a var with no tokens creates no flow
    // edge, so the binding itself may be absent from the graph while the call result
    // is present and flows onward.
    const pushMemberCallsOn = (body: any, name: string, taxonomy: string, label: string) => {
      const seen = new Set<string>();
      walkNodes(body, (n: any) => {
        if (n.type !== 'CallExpression' && n.type !== 'OptionalCallExpression') return;
        const callee = n.callee;
        if (!n.loc || (callee?.type !== 'MemberExpression' && callee?.type !== 'OptionalMemberExpression')) return;
        if (callee.object?.type !== 'Identifier' || callee.object.name !== name) return;
        const key = `${n.loc.start.line}:${n.loc.start.column}`;
        if (seen.has(key)) return;
        seen.add(key);
        const member = !callee.computed && callee.property?.type === 'Identifier' ? callee.property.name : '[…]';
        hits.push({
          label: `${label}.${member}()`,
          taxonomy,
          file,
          line: n.loc.start.line,
          col: n.loc.start.column + 1,
          anchor: 'call',
        });
      });
    };

    const pushHandlerParam = (fn: any, taxonomy: string, label: string) => {
      const param = fn.params?.[0];
      if (!param) return;
      if (param.type === 'Identifier' && param.loc) {
        hits.push({
          label: `${label} param '${param.name}'`,
          taxonomy,
          file,
          line: param.loc.start.line,
          col: param.loc.start.column + 1,
          name: param.name,
        });
        if (fn.body) pushDirectArgCalls(fn.body, param.name, taxonomy, label);
      } else if (param.type === 'ObjectPattern') {
        for (const prop of param.properties) {
          if (prop.type === 'ObjectProperty' && prop.value?.type === 'Identifier' && prop.value.loc) {
            hits.push({
              label: `${label} { ${prop.value.name} }`,
              taxonomy,
              file,
              line: prop.value.loc.start.line,
              col: prop.value.loc.start.column + 1,
              name: prop.value.name,
            });
          }
        }
      }
    };

    // Taint a PROPERTY of a handler's first parameter — the web variant of
    // `pushHandlerParam`. RN's `onChangeText(text)` gives the string directly; the
    // browser gives an EVENT whose payload is `e.target.value` / `e.data`, so we
    // scan the callback body for those member reads and anchor a source on each
    // (resolved by location, like `route.params`). Destructured params are a v1 gap.
    const pushHandlerParamProperty = (
      fn: any,
      taxonomy: string,
      label: string,
      paths: string[][],
    ) => {
      const param = fn.params?.[0];
      if (!param) return;
      // Probe list: for each we scan the body for `<base>.<tail…>` reads. A
      // DESTRUCTURED param shifts the base into the destructured binding.
      const probes: { base: string; tail: string[] }[] = [];
      const pushBindingHit = (id: any, extra: string) => {
        if (id?.type !== 'Identifier' || !id.loc) return;
        hits.push({
          label: `${label} (${extra})`,
          taxonomy,
          file,
          line: id.loc.start.line,
          col: id.loc.start.column + 1,
          name: id.name,
        });
      };
      if (param.type === 'Identifier') {
        for (const chain of paths) probes.push({ base: param.name, tail: chain });
      } else if (param.type === 'ObjectPattern') {
        // `({ target }) => target.value` / `({ currentTarget }) => currentTarget.value`
        // and the nested `({ target: { value } }) => value` (the binding IS the value).
        const heads = new Set(paths.map((c) => c[0]).filter((h): h is string => !!h));
        for (const prop of param.properties) {
          if (prop.type !== 'ObjectProperty' || prop.key?.type !== 'Identifier') continue;
          if (!heads.has(prop.key.name)) continue;
          const tail = (paths.find((c) => c[0] === prop.key.name) ?? []).slice(1);
          if (prop.value?.type === 'Identifier') {
            // `({ url }) => …url…`: the destructured binding IS the payload (tail
            // empty), so anchor it directly; otherwise scan the body for its `.tail`.
            if (tail.length === 0) pushBindingHit(prop.value, prop.key.name);
            else probes.push({ base: prop.value.name, tail });
          }
          else if (prop.value?.type === 'ObjectPattern') {
            // one more level: `{ value }` / `{ value: v }`
            for (const inner of prop.value.properties) {
              if (
                inner.type === 'ObjectProperty' &&
                inner.key?.type === 'Identifier' &&
                tail[0] === inner.key.name &&
                inner.value?.type === 'Identifier'
              )
                pushBindingHit(inner.value, `${prop.key.name}.${inner.key.name} destructured`);
            }
          }
        }
      } else return;
      const seen = new Set<string>();
      const anchor = (n: any, base: string, tail: string[]) => {
        if (!n.loc) return;
        const key = `${n.loc.start.line}:${n.loc.start.column}`;
        if (seen.has(key)) return;
        seen.add(key);
        hits.push({
          label: `${label} (${base}.${tail.join('.')})`,
          taxonomy,
          file,
          line: n.loc.start.line,
          col: n.loc.start.column + 1,
        });
      };
      walkNodes(fn.body, (n: any) => {
        for (const { base, tail } of probes) {
          if (tail.length === 0) continue;
          // The chain itself: `event.target.files` / `event.target.value`.
          if (n.type === 'MemberExpression' && matchesChain(n, base, tail)) {
            anchor(n, base, tail);
            return;
          }
          // A FileList is ALWAYS indexed before use — `event.target.files[0]` or
          // `event.target.files.item(0)`. The taint source is the FILE, not the
          // list: seeding the list does not propagate through the element read
          // (a literal index, which Jelly resolves to a named property with no
          // edge back to the list var). Anchor on the element so the File that a
          // reader (`file.arrayBuffer()`) consumes is the tainted var.
          if (
            n.type === 'MemberExpression' &&
            n.computed &&
            matchesChain(n.object, base, tail)
          ) {
            anchor(n, base, [...tail, '[]']);
            return;
          }
          if (
            n.type === 'CallExpression' &&
            n.callee?.type === 'MemberExpression' &&
            !n.callee.computed &&
            n.callee.property?.type === 'Identifier' &&
            n.callee.property.name === 'item' &&
            matchesChain(n.callee.object, base, tail)
          ) {
            anchor(n, base, [...tail, 'item()']);
            return;
          }
        }
      });
    };

    // Taint a server handler's request/params bindings — a route export
    // (`loader({ request, params })`) OR a `'use server'` function/action
    // (`async function submit(formData) {}`). Scoped to route-export names or the
    // `'use server'` directive so a generic `params`/`formData` var elsewhere is
    // not a false source. Handles destructured (`{ request, params }`) and
    // positional (`formData`/`request`) params.
    const hasUseServer = hasUseServerDirective;
    const pushRouteParams = (name: string | undefined, fn: any) => {
      const isServerAction = hasUseServer(fn) || fileUseServer;
      const isServerFn = (name !== undefined && ROUTE_EXPORTS.has(name)) || isServerAction;
      if (!isServerFn) return;
      const who = name ?? 'server action';
      for (const param of fn?.params ?? []) {
        // A `'use server'` action's params ALL cross the client→server boundary
        // (React's contract), so anchor every positional param directly — the value
        // itself is user input and may flow straight to a sink (`act(raw){ load(raw) }`).
        // A plain route export only exposes its conventional request/formData param.
        const identSource =
          param?.type === 'Identifier' &&
          param.loc &&
          (isServerAction || SERVER_PARAM_IDENTS.has(param.name));
        if (identSource) {
          hits.push({
            label: `${who}() ${param.name}`,
            taxonomy: 'web-server:request',
            file,
            line: param.loc.start.line,
            col: param.loc.start.column + 1,
            name: param.name,
          });
          // The framework calls this function, not the app, so Jelly materializes a
          // var for the param ONLY when a use creates a flow edge (`f(formData)`);
          // a param whose uses are all reads (`formData.get('x')`) has none and the
          // source above stays unresolved. Anchor the uses themselves: the result of
          // every accessor/method call on the param and of every call taking it as
          // a direct argument (same reasoning as `pushDirectArgCalls`). Additive and
          // runtime-scoped (server), so a stray anchor cannot reach a client sink.
          if (fn.body) {
            pushDirectArgCalls(fn.body, param.name, 'web-server:request', `${who}()`);
            pushMemberCallsOn(fn.body, param.name, 'web-server:request', `${who}() ${param.name}`);
          }
        } else if (param?.type === 'ObjectPattern') {
          for (const prop of param.properties) {
            if (
              prop.type === 'ObjectProperty' &&
              prop.key?.type === 'Identifier' &&
              ROUTE_PARAM_BINDINGS.has(prop.key.name) &&
              prop.value?.type === 'Identifier' &&
              prop.value.loc
            )
              hits.push({
                label: `${who}() ${prop.key.name}`,
                taxonomy: 'web-server:request',
                file,
                line: prop.value.loc.start.line,
                col: prop.value.loc.start.column + 1,
                name: prop.value.name,
              });
          }
        }
      }
    };

    // A1/A2: taint NAMED bindings that hold request-derived data. Jelly does NOT
    // propagate object property reads (`req.query.tpl`), so anchoring `req.query`
    // never reaches a sink — but a binding `const t = req.query.tpl` DOES flow to
    // it. Resolve the request bases (conventional names + a route/`'use server'`
    // handler's FIRST positional param, whatever its name — A2) and, via a small
    // def-use fixpoint, anchor every binding derived from them through
    // member/optional/computed reads, destructuring, aliasing and body producers.
    // Additive & over-approximation-safe: `web-server:request` is runtime-scoped,
    // so a stray match can't reach a client sink.
    const collectRequestDerivedSources = () => {
      const rawBases = new Set<string>(CONVENTIONAL_REQUEST_BASES);
      // Taxonomy per base: an HTTP request is SERVER input, a router object is
      // CLIENT input. Derived bindings inherit their root's taxonomy — this is what
      // keeps the runtime scoping (taint/runtime.ts) correct, since a `router.query`
      // read in a client component must pair with a CLIENT sink, not a server one.
      const taxOf = new Map<string, string>();
      const fieldsFor = (base: string): Set<string> => {
        const t = taxOf.get(base);
        if (t === 'web-client:url') return ROUTER_FIELDS;
        if (t === 'web-client:form') return ANY_FIELD; // form fields are arbitrary
        return REQUEST_FIELDS;
      };
      // react-hook-form submit handlers: inline fns to process now, named fn refs
      // to resolve after we've indexed all named functions.
      const formHandlerFns: any[] = [];
      const formHandlerNames = new Set<string>();
      const namedFns = new Map<string, any>();
      const addPositional = (name: string | undefined, fn: any) => {
        const isServerAction = hasUseServer(fn) || fileUseServer;
        const isHandler = (name !== undefined && ROUTE_EXPORTS.has(name)) || isServerAction;
        if (!isHandler) return;
        // A route export exposes only its first param (the request object). A
        // `'use server'` action's params are ALL client-controlled — including the
        // `formData` in the `(prevState, formData)` shape `useActionState` passes —
        // so seed every positional identifier as a base.
        const params = fn?.params ?? [];
        for (const p of isServerAction ? params : params.slice(0, 1))
          if (p?.type === 'Identifier') rawBases.add(p.name);
      };
      const declarators: any[] = [];
      // G4: array-transform callbacks. An element-consuming method's callback param
      // carries the receiver array's taint (`arr.map(el => sink(el))`); a reduce
      // callback's element is its SECOND param. `ARRAY_TRANSFORM` results (map/filter/
      // reduce/join/…) stay tainted when the receiver is (`parts.reduce((a,p)=>a+p)`).
      const arrayCbSites: { recv: any; elem: any; cb: any }[] = [];
      // H2/H5: `for (const x of ITER)` / `for await (const x of req)` — the loop
      // variable is an element of the iterable; if ITER is tainted (or the request
      // stream), x carries its taint.
      const forOfSites: { id: any; iter: any; body: any }[] = [];
      // H7: `str.replace(re, (m, ...groups) => …)` — the callback's match/group
      // params inherit the receiver string's taint.
      const replaceCbSites: { recv: any; cb: any }[] = [];
      // H6: local generator function names (`function* gen(){…}`). A `for-of` over
      // `gen(arg)` yields elements derived from `arg`, so the consumer's loop var
      // carries the arg's taint (generator passthrough).
      const generatorFns = new Set<string>();
      const ARRAY_ELEM_CB = new Set(['map', 'filter', 'forEach', 'flatMap', 'find', 'findLast', 'some', 'every']);
      const ARRAY_REDUCE = new Set(['reduce', 'reduceRight']);
      const ARRAY_TRANSFORM = new Set([
        'map', 'filter', 'flatMap', 'flat', 'slice', 'concat', 'reduce', 'reduceRight', 'join', 'reverse', 'sort', 'fill',
      ]);
      const addFnFirstParam = (fn: any) => {
        const p0 = fn?.params?.[0];
        if (p0?.type === 'Identifier') rawBases.add(p0.name);
      };
      const isFn = (n: any) =>
        n?.type === 'ArrowFunctionExpression' || n?.type === 'FunctionExpression';
      // A form-submit callback (inline fn or named ref) → its first param is the
      // form values (registered as a form base after the traverse).
      const addFormSubmitCb = (cb: any) => {
        if (isFn(cb)) formHandlerFns.push(cb);
        else if (cb?.type === 'Identifier') formHandlerNames.add(cb.name);
      };
      // Pull `onSubmit` out of a config object (`useFormik({ onSubmit })`) or
      // element props (`jsx(Formik, { onSubmit })`).
      const addOnSubmitProp = (obj: any) => {
        if (obj?.type !== 'ObjectExpression') return;
        for (const prop of obj.properties)
          if (
            prop.type === 'ObjectProperty' &&
            ((prop.key?.type === 'Identifier' && prop.key.name === 'onSubmit') ||
              (prop.key?.type === 'StringLiteral' && prop.key.value === 'onSubmit'))
          )
            addFormSubmitCb(prop.value);
      };
      const jsxElementName = (call: any): string | undefined => {
        const el = call?.arguments?.[0];
        return el?.type === 'Identifier' ? el.name : undefined;
      };
      traverse(ast, {
        FunctionDeclaration(p) {
          addPositional(p.node.id?.name, p.node);
          if (p.node.id?.name) namedFns.set(p.node.id.name, p.node);
          if (p.node.generator && p.node.id?.name) generatorFns.add(p.node.id.name); // H6
        },
        VariableDeclarator(p) {
          const init = p.node.init;
          if (isFn(init)) {
            addPositional(p.node.id.type === 'Identifier' ? p.node.id.name : undefined, init);
            if (p.node.id.type === 'Identifier') namedFns.set(p.node.id.name, init);
            if (init.generator && p.node.id.type === 'Identifier') generatorFns.add(p.node.id.name); // H6
          }
          // `const router = useRouter()` — a CLIENT-side raw base (see ROUTER_HOOKS).
          // `calleeName` also sees the compiled `(0, _router.useRouter)()` form.
          if (
            init?.type === 'CallExpression' &&
            ROUTER_HOOKS.has(calleeName(init.callee) ?? '') &&
            p.node.id.type === 'Identifier'
          ) {
            rawBases.add(p.node.id.name);
            taxOf.set(p.node.id.name, 'web-client:url');
          }
          declarators.push(p.node);
        },
        ExportDefaultDeclaration(p) {
          const d: any = p.node.declaration;
          if (fileIsServer && (d?.type === 'FunctionDeclaration' || isFn(d))) addFnFirstParam(d);
        },
        // A3: Express/Connect/Fastify/Koa-router handler callbacks — the first
        // param of `<x>.get/post/use/route/…(path?, (req,res)=>…)` is the request,
        // whatever it's named. hapi's object form `.route({ handler: (request,h)=>… })`
        // is covered too. Additive & runtime-scoped (over-approximation-safe).
        CallExpression(p) {
          const callee = p.node.callee;
          const cn = calleeName(callee);
          // react-hook-form `handleSubmit(cb)` — cb's first arg is the form data.
          // `calleeName` also matches the compiled `_useForm.handleSubmit`.
          if (cn && FORM_SUBMIT_HANDLERS.has(cn)) addFormSubmitCb(p.node.arguments[0]);
          // Formik/TanStack `useFormik({ onSubmit })` — the config's onSubmit.
          if (cn && FORM_CONFIG_HOOKS.has(cn)) addOnSubmitProp(p.node.arguments[0]);
          // Compiled `jsx(Formik, { onSubmit })` — a form element's props.
          if (cn && JSX_FACTORIES.has(cn) && FORM_ELEMENTS.has(jsxElementName(p.node) ?? ''))
            addOnSubmitProp(p.node.arguments[1]);
          // G4: record `<arr>.map|filter|reduce|…(cb)` so the fixpoint can taint the
          // callback's ELEMENT param when the receiver array is tainted.
          if (
            callee.type === 'MemberExpression' &&
            !callee.computed &&
            callee.property.type === 'Identifier'
          ) {
            const meth = callee.property.name;
            const cb = p.node.arguments[0];
            const elemIdx = ARRAY_REDUCE.has(meth) ? 1 : ARRAY_ELEM_CB.has(meth) ? 0 : -1;
            if (elemIdx >= 0 && isFn(cb)) {
              const elem = cb.params?.[elemIdx];
              if (elem?.type === 'Identifier') arrayCbSites.push({ recv: callee.object, elem, cb });
            }
            // H7: `str.replace/replaceAll(re, cb)` — the cb's match param is derived
            // from the receiver string. NOTE the callback is the SECOND argument.
            if ((meth === 'replace' || meth === 'replaceAll') && isFn(p.node.arguments[1]))
              replaceCbSites.push({ recv: callee.object, cb: p.node.arguments[1] });
          }
          if (
            callee.type !== 'MemberExpression' ||
            callee.computed ||
            callee.property.type !== 'Identifier' ||
            !HANDLER_METHODS.has(callee.property.name)
          )
            return;
          for (const arg of p.node.arguments) {
            if (isFn(arg)) addFnFirstParam(arg);
            else if (arg.type === 'ObjectExpression') addHapiHandler(arg);
            else if (arg.type === 'ArrayExpression')
              for (const el of arg.elements) if (el?.type === 'ObjectExpression') addHapiHandler(el);
          }
        },
        // H2/H5: record `for (const x of ITER)` / `for await (const x of ITER)`.
        ForOfStatement(p) {
          const left: any = p.node.left;
          const id =
            left?.type === 'VariableDeclaration'
              ? left.declarations?.[0]?.id
              : left?.type === 'Identifier'
                ? left
                : undefined;
          if (id) forOfSites.push({ id, iter: p.node.right, body: p.node.body });
        },
        // Source-level `<Formik onSubmit={cb}>` — the callback's first param is
        // the form values (the compiled `jsx(Formik, …)` form is handled above).
        JSXAttribute(p) {
          const attr = p.node.name?.type === 'JSXIdentifier' ? p.node.name.name : undefined;
          if (attr !== 'onSubmit') return;
          const open: any = p.parent;
          const elName = open?.name?.type === 'JSXIdentifier' ? open.name.name : undefined;
          if (!elName || !FORM_ELEMENTS.has(elName)) return;
          const val = p.node.value;
          if (val?.type === 'JSXExpressionContainer') addFormSubmitCb(val.expression);
        },
      });
      function addHapiHandler(obj: any) {
        for (const prop of obj.properties)
          if (
            prop.type === 'ObjectProperty' &&
            prop.key?.type === 'Identifier' &&
            prop.key.name === 'handler' &&
            isFn(prop.value)
          )
            addFnFirstParam(prop.value);
      }

      // Resolve react-hook-form NAMED submit handlers to their functions, then
      // register each handler's first param: an Identifier is a form base (its
      // `data.<field>` reads get anchored below); an ObjectPattern is destructured
      // form data (bound directly, once `bind` exists).
      for (const name of formHandlerNames) {
        const fn = namedFns.get(name);
        if (fn) formHandlerFns.push(fn);
      }
      const formObjectParams: any[] = [];
      for (const fn of formHandlerFns) {
        const p0 = fn?.params?.[0];
        if (p0?.type === 'Identifier') {
          rawBases.add(p0.name);
          taxOf.set(p0.name, 'web-client:form');
        } else if (p0?.type === 'ObjectPattern') {
          formObjectParams.push(p0);
        }
      }

      // tainted: identifier name → is it a DERIVED binding (anchor it)? Raw request
      // bases seed the set as `false` (not anchored — the request object itself
      // never reaches a sink through a property read).
      const tainted = new Map<string, boolean>();
      for (const b of rawBases) {
        tainted.set(b, false);
        if (!taxOf.has(b)) taxOf.set(b, 'web-server:request');
      }
      const isRaw = (name: string) => tainted.get(name) === false;

      const anchored = new Set<string>();
      const anchor = (id: any, tax: string) => {
        if (id?.type !== 'Identifier' || !id.loc) return;
        const key = `${id.name}:${id.loc.start.line}:${id.loc.start.column}`;
        if (anchored.has(key)) return;
        anchored.add(key);
        const origin =
          tax === 'web-client:url' ? 'router' : tax === 'web-client:form' ? 'form' : 'request';
        hits.push({
          label: `${origin}-derived '${id.name}'`,
          taxonomy: tax,
          file,
          line: id.loc.start.line,
          col: id.loc.start.column + 1,
          name: id.name,
        });
      };

      const unwrap = (n: any): any => {
        // AwaitExpression's child is `.argument`; the TS/paren wrappers use `.expression`.
        while (n) {
          if (n.type === 'AwaitExpression') n = n.argument;
          else if (
            n.type === 'ParenthesizedExpression' ||
            n.type === 'TSAsExpression' ||
            n.type === 'TSNonNullExpression' ||
            n.type === 'TSSatisfiesExpression'
          )
            n = n.expression;
          else break;
        }
        return n;
      };
      // A member/optional/computed chain → { root, firstProp } (closest to root).
      const chainInfo = (n: any): { root: string; firstProp?: string } | undefined => {
        const props: string[] = [];
        let cur = n;
        while (cur && (cur.type === 'MemberExpression' || cur.type === 'OptionalMemberExpression')) {
          if (!cur.computed && cur.property?.type === 'Identifier') props.unshift(cur.property.name);
          else if (cur.computed && cur.property?.type === 'StringLiteral') props.unshift(cur.property.value);
          else return undefined; // dynamic key — can't statically confirm a request field
          cur = cur.object;
        }
        return cur?.type === 'Identifier' ? { root: cur.name, firstProp: props[0] } : undefined;
      };
      const isBodyProducer = (n: any): boolean =>
        n?.type === 'CallExpression' &&
        n.callee?.type === 'MemberExpression' &&
        !n.callee.computed &&
        n.callee.property?.type === 'Identifier' &&
        WEB_SERVER_BODY_METHODS.has(n.callee.property.name) &&
        n.callee.object?.type === 'Identifier' &&
        rawBases.has(n.callee.object.name);
      // `formData.get('x')` / `.getAll('x')` on a server-action FormData base — the
      // RESULT is the user's field value. Scoped to a rawBase receiver, so `Map.get`
      // / `URLSearchParams.get` on an unrelated variable never matches.
      const isFormAccessorProducer = (n: any): boolean =>
        n?.type === 'CallExpression' &&
        n.callee?.type === 'MemberExpression' &&
        !n.callee.computed &&
        n.callee.property?.type === 'Identifier' &&
        FORM_DATA_ACCESSORS.has(n.callee.property.name) &&
        n.callee.object?.type === 'Identifier' &&
        rawBases.has(n.callee.object.name);
      // Peel taint-transparent coercion wrappers: `String(formData.get('x'))`,
      // `Number(req.query.n)`. One arg, a global coercion callee — the value inside
      // carries whatever taint it had.
      const peelCoercion = (n: any): any => {
        let cur = n;
        while (
          cur?.type === 'CallExpression' &&
          cur.callee?.type === 'Identifier' &&
          COERCION_FNS.has(cur.callee.name) &&
          cur.arguments?.length === 1
        )
          cur = unwrap(cur.arguments[0]);
        return cur;
      };

      // Is `initRaw` request/router-derived under the current `tainted`? 'object' = a
      // plain alias of the base object; 'value' = a sub-value that should be anchored.
      // `root` carries the base's name so the binding inherits its taxonomy.
      const deriveKind = (initRaw: any): { kind: 'value' | 'object'; root?: string } | undefined => {
        const init = peelCoercion(unwrap(initRaw));
        if (!init) return undefined;
        // `formData.get('x') || ''` / `?? ''`: a default fallback is taint-transparent
        // — the binding holds the user's value whenever one was sent. The Server
        // Action corpus case (`String(formData.get('message') || '')`) derived
        // nothing because the coercion peel stopped at the LogicalExpression (T5).
        if (init.type === 'LogicalExpression' && (init.operator === '||' || init.operator === '??'))
          return deriveKind(init.left) ?? deriveKind(init.right);
        if (init.type === 'Identifier')
          return tainted.has(init.name) ? { kind: 'object', root: init.name } : undefined;
        const ch = chainInfo(init);
        if (ch && tainted.has(ch.root)) {
          if (isRaw(ch.root))
            return ch.firstProp &&
              (fieldsFor(ch.root).has(ch.firstProp) || assignedReqProps.has(ch.firstProp))
              ? { kind: 'value', root: ch.root }
              : undefined;
          return { kind: 'value', root: ch.root }; // a read off a derived binding stays user input
        }
        if (isBodyProducer(init) || isFormAccessorProducer(init)) {
          const base = init.callee.object.name as string;
          return { kind: 'value', root: base };
        }
        // G4: `<taintedArray>.reduce/.map/.join/…(…)` — the RESULT stays user input.
        if (
          init.type === 'CallExpression' &&
          init.callee?.type === 'MemberExpression' &&
          !init.callee.computed &&
          init.callee.property?.type === 'Identifier' &&
          ARRAY_TRANSFORM.has(init.callee.property.name)
        ) {
          const root = pickerReceiverRoot(init.callee.object);
          if (root && tainted.has(root)) return { kind: 'value', root };
        }
        // H3: `Array.from(x)` / `Array.of(x)` / `Object.values(x)` — a transparent
        // wrapper: the result carries the argument's taint. Recurse on the argument.
        if (
          init.type === 'CallExpression' &&
          init.callee?.type === 'MemberExpression' &&
          !init.callee.computed &&
          init.callee.object?.type === 'Identifier' &&
          ((init.callee.object.name === 'Array' &&
            (init.callee.property?.name === 'from' || init.callee.property?.name === 'of')) ||
            (init.callee.object.name === 'Object' &&
              (init.callee.property?.name === 'values' || init.callee.property?.name === 'entries'))) &&
          init.arguments?.[0]
        ) {
          const inner = deriveKind(init.arguments[0]);
          if (inner) return { kind: 'value', root: inner.root };
        }
        return undefined;
      };

      // Bind LHS names as derived, inheriting `tax` from the base they derive from.
      // `fromRaw` = init was the plain base object, so only its known input fields
      // (not `req.socket` / `router.isReady` etc.) are user input.
      const bind = (id: any, fromRaw: boolean, tax: string, fields: Set<string>) => {
        const mark = (name: string, node: any) => {
          tainted.set(name, true);
          taxOf.set(name, tax);
          anchor(node, tax);
        };
        if (id?.type === 'Identifier') {
          mark(id.name, id);
        } else if (id?.type === 'ObjectPattern') {
          for (const prop of id.properties) {
            if (prop.type === 'ObjectProperty' && prop.key?.type === 'Identifier') {
              if (fromRaw && !fields.has(prop.key.name)) continue;
              const v = prop.value?.type === 'AssignmentPattern' ? prop.value.left : prop.value;
              if (v?.type === 'Identifier') mark(v.name, v);
              // H4: nested destructuring (`{ target: { url } }`) — recurse. Inner
              // fields are arbitrary user data, so drop the raw-field restriction.
              else if (v?.type === 'ObjectPattern' || v?.type === 'ArrayPattern') bind(v, false, tax, fields);
            } else if (prop.type === 'RestElement' && prop.argument?.type === 'Identifier') {
              mark(prop.argument.name, prop.argument);
            }
          }
        } else if (id?.type === 'ArrayPattern') {
          for (const el of id.elements) {
            const e = el?.type === 'AssignmentPattern' ? el.left : el;
            if (e?.type === 'Identifier') mark(e.name, e);
            else if (e?.type === 'ObjectPattern' || e?.type === 'ArrayPattern') bind(e, false, tax, fields);
            else if (e?.type === 'RestElement' && e.argument?.type === 'Identifier') mark(e.argument.name, e.argument);
          }
        }
      };

      // react-hook-form inline handler destructuring the form data
      // (`handleSubmit(({ name }) => …)`) — bind those names as form input.
      for (const p0 of formObjectParams) bind(p0, true, 'web-client:form', ANY_FIELD);

      // A destructured router hook: `const { query } = useRouter()` — the base object
      // is never bound, so the fields come straight off the call.
      const routerHookCall = (n: any): boolean => {
        const init = unwrap(n);
        return (
          init?.type === 'CallExpression' && ROUTER_HOOKS.has(calleeName(init.callee) ?? '')
        );
      };

      // Fixpoint over declarators (order-independent; small files, capped).
      for (let guard = 0; guard < 16; guard++) {
        const sizeBefore = tainted.size;
        const anchoredBefore = anchored.size;
        for (const d of declarators) {
          if (routerHookCall(d.init)) {
            // `const router = useRouter()` was already seeded as a raw base; only the
            // destructured form binds values here.
            if (d.id.type !== 'Identifier') bind(d.id, true, 'web-client:url', ROUTER_FIELDS);
            continue;
          }
          const derived = deriveKind(d.init);
          if (!derived) continue;
          const init = unwrap(d.init);
          const tax = (derived.root && taxOf.get(derived.root)) || 'web-server:request';
          // A whole-object alias (`const r2 = req`) becomes another raw base so reads
          // off it still require a known input field.
          if (derived.kind === 'object' && init.type === 'Identifier' && d.id.type === 'Identifier') {
            if (!tainted.has(d.id.name)) {
              rawBases.add(d.id.name);
              tainted.set(d.id.name, false);
              taxOf.set(d.id.name, tax);
            }
            continue;
          }
          const fromRaw = init.type === 'Identifier' && isRaw(init.name);
          bind(d.id, fromRaw, tax, derived.root ? fieldsFor(derived.root) : REQUEST_FIELDS);
        }
        // G4: taint an array-transform callback's ELEMENT param when the receiver
        // array is a tainted binding (`arr.map(el => sink(el))`, `parts.reduce((a,p)=>…)`).
        for (const site of arrayCbSites) {
          const root = pickerReceiverRoot(site.recv);
          if (root && tainted.get(root) && !tainted.get(site.elem.name)) {
            const tax = taxOf.get(root) || 'web-server:request';
            tainted.set(site.elem.name, true);
            taxOf.set(site.elem.name, tax);
            anchor(site.elem, tax);
            // The element is a callback param (an uncalled arrow gives it no flow var),
            // so — like an RN bare handler value — also anchor on any call that takes it
            // directly (`_.template(el)`), so source == sink → reaches.
            if (site.cb?.body) pushDirectArgCalls(site.cb.body, site.elem.name, tax, 'array element');
          }
        }
        // H2/H5: a for-of / for-await loop variable is an ELEMENT of the iterable.
        for (const site of forOfSites) {
          const iter = site.iter;
          const iterRoot = iter?.type === 'Identifier' ? iter.name : undefined;
          let tax: string | undefined;
          if (iterRoot && rawBases.has(iterRoot) && isRaw(iterRoot)) {
            tax = taxOf.get(iterRoot) || 'web-server:request'; // `for await (c of req)` — the request stream
          } else {
            const d = deriveKind(iter);
            if (d) tax = (d.root && taxOf.get(d.root)) || 'web-server:request';
          }
          // H6: `for (const x of gen(arg))` where `gen` is a local generator — it
          // yields elements derived from `arg`, so `x` carries the arg's taint.
          if (
            !tax &&
            iter?.type === 'CallExpression' &&
            iter.callee?.type === 'Identifier' &&
            generatorFns.has(iter.callee.name)
          ) {
            for (const a of iter.arguments ?? []) {
              const d = deriveKind(a);
              if (d) {
                tax = (d.root && taxOf.get(d.root)) || 'web-server:request';
                break;
              }
            }
          }
          if (!tax) continue;
          if (site.id.type === 'Identifier') {
            if (!tainted.get(site.id.name)) {
              tainted.set(site.id.name, true);
              taxOf.set(site.id.name, tax);
              anchor(site.id, tax);
              if (site.body) pushDirectArgCalls(site.body, site.id.name, tax, 'loop element');
            }
          } else {
            bind(site.id, false, tax, REQUEST_FIELDS); // destructured loop var
          }
        }
        // H7: `str.replace(re, (m) => …)` — the match param inherits the receiver's taint.
        for (const site of replaceCbSites) {
          const rootName = pickerReceiverRoot(site.recv);
          const tainted0 = rootName ? tainted.get(rootName) : false;
          const d = tainted0 ? undefined : deriveKind(site.recv);
          if (!tainted0 && !d) continue;
          const tax = (rootName && taxOf.get(rootName)) || (d?.root && taxOf.get(d.root)) || 'web-server:request';
          const m0 = site.cb.params?.[0];
          if (m0?.type === 'Identifier' && !tainted.get(m0.name)) {
            tainted.set(m0.name, true);
            taxOf.set(m0.name, tax);
            anchor(m0, tax);
            if (site.cb.body) pushDirectArgCalls(site.cb.body, m0.name, tax, 'replace match');
          }
        }
        if (tainted.size === sizeBefore && anchored.size === anchoredBefore) break;
      }
    };
    // G1: custom properties ASSIGNED onto a request object from request-derived
    // data (`req.command = req.body` in a middleware). Express threads the same
    // request through the chain, so a later `req.command` read — often in another
    // handler — is user input. Two guards keep a client helper's argument that
    // happens to be called `request` out: the base must be a SERVER HANDLER's
    // request parameter (`collectServerHandlerFns`), and the right-hand side must
    // read some OTHER request field — `request.fromDate = request.fromDate
    // .replace(…)` neither adds nor confirms taint. Collected before the
    // request-derived fixpoint (which treats `req.<assignedProp>` as a known
    // field) and the Pass-2 read anchoring.
    const assignedReqProps = new Set<string>();
    const serverHandlerFns = web ? collectServerHandlerFns(ast, fileIsServer, fileUseServer) : new Set<any>();
    if (web) {
      traverse(ast, {
        AssignmentExpression(p) {
          const lhs: any = p.node.left;
          if (
            lhs?.type !== 'MemberExpression' ||
            lhs.computed ||
            lhs.property?.type !== 'Identifier' ||
            lhs.object?.type !== 'Identifier' ||
            !CONVENTIONAL_REQUEST_BASES.has(lhs.object.name) ||
            REQUEST_FIELDS.has(lhs.property.name) || // a builtin field, not a custom prop
            !p.node.right
          )
            return;
          if (!isServerRequestBinding(p.scope.getBinding(lhs.object.name), serverHandlerFns)) return;
          if (!readsOtherRequestField(p.node.right, lhs.property.name)) return; // not `req.startTime = Date.now()`, not self
          assignedReqProps.add(lhs.property.name);
        },
      });
    }

    if (web) collectRequestDerivedSources();

    // Bindings assigned from a `returnedSinks` factory (`const nav = useNavigate()`):
    // var name → factory. Their calls `nav(arg)` become sinks (see the CallExpression
    // handler below). Platform-agnostic (a custom RN hook could match too).
    const factoryBindings = new Map<string, string>();

    // v3: within an RN source callback, anchor bindings DERIVED from the payload —
    // Jelly doesn't propagate property reads, so a deeper `const url = m.data.url`
    // (or `const d = JSON.parse(e.nativeEvent.data); const x = d.field`) needs its
    // own anchor. A small per-callback def-use fixpoint seeded from the param +
    // payload path(s). SAME-FUNCTION only — a payload passed to a dispatcher
    // (`handleEvent(JSON.parse(e.nativeEvent.data))`) is cross-function (a v4 gap).
    const isJsonParse = (n: any): boolean =>
      n?.type === 'CallExpression' &&
      n.callee?.type === 'MemberExpression' &&
      !n.callee.computed &&
      n.callee.object?.type === 'Identifier' &&
      n.callee.object.name === 'JSON' &&
      n.callee.property?.type === 'Identifier' &&
      n.callee.property.name === 'parse';
    const collectRnDerived = (fn: any, param: string, payloadPaths: string[][], taxonomy: string) => {
      if (!fn?.body || !param) return;
      const tainted = new Set<string>();
      // A member chain that STARTS with `param` then a full payload path (any extra
      // props/indices after are fine): `e.nativeEvent.data`, `m.data.url`, …
      const readsPayload = (n: any): boolean => {
        const props: string[] = [];
        let cur = n;
        while (cur && (cur.type === 'MemberExpression' || cur.type === 'OptionalMemberExpression')) {
          if (!cur.computed && cur.property?.type === 'Identifier') props.unshift(cur.property.name);
          else props.unshift('*'); // computed index — keep position
          cur = cur.object;
        }
        return (
          cur?.type === 'Identifier' &&
          cur.name === param &&
          payloadPaths.some((path) => path.length <= props.length && path.every((seg, i) => props[i] === seg))
        );
      };
      const isDerived = (initRaw: any): boolean => {
        let init = initRaw;
        while (init) {
          if (init.type === 'AwaitExpression') init = init.argument;
          else if (
            init.type === 'ParenthesizedExpression' ||
            init.type === 'TSAsExpression' ||
            init.type === 'TSNonNullExpression'
          )
            init = init.expression;
          else if (isJsonParse(init) && init.arguments[0]) init = init.arguments[0];
          else break;
        }
        if (!init) return false;
        if (init.type === 'Identifier') return tainted.has(init.name);
        if (init.type === 'MemberExpression' || init.type === 'OptionalMemberExpression') {
          const root = chainRootName(init);
          return (root !== undefined && tainted.has(root)) || readsPayload(init);
        }
        return false;
      };
      const bindNames = (id: any): any[] => {
        if (id?.type === 'Identifier') return [id];
        if (id?.type === 'ObjectPattern')
          return id.properties
            .filter((p: any) => p.type === 'ObjectProperty' && p.value?.type === 'Identifier')
            .map((p: any) => p.value);
        if (id?.type === 'ArrayPattern') return id.elements.filter((e: any) => e?.type === 'Identifier');
        return [];
      };
      const origin = taxonomy.split(':')[1];
      for (let pass = 0, changed = true; changed && pass < 6; pass++) {
        changed = false;
        walkNodes(fn.body, (n: any) => {
          if (n.type !== 'VariableDeclarator' || !isDerived(n.init)) return;
          for (const id of bindNames(n.id)) {
            if (tainted.has(id.name)) continue;
            tainted.add(id.name);
            changed = true;
            if (id.loc)
              hits.push({
                label: `${origin}-derived '${id.name}'`,
                taxonomy,
                file,
                line: id.loc.start.line,
                col: id.loc.start.column + 1,
                name: id.name,
              });
          }
        });
      }
    };

    // Pass 2: JSX input events, route params, and known producer calls.
    traverse(ast, {
      // Web meta-framework route exports: `export function loader({ params }) {}`
      // / `export const action = ({ request }) => {}`. Taints the request bindings.
      FunctionDeclaration(p) {
        if (web) pushRouteParams(p.node.id?.name, p.node);
      },
      VariableDeclarator(p) {
        // `const x = <factory>()` where factory ∈ returnedSinks: track x as a
        // factory-returned callable so its calls become sinks.
        if (opts.returnedSinkFactories?.size && p.node.id.type === 'Identifier') {
          // `const v = factory()` and `const v = await factory()` (compileAsync).
          const init = p.node.init?.type === 'AwaitExpression' ? p.node.init.argument : p.node.init;
          if (init?.type === 'CallExpression') {
            const fac = factoryNameOfCallee(init.callee);
            if (fac && opts.returnedSinkFactories.has(fac)) factoryBindings.set(p.node.id.name, fac);
          }
        }
        if (!web) return;
        const init = p.node.init;
        if (init && (init.type === 'ArrowFunctionExpression' || init.type === 'FunctionExpression'))
          pushRouteParams(p.node.id.type === 'Identifier' ? p.node.id.name : undefined, init);
      },

      // COMPILED JSX: `<X onChange={h}/>` becomes `jsx(X, { onChange: h })`, so the
      // handler is an object property, not a JSXAttribute. Any dependency analyzed
      // in scope (a micro-frontend shipping `dist/`) only presents this form — its
      // form inputs are invisible to the JSXAttribute visitor above.
      ObjectProperty(p) {
        if (!web) return;
        const key = p.node.key;
        const attr =
          key.type === 'Identifier' ? key.name : key.type === 'StringLiteral' ? key.value : undefined;
        const fn = resolveHandler(p.node.value); // inline OR a named handler ref
        if (!fn) return;
        // Only inside an element-creation call — a bare `{ onChange: fn }` config
        // object elsewhere is not necessarily a rendered input handler.
        const owner: any = p.parentPath?.parent;
        if (owner?.type !== 'CallExpression' || !JSX_FACTORIES.has(calleeName(owner.callee) ?? ''))
          return;
        const meta = attr ? WEB_INPUT_ATTRS.get(attr) : undefined;
        if (meta) {
          pushHandlerParamProperty(fn, meta.taxonomy, `${meta.kind} handler`, DOM_INPUT_PATHS);
          // `<input type=file>`: the payload is `e.target.files`, not `.value`.
          pushHandlerParamProperty(fn, 'web-client:file-input', `${meta.kind} file`, WEB_FILE_PATHS);
        } else if (attr === 'onDrop') {
          // Drag-and-drop: `onDrop={e => e.dataTransfer.files}`.
          pushHandlerParamProperty(fn, 'web-client:file-input', 'onDrop file', WEB_DROP_PATHS);
        }
      },

      JSXAttribute(p) {
        const attr = p.node.name.type === 'JSXIdentifier' ? p.node.name.name : undefined;
        const value = p.node.value;
        if (value?.type !== 'JSXExpressionContainer') return;
        const expr = value.expression;
        if (web) {
          // onChange/onInput={(e) => … e.target.value …} — inline OR a named handler
          // ref (`onChange={handleChange}` / `{this.h}` — the extracted shape).
          const meta = attr ? WEB_INPUT_ATTRS.get(attr) : undefined;
          const fn = meta || attr === 'onDrop' ? resolveHandler(expr) : undefined;
          if (fn && meta) {
            pushHandlerParamProperty(fn, meta.taxonomy, `${meta.kind} handler`, DOM_INPUT_PATHS);
            // `<input type=file>`: the payload is `e.target.files`, not `.value`.
            pushHandlerParamProperty(fn, 'web-client:file-input', `${meta.kind} file`, WEB_FILE_PATHS);
          } else if (fn && attr === 'onDrop') {
            // Drag-and-drop: `onDrop={e => e.dataTransfer.files}`.
            pushHandlerParamProperty(fn, 'web-client:file-input', 'onDrop file', WEB_DROP_PATHS);
          }
          return;
        }
        const meta = attr ? JSX_SOURCE_ATTRS.get(attr) : undefined;
        if (!meta) return;
        // attr={setX} — the paired state var is user-controlled (RN state setter).
        if (expr.type === 'Identifier' && pushStateSource(expr.name, meta.kind, meta.taxonomy)) return;
        // Inline arrow OR a named handler ref (`onChangeText={this.setBody}`).
        const fn = resolveHandler(expr);
        if (!fn) return;
        const paths = attr ? RN_HANDLER_PATHS[attr] : undefined;
        if (paths) {
          // Payload is a PROPERTY of the event (WebView `nativeEvent.data`), not
          // the bare param — anchor the property read (materializes + flows).
          pushHandlerParamProperty(fn, meta.taxonomy, `${meta.kind} handler`, paths);
          const p0 = fn.params?.[0];
          if (p0?.type === 'Identifier') collectRnDerived(fn, p0.name, paths, meta.taxonomy); // v3
        } // attr={(p) => ...} — otherwise the first param carries the payload.
        else pushHandlerParam(fn, meta.taxonomy, `${meta.kind} handler`);
      },

      MemberExpression(p) {
        if (web) {
          // Client: location.search / window.location.hash / document.cookie / history.state …
          if (p.node.computed || p.node.property.type !== 'Identifier') return;
          const prop = p.node.property.name;
          // FileReader content: `reader.result` (reader = new FileReader()) or the
          // onload event `e.target.result` (target IS the FileReader) — the file's
          // bytes/text. Both are the user-uploaded file content.
          if (prop === 'result') {
            const obj: any = p.node.object;
            const isReaderVar = obj.type === 'Identifier' && fileReaderVars.has(obj.name);
            const isEventTarget =
              obj.type === 'MemberExpression' &&
              !obj.computed &&
              obj.property?.type === 'Identifier' &&
              obj.property.name === 'target';
            if (isReaderVar || isEventTarget) {
              const loc = p.node.property.loc ?? p.node.loc;
              if (loc)
                hits.push({
                  label: isReaderVar ? `${obj.name}.result (FileReader)` : 'FileReader e.target.result',
                  taxonomy: 'web-client:file-input',
                  file,
                  line: loc.start.line,
                  col: loc.start.column + 1,
                });
              return;
            }
          }
          for (const src of WEB_PROPERTY_SOURCES) {
            if (!src.props.has(prop) || !isBrowserBase(p.node.object, src.base)) continue;
            const loc = p.node.property.loc ?? p.node.loc;
            if (loc)
              hits.push({
                label: `${src.base}.${prop}`,
                taxonomy: src.taxonomy,
                file,
                line: loc.start.line,
                col: loc.start.column + 1,
              });
            return;
          }
          // Server (Next.js/Remix route handlers): req.query / request.nextUrl.searchParams …
          for (const src of WEB_SERVER_SOURCES) {
            if (!matchesChain(p.node, src.base, src.chain)) continue;
            if (src.paramOnly && p.scope.getBinding(src.base)?.kind !== 'param') continue;
            const loc = p.node.loc;
            if (loc)
              hits.push({
                label: `${src.base}.${src.chain.join('.')}`,
                taxonomy: src.taxonomy,
                file,
                line: loc.start.line,
                col: loc.start.column + 1,
              });
            return;
          }
          // G1: a READ of a custom request property set from request data in a
          // middleware (`req.command`), off a server handler's request parameter.
          // Skip the assignment's own LHS target.
          if (
            !p.node.computed &&
            p.node.property.type === 'Identifier' &&
            p.node.object.type === 'Identifier' &&
            WEB_SERVER_REQUEST_RECEIVERS.has(p.node.object.name) &&
            assignedReqProps.has(p.node.property.name) &&
            !(p.parent?.type === 'AssignmentExpression' && p.parent.left === p.node) &&
            isServerRequestBinding(p.scope.getBinding(p.node.object.name), serverHandlerFns)
          ) {
            const loc = p.node.loc;
            if (loc)
              hits.push({
                label: `${p.node.object.name}.${p.node.property.name} (middleware-set)`,
                taxonomy: 'web-server:request',
                file,
                line: loc.start.line,
                col: loc.start.column + 1,
              });
            return;
          }
          return;
        }
        if (p.node.computed || p.node.property.type !== 'Identifier') return;
        const rnProp = p.node.property.name;
        // Document-picker result field: `doc.uri` / `doc.name` / `docs[0].uri`
        // where `doc` was bound from an awaited `pick()` (a user-selected file).
        if (PICKER_FIELDS.has(rnProp) && pickerResultVars.has(chainRootName(p.node) ?? '')) {
          const loc = p.node.property.loc ?? p.node.loc;
          if (loc)
            hits.push({
              label: `picked document (${rnProp})`,
              taxonomy: 'react-native:file-picker',
              file,
              line: loc.start.line,
              col: loc.start.column + 1,
            });
          return;
        }
        // route.params / props.route.params / useRoute().params
        if (rnProp !== 'params') return;
        if (!isRouteObject(p.node.object)) return;
        const loc = p.node.property.loc ?? p.node.loc;
        if (!loc) return;
        hits.push({
          label: 'route.params (navigation)',
          taxonomy: 'react-native:route-params',
          file,
          line: loc.start.line,
          col: loc.start.column + 1,
        });
      },

      CallExpression(p) {
        const callee = p.node.callee;

        // `nav(arg)` where `nav` was bound from a returnedSinks factory: record the
        // call's args as a candidate sink (the engine anchors the tainted one).
        const callArgs = () =>
          p.node.arguments
            .map((a: any, i: number) => {
              if (!a?.loc) return null;
              // A member read (`validate(req.body)`) has no var of its own: carry
              // the chain's ROOT identifier so the resolver can anchor on it, the
              // way the spec-match resolver roots member arguments.
              let root: any = a;
              while (root && (root.type === 'MemberExpression' || root.type === 'OptionalMemberExpression')) root = root.object;
              return {
                index: i,
                line: a.loc.start.line,
                col: a.loc.start.column + 1,
                name: a.type === 'Identifier' ? a.name : undefined,
                ...(root !== a && root?.type === 'Identifier' ? { root: root.name } : {}),
              };
            })
            .filter((x: unknown): x is { index: number; line: number; col: number; name?: string; root?: string } => x !== null);
        if (callee.type === 'Identifier' && factoryBindings.has(callee.name) && p.node.loc) {
          returnedSinkHits.push({
            file,
            line: p.node.loc.start.line,
            col: p.node.loc.start.column + 1,
            factory: factoryBindings.get(callee.name)!,
            args: callArgs(),
          });
        } else if (opts.returnedSinkFactories?.size && callee.type === 'Identifier' && p.node.loc) {
          // A call of a binding IMPORTED from a relative module: joined with that
          // module's exported factory bindings after the loop.
          const imp = relativeImportOf(p.scope.getBinding(callee.name));
          if (imp) importedFactoryCalls.push({ file, importedName: imp.importedName, specifier: imp.specifier, line: p.node.loc.start.line, col: p.node.loc.start.column + 1, args: callArgs() });
        }

        const isMember =
          callee.type === 'MemberExpression' && !callee.computed && callee.property.type === 'Identifier';
        const method = isMember ? (callee as any).property.name : undefined;
        const objName =
          isMember && (callee as any).object.type === 'Identifier' ? (callee as any).object.name : undefined;

        // Sink aliases (platform-agnostic): `<x>.<method>(...)` where method is a
        // declared app wrapper (e.g. `Api(base).GET(url)`). Record it for the engine.
        if (isMember && method && opts.sinkAliasMethods?.has(method) && p.node.loc) {
          const obj = (callee as any).object;
          const recv =
            obj.type === 'Identifier'
              ? obj.name
              : obj.type === 'CallExpression' && obj.callee?.type === 'Identifier'
                ? obj.callee.name
                : undefined;
          const args = p.node.arguments
            .map((a: any, i: number) =>
              a?.loc
                ? { index: i, line: a.loc.start.line, col: a.loc.start.column + 1, name: a.type === 'Identifier' ? a.name : undefined }
                : null,
            )
            .filter((x: unknown): x is { index: number; line: number; col: number; name?: string } => x !== null);
          sinkAliasHits.push({
            file,
            line: p.node.loc.start.line,
            col: p.node.loc.start.column + 1,
            method,
            ...(recv ? { receiver: recv } : {}),
            args,
          });
        }

        if (web) {
          // Router hooks: useSearchParams()/useParams()/useLocation() → user input.
          // `calleeName` also matches the compiled `(0, _rr.useSearchParams)()` form.
          const hook = calleeName(callee);
          if (hook !== undefined && WEB_HOOKS.has(hook)) {
            const loc = p.node.loc;
            if (loc)
              hits.push({
                label: `${hook}() (router)`,
                taxonomy: WEB_HOOKS.get(hook)!,
                file,
                line: loc.start.line,
                col: loc.start.column + 1,
              });
          }
          // Server producers: next/headers `cookies()`/`headers()` and Nuxt/h3
          // `getQuery(event)`/`readBody(event)`/… — the RESULT is server input.
          if (
            callee.type === 'Identifier' &&
            (WEB_SERVER_PRODUCERS.has(callee.name) || NUXT_H3_PRODUCERS.has(callee.name))
          ) {
            const loc = p.node.loc;
            if (loc)
              hits.push({
                label: `${callee.name}() (server)`,
                taxonomy: 'web-server:request',
                file,
                line: loc.start.line,
                col: loc.start.column + 1,
              });
          }
          // Rich-text editor content: `draftToHtml(convertToRaw(state.getCurrentContent()))`
          // → the RESULT is user-authored HTML (feeds dangerouslySetInnerHTML → XSS).
          if (RICH_TEXT_HTML_PRODUCERS.has(calleeName(callee) ?? '')) {
            const loc = p.node.loc;
            if (loc)
              hits.push({
                label: `${calleeName(callee)}() (rich-text editor HTML)`,
                taxonomy: 'web-client:rich-text',
                file,
                line: loc.start.line,
                col: loc.start.column + 1,
              });
          }
          // window.addEventListener('message', cb) — the callback's `event.data`.
          // `cb` may be inline OR a named/extracted handler ref (`…, handleMessage)`).
          if (method === 'addEventListener') {
            const evt = p.node.arguments[0];
            const cb = p.node.arguments[1];
            if (evt?.type === 'StringLiteral' && evt.value === 'message' && cb) {
              const fn = resolveHandler(cb);
              if (fn) pushHandlerParamProperty(fn, 'web-client:message', 'message event', [['data']]);
            }
            // Service worker: `self.addEventListener('fetch', (event) => … event.request …)`.
            // The intercepted request (its URL, headers, body) is whatever a page —
            // or a link an attacker made the user follow — asked for.
            if (evt?.type === 'StringLiteral' && evt.value === 'fetch' && cb) {
              const fn = resolveHandler(cb);
              if (fn) pushHandlerParamProperty(fn, 'web-client:sw-fetch', 'service worker fetch event', [['request', 'url'], ['request']]);
            }
          }
          // H8: Node WebSocket / stream `<x>.on('message'|'data', cb)` — the callback's
          // FIRST param is the untrusted payload (a WS message, a stream chunk). The
          // library emits these internally, so there is no app-level `.emit` to match
          // (the EventEmitter bridge does not apply). Anchor the bare-value param.
          if (method === 'on' || method === 'once' || method === 'addListener') {
            const evt = p.node.arguments[0];
            const cb = p.node.arguments[1];
            if (evt?.type === 'StringLiteral' && (evt.value === 'message' || evt.value === 'data')) {
              const fn = resolveHandler(cb);
              if (fn) pushHandlerParam(fn, 'web-server:request', `${evt.value} event`);
            }
          }
          // Web storage: `localStorage` / `sessionStorage` `.getItem(k)` / `.setItem(k, v)`,
          // also through `window.` / `globalThis.` / `self.`.
          if (method === 'getItem' || method === 'setItem') {
            const o: any = (p.node.callee as any).object;
            const store =
              o?.type === 'Identifier'
                ? o.name
                : o?.type === 'MemberExpression' && !o.computed && o.property?.type === 'Identifier' &&
                    o.object?.type === 'Identifier' && ['window', 'globalThis', 'self'].includes(o.object.name)
                  ? o.property.name
                  : undefined;
            const loc = p.node.loc;
            if ((store === 'localStorage' || store === 'sessionStorage') && loc && !p.scope.hasBinding(store)) {
              // The key, when it is a literal: the only case a write and a read can be matched.
              const k: any = p.node.arguments[0];
              const key =
                k?.type === 'StringLiteral'
                  ? k.value
                  : k?.type === 'TemplateLiteral' && k.expressions.length === 0
                    ? k.quasis[0]?.value.cooked
                    : undefined;
              const refOf = (n: any): EndpointRef => ({
                file,
                line: n.loc.start.line,
                col: n.loc.start.column + 1,
                ...(n.type === 'Identifier' ? { name: n.name } : {}),
                nodeType: n.type,
              });
              if (method === 'getItem') {
                // A stored-tier SOURCE (opt-in): second-order input, review level.
                if (opts.storageSources)
                  storageHits.push({
                    label: `${store}.getItem() (stored, lower trust)`,
                    taxonomy: 'web-client:storage',
                    file,
                    line: loc.start.line,
                    col: loc.start.column + 1,
                    // The value IS the call's result: anchor there, so a sink that takes the
                    // call directly (`el.innerHTML = localStorage.getItem('k')`) is the same variable.
                    anchor: 'call',
                  });
                if (typeof key === 'string') storageReads.push({ store, key, ref: refOf(p.node), file, line: loc.start.line });
              } else {
                const v: any = p.node.arguments[1];
                if (typeof key === 'string' && v?.loc && v.type !== 'SpreadElement')
                  storageWrites.push({ store, key, ref: refOf(v), file, line: loc.start.line });
              }
            }
          }
          // Server request body: `await request.json()` / `.text()` / `.formData()`.
          if (
            method &&
            WEB_SERVER_BODY_METHODS.has(method) &&
            objName &&
            WEB_SERVER_REQUEST_RECEIVERS.has(objName)
          ) {
            const loc = p.node.loc;
            if (loc)
              hits.push({
                label: `${objName}.${method}() (body)`,
                taxonomy: 'web-server:request',
                file,
                line: loc.start.line,
                col: loc.start.column + 1,
              });
          }
          // Streamed request body: `req.pipe(SINK(...))` — the raw request stream
          // IS user input, and piping it directly into a call feeds that call the
          // untrusted bytes (`req.pipe(tar.x({cwd}))` → arbitrary-write on a
          // vulnerable extractor). Jelly gives the piped stream no value-flow var,
          // so anchor a source on the piped-into call's RESULT: when that call is
          // the vulnerable sink, source == sink → reaches (the same anchor:'call'
          // mechanism `pushDirectArgCalls` uses for RN bare-value handlers). Steps
          // up through an intermediate transform chain (`req.pipe(gunzip()).pipe(
          // tar.x())`); a non-sink target (gunzip) simply never matches.
          if (
            method === 'pipe' &&
            callee.type === 'MemberExpression' &&
            WEB_SERVER_REQUEST_RECEIVERS.has(pipeChainRoot((callee as any).object) ?? '')
          ) {
            const arg = p.node.arguments[0];
            if ((arg?.type === 'CallExpression' || arg?.type === 'OptionalCallExpression') && arg.loc) {
              hits.push({
                label: `${pipeChainRoot((callee as any).object)}.pipe() (request stream)`,
                taxonomy: 'web-server:request',
                file,
                line: arg.loc.start.line,
                col: arg.loc.start.column + 1,
                anchor: 'call',
              });
              // Tell the sink resolver to add this call's RESULT var as a candidate:
              // the piped stream taints the call, not any argument.
              pipeSinkCalls.push({ file, line: arg.loc.start.line });
            }
          }
          return;
        }

        // --- React Native ---
        if (!isMember) {
          if (isUseState(callee)) return;
          // useRoute() — the call result carries params.
          if (callee.type === 'Identifier' && callee.name === 'useRoute') {
            const loc = p.node.loc;
            if (loc)
              hits.push({
                label: 'useRoute() (navigation)',
                taxonomy: 'react-native:route-params',
                file,
                line: loc.start.line,
                col: loc.start.column + 1,
              });
          }
          // Native image picker: `launchImageLibrary/launchCamera(opts, cb)` — the
          // callback's response carries the picked file. Anchor asset-field reads
          // (`response.assets[i].base64/uri/…`) rooted at the response param — the
          // bare param never materializes, but the property read does.
          if (callee.type === 'Identifier' && PICKER_LAUNCHERS.has(callee.name)) {
            const cb = p.node.arguments[1] as any;
            const root =
              cb && (cb.type === 'ArrowFunctionExpression' || cb.type === 'FunctionExpression') &&
              cb.params?.[0]?.type === 'Identifier'
                ? cb.params[0].name
                : undefined;
            if (root) {
              // Roots that carry the picked file: the response param + any binding
              // derived from it (`const asset = r.assets[0]` — v2.3). A single
              // pre-order walk grows the set (declarations precede uses) and anchors
              // asset-field reads rooted at ANY of them.
              const pickerRoots = new Set<string>([root]);
              const seen = new Set<string>();
              walkNodes(cb.body, (n: any) => {
                if (
                  n.type === 'VariableDeclarator' &&
                  n.id?.type === 'Identifier' &&
                  (n.init?.type === 'MemberExpression' || n.init?.type === 'Identifier') &&
                  pickerRoots.has(chainRootName(n.init) ?? '')
                ) {
                  pickerRoots.add(n.id.name);
                  return;
                }
                if (
                  n.type !== 'MemberExpression' ||
                  n.computed ||
                  n.property?.type !== 'Identifier' ||
                  !PICKER_FIELDS.has(n.property.name) ||
                  !n.loc ||
                  !pickerRoots.has(chainRootName(n) ?? '')
                )
                  return;
                const key = `${n.loc.start.line}:${n.loc.start.column}`;
                if (seen.has(key)) return;
                seen.add(key);
                hits.push({
                  label: `${(callee as any).name}() picked file (${n.property.name})`,
                  taxonomy: 'react-native:file-picker',
                  file,
                  line: n.loc.start.line,
                  col: n.loc.start.column + 1,
                });
              });
            }
          }
          return;
        }

        // Callback sources: `Linking.addEventListener('url', cb)`, `messaging().onMessage(cb)`,
        // notification listeners — the callback's first param is user input.
        for (const cs of CALLBACK_SOURCES) {
          if (cs.method !== method || (cs.obj && cs.obj !== objName)) continue;
          const cb = p.node.arguments[cs.argIndex];
          if (cb && (cb.type === 'ArrowFunctionExpression' || cb.type === 'FunctionExpression')) {
            // Payload is a PROPERTY of the callback param (deep-link `e.url`, push
            // `m.data`/`m.notification`) — anchor it; else the whole param.
            if (cs.paths) {
              pushHandlerParamProperty(cb, cs.taxonomy, cs.label, cs.paths);
              const p0 = cb.params?.[0];
              if (p0?.type === 'Identifier') collectRnDerived(cb, p0.name, cs.paths, cs.taxonomy); // v3
            } else pushHandlerParam(cb, cs.taxonomy, cs.label);
          }
        }

        // Producer calls whose RESULT is user input — driven by the declarative
        // PRODUCER_SOURCES registry. A `receiverSet` entry (`getItem`/`getItemAsync`)
        // is scoped to KNOWN storage receivers (an arbitrary `x.getItem()` is not a
        // source); a `receiver` entry pins a single namespace (`Clipboard.getString`).
        let producerTaxonomy: string | undefined;
        for (const ps of PRODUCER_SOURCES) {
          if (!ps.methods.has(method)) continue;
          if (ps.receiverSet) {
            if (objName === undefined || !ps.receiverSet.has(objName)) continue;
          } else if (ps.receiver !== undefined && objName !== ps.receiver) continue;
          producerTaxonomy = ps.taxonomy;
          break;
        }
        if (producerTaxonomy) {
          const loc = p.node.loc;
          if (loc)
            hits.push({
              label: `${objName ? `${objName}.` : ''}${method}() result`,
              taxonomy: producerTaxonomy,
              file,
              line: loc.start.line,
              col: loc.start.column + 1,
            });
        }
      },

      // Native HTML form values: `new FormData(formEl)` collects the user-submitted
      // fields (`web-client:form`) — the shape a plain `<form onSubmit>` handler uses
      // (`new FormData(e.currentTarget)`), no react-hook-form/Formik. Scoped to the
      // constructor WITH an argument (the form element): an empty `new FormData()`
      // populated programmatically with server data is not a source. The FormData
      // object is the source; `formData.get('x')` / `Object.fromEntries(formData)`
      // reads carry the taint via the existing receiver `.get` / `Object.*` bridges.
      NewExpression(p) {
        if (!web) return;
        if (p.node.callee.type !== 'Identifier' || p.node.callee.name !== 'FormData') return;
        const arg0 = p.node.arguments[0];
        if (!arg0 || arg0.type === 'SpreadElement') return;
        const loc = p.node.loc;
        if (loc)
          hits.push({
            label: 'new FormData(form)',
            taxonomy: 'web-client:form',
            file,
            line: loc.start.line,
            col: loc.start.column + 1,
          });
      },
    });

    // Pass 2b (RN): built-in spec-less sinks — a WebView JS injection
    // (`injectJavaScript`/`injectedJavaScript`) or an untrusted URL open
    // (`Linking.openURL`/`InAppBrowser.open`). The RN analog of the DOM-XSS check.
    if (!web) {
      const pushRnSink = (kind: RnSinkHit['kind'], sinkNode: any, label: string, argNode: any) => {
        if (!sinkNode?.loc || !argNode?.loc || argNode.type === 'JSXEmptyExpression') return;
        rnSinkHits.push({
          kind,
          file,
          line: sinkNode.loc.start.line,
          col: sinkNode.loc.start.column + 1,
          label,
          arg: {
            line: argNode.loc.start.line,
            col: argNode.loc.start.column + 1,
            ...(argNode.type === 'Identifier' ? { name: argNode.name } : { nodeType: argNode.type }),
            ...(argNode.type === 'MemberExpression' && memberRoot(argNode) ? { rootName: memberRoot(argNode)! } : {}),
          },
        });
      };
      const isInjectProp = (n?: string) => n !== undefined && RN_WEBVIEW_INJECT_PROPS.has(n);
      traverse(ast, {
        CallExpression(p) {
          const callee = p.node.callee;
          if (callee.type !== 'MemberExpression' || callee.computed || callee.property.type !== 'Identifier')
            return;
          const m = callee.property.name;
          const obj = callee.object.type === 'Identifier' ? callee.object.name : undefined;
          const arg0 = p.node.arguments[0];
          if (!arg0 || arg0.type === 'SpreadElement') return;
          if (RN_WEBVIEW_INJECT_METHODS.has(m)) {
            pushRnSink('webview-inject', p.node, `${obj ? `${obj}.` : ''}${m}()`, arg0);
            return;
          }
          // `<receiver>.<method>(url)` untrusted-URL opens (registry-driven).
          const open = RN_URL_OPEN_SINKS.find((s) => s.receiver === obj && s.method === m);
          if (open) {
            pushRnSink('open-url', p.node, open.label ?? `${obj}.${m}()`, arg0);
            return;
          }
          // `<receiver>.<method>({ <field> })` opens (`Share.share({ url })`).
          if (arg0.type === 'ObjectExpression') {
            const fieldSink = RN_URL_OPEN_FIELD_SINKS.find((s) => s.receiver === obj && s.method === m);
            if (fieldSink) {
              for (const prop of arg0.properties)
                if (
                  prop.type === 'ObjectProperty' &&
                  !prop.computed &&
                  prop.key?.type === 'Identifier' &&
                  prop.key.name === fieldSink.field
                )
                  pushRnSink('open-url', p.node, fieldSink.label ?? `${obj}.${m}({${fieldSink.field}})`, prop.value);
            }
          }
        },
        // WebView prop `injectedJavaScript={val}` (source-level and compiled).
        JSXAttribute(p) {
          const attr = p.node.name?.type === 'JSXIdentifier' ? p.node.name.name : undefined;
          if (!isInjectProp(attr)) return;
          const val = p.node.value;
          if (val?.type === 'JSXExpressionContainer') pushRnSink('webview-inject', p.node, attr!, val.expression);
        },
        ObjectProperty(p) {
          const key = p.node.key;
          const name = key.type === 'Identifier' ? key.name : key.type === 'StringLiteral' ? key.value : undefined;
          if (!isInjectProp(name)) return;
          const owner: any = p.parentPath?.parent;
          if (owner?.type !== 'CallExpression' || !JSX_FACTORIES.has(calleeName(owner.callee) ?? '')) return;
          pushRnSink('webview-inject', p.node, name!, p.node.value);
        },
      });
    }

    // Pass 2c (web): built-in DOM-XSS sink sites — a source reaching one of these
    // is reflected/DOM XSS, independent of any CVE'd package (a spec-less finding).
    if (web) {
      const pushWebNav = (sinkNode: any, label: string, argNode: any) => {
        if (!sinkNode?.loc || !argNode?.loc) return;
        rnSinkHits.push({
          kind: 'web-navigation',
          file,
          line: sinkNode.loc.start.line,
          col: sinkNode.loc.start.column + 1,
          label,
          arg: { line: argNode.loc.start.line, col: argNode.loc.start.column + 1, ...(argNode.type === 'Identifier' ? { name: argNode.name } : {}) },
        });
      };
      const pushDomXss = (sinkNode: any, label: string, argNode: any) => {
        if (!sinkNode?.loc || !argNode?.loc) return;
        domXssHits.push({
          file,
          line: sinkNode.loc.start.line,
          col: sinkNode.loc.start.column + 1,
          label,
          arg: {
            line: argNode.loc.start.line,
            col: argNode.loc.start.column + 1,
            ...(argNode.type === 'Identifier' ? { name: argNode.name } : { nodeType: argNode.type }),
            ...(argNode.type === 'MemberExpression' && memberRoot(argNode) ? { rootName: memberRoot(argNode)! } : {}),
          },
        });
      };
      traverse(ast, {
        // el.innerHTML = x / el.outerHTML = x
        AssignmentExpression(p) {
          const n = p.node;
          // Worker: `self.onmessage = (event) => …` / `onmessage = …` — the message's
          // `event.data` is what the page (or another context) posted.
          {
            const l: any = n.left;
            const isOnMessage =
              (l.type === 'Identifier' && l.name === 'onmessage') ||
              (l.type === 'MemberExpression' && !l.computed && l.property?.type === 'Identifier' && l.property.name === 'onmessage' &&
                l.object?.type === 'Identifier' && (l.object.name === 'self' || l.object.name === 'globalThis'));
            if (n.operator === '=' && isOnMessage) {
              const fn = resolveHandler(n.right);
              if (fn) pushHandlerParamProperty(fn, 'web-client:message', 'worker message event', [['data']]);
            }
          }
          // Navigation: `location = x`, `location.href = x`, `window.location.href = x`,
          // `document.location = x`. A separate finding class (MARABOU-DOM-NAVIGATION):
          // an open redirect / javascript: URL, not HTML injection.
          {
            const l: any = n.left;
            const isLocation = (o: any): boolean =>
              (o?.type === 'Identifier' && o.name === 'location') ||
              (o?.type === 'MemberExpression' && !o.computed && o.property?.type === 'Identifier' && o.property.name === 'location' &&
                o.object?.type === 'Identifier' && (o.object.name === 'window' || o.object.name === 'document' || o.object.name === 'self' || o.object.name === 'globalThis' || o.object.name === 'top' || o.object.name === 'parent'));
            if (n.operator === '=' && (isLocation(l) || (l.type === 'MemberExpression' && !l.computed && l.property?.type === 'Identifier' && l.property.name === 'href' && isLocation(l.object))))
              pushWebNav(n, isLocation(l) ? 'location =' : 'location.href =', n.right);
          }
          if (n.operator !== '=' || n.left.type !== 'MemberExpression' || n.left.computed) return;
          if (n.left.property.type === 'Identifier' && DOM_HTML_SINK_PROPS.has(n.left.property.name))
            pushDomXss(n, `${n.left.property.name} =`, n.right);
        },
        // <div dangerouslySetInnerHTML={{ __html: x }} />
        JSXAttribute(p) {
          if (p.node.name.type !== 'JSXIdentifier' || p.node.name.name !== 'dangerouslySetInnerHTML') return;
          const v = p.node.value;
          if (v?.type !== 'JSXExpressionContainer' || v.expression.type !== 'ObjectExpression') return;
          for (const prop of v.expression.properties)
            if (prop.type === 'ObjectProperty' && prop.key?.type === 'Identifier' && prop.key.name === '__html')
              pushDomXss(p.node, 'dangerouslySetInnerHTML', prop.value);
        },
        // eval(x) / document.write(x) / el.insertAdjacentHTML(pos, x)
        CallExpression(p) {
          const c = p.node.callee;
          if (c.type === 'Identifier' && c.name === 'eval') pushDomXss(p.node, 'eval()', p.node.arguments[0]);
          else if (c.type === 'MemberExpression' && !c.computed && c.property.type === 'Identifier') {
            const m = c.property.name;
            if ((m === 'write' || m === 'writeln') && c.object.type === 'Identifier' && c.object.name === 'document')
              pushDomXss(p.node, `document.${m}()`, p.node.arguments[0]);
            else if (m === 'insertAdjacentHTML') pushDomXss(p.node, 'insertAdjacentHTML()', p.node.arguments[1]);
            // location.assign(x) / location.replace(x) / window.open(x)
            else if ((m === 'assign' || m === 'replace') && ((c.object.type === 'Identifier' && c.object.name === 'location') ||
              (c.object.type === 'MemberExpression' && !c.object.computed && c.object.property.type === 'Identifier' && c.object.property.name === 'location')))
              pushWebNav(p.node, `location.${m}()`, p.node.arguments[0]);
            else if (m === 'open' && c.object.type === 'Identifier' && c.object.name === 'window') pushWebNav(p.node, 'window.open()', p.node.arguments[0]);
          }
        },
        // new Function(x)
        NewExpression(p) {
          if (p.node.callee.type === 'Identifier' && p.node.callee.name === 'Function')
            pushDomXss(p.node, 'new Function()', p.node.arguments[p.node.arguments.length - 1]);
        },
      });
    }

    // Pass 2b (opt-in): network responses as sources — the untrusted data that
    // actually feeds the parser/tar/form-data sinks in RN. Separate taxonomy so
    // triage can distinguish it from user input; off by default (broadens the cut).
    if (opts.networkSources) {
      // Peel wrappers that keep the same value: await, parens, TS `as`/`satisfies`/`!`.
      const unwrap = (n: any): any => {
        let x = n;
        while (
          x &&
          (x.type === 'AwaitExpression' ||
            x.type === 'ParenthesizedExpression' ||
            x.type === 'TSAsExpression' ||
            x.type === 'TSSatisfiesExpression' ||
            x.type === 'TSNonNullExpression')
        )
          x = x.argument ?? x.expression;
        return x;
      };
      const isHttpCall = (n: any): boolean => {
        const c = unwrap(n);
        if (c?.type !== 'CallExpression') return false;
        const callee = c.callee;
        if (callee?.type === 'Identifier') return callee.name === 'axios';
        if (callee?.type === 'MemberExpression' && callee.property?.type === 'Identifier')
          return HTTP_VERBS.has(callee.property.name);
        return false;
      };
      // Vars bound to a DIRECT http-call result, so a later `v.data` read is the body.
      const responseVars = new Set<string>();
      // Identifiers bound to the express / body-parser MODULE (`const express =
      // require('express')`, `import bodyParser from 'body-parser'`). Their `.json()`
      // / `.text()` calls are the body-parser MIDDLEWARE FACTORIES, not a fetch
      // Response body read — treating them as a network source is a false positive
      // that, when the same call is also matched as the body-parser sink, yields a
      // spurious `confirmed` (source == sink). Structural (a require/import binding,
      // not a name guess), and recall-safe: a fetch/axios response is never bound to
      // `require('express')`, so no real `fetch().json()`/`res.json()` is excluded.
      const middlewareModuleBindings = new Set<string>();
      walkNodes(ast, (n: any) => {
        // const X = require('express' | 'body-parser')
        if (
          n.type === 'VariableDeclarator' &&
          n.id?.type === 'Identifier' &&
          n.init?.type === 'CallExpression' &&
          n.init.callee?.type === 'Identifier' &&
          n.init.callee.name === 'require' &&
          n.init.arguments?.[0]?.type === 'StringLiteral' &&
          (n.init.arguments[0].value === 'express' || n.init.arguments[0].value === 'body-parser')
        )
          middlewareModuleBindings.add(n.id.name);
        // import X from 'express' | 'body-parser'  (default or namespace)
        if (
          n.type === 'ImportDeclaration' &&
          (n.source?.value === 'express' || n.source?.value === 'body-parser')
        )
          for (const s of n.specifiers ?? [])
            if (
              (s.type === 'ImportDefaultSpecifier' || s.type === 'ImportNamespaceSpecifier') &&
              s.local?.type === 'Identifier'
            )
              middlewareModuleBindings.add(s.local.name);
      });
      const pushNet = (node: any, label: string, name?: string, exactNode = false) => {
        if (!node.loc) return;
        hits.push({
          label,
          taxonomy: 'react-native:network',
          file,
          line: node.loc.start.line,
          col: node.loc.start.column + 1,
          ...(name ? { name } : {}),
          ...(exactNode && !name ? { nodeType: node.type } : {}),
        });
      };
      const XHR_BODY_PROPS = new Set(['responseText', 'response', 'responseXML']);
      // Bindings holding an XMLHttpRequest (collected in a first walk: a handler is
      // usually attached, and reads the response, after the declaration).
      const xhrVars = new Set<string>();
      walkNodes(ast, (n: any) => {
        const isNew = (x: any) => x?.type === 'NewExpression' && x.callee?.type === 'Identifier' && x.callee.name === 'XMLHttpRequest';
        if (n.type === 'VariableDeclarator' && n.id?.type === 'Identifier' && isNew(n.init)) xhrVars.add(n.id.name);
        if (n.type === 'AssignmentExpression' && n.left?.type === 'Identifier' && isNew(n.right)) xhrVars.add(n.left.name);
      });
      /** Is this path inside a function attached to an XHR binding (`xhr.onload = fn`, `xhr.addEventListener('load', fn)`)? */
      const inXhrHandler = (p: any): boolean => {
        const fnPath = p.findParent((x: any) => x.isFunctionExpression() || x.isArrowFunctionExpression() || x.isFunctionDeclaration());
        if (!fnPath) return false;
        const par: any = fnPath.parent;
        const onXhr = (m: any) => m?.type === 'MemberExpression' && m.object?.type === 'Identifier' && xhrVars.has(m.object.name);
        if (par?.type === 'AssignmentExpression' && par.right === fnPath.node && onXhr(par.left)) return true;
        if (par?.type === 'CallExpression' && par.arguments.includes(fnPath.node) && onXhr(par.callee) && par.callee.property?.name === 'addEventListener') return true;
        return false;
      };
      const WRAPPERS = new Set(['ParenthesizedExpression', 'TSAsExpression', 'TSSatisfiesExpression', 'TSNonNullExpression']);
      /** The nearest ancestor that is not a value-preserving wrapper, with the child it holds. */
      const outOfWrappers = (p: any): { parentPath: any; child: any } => {
        let cur = p;
        while (cur.parentPath && WRAPPERS.has(cur.parentPath.node.type)) cur = cur.parentPath;
        return { parentPath: cur.parentPath, child: cur.node };
      };
      /** `valuePath` evaluates to the body itself: anchor on what receives it. */
      const bodyValue = (valuePath: any, label: string): void => {
        const { parentPath, child } = outOfWrappers(valuePath);
        const par: any = parentPath?.node;
        const bindPattern = (id: any): boolean => {
          if (id?.type === 'Identifier') {
            pushNet(id, `${label} → '${id.name}'`, id.name);
            return true;
          }
          if (id?.type === 'ObjectPattern') {
            for (const prop of id.properties) {
              const v = prop.type === 'ObjectProperty' ? prop.value : prop.type === 'RestElement' ? prop.argument : undefined;
              const target = v?.type === 'AssignmentPattern' ? v.left : v;
              if (target?.type === 'Identifier') pushNet(target, `${label} → '${target.name}'`, target.name);
            }
            return true;
          }
          if (id?.type === 'ArrayPattern') {
            for (const el of id.elements) {
              const target = el?.type === 'AssignmentPattern' ? el.left : el?.type === 'RestElement' ? el.argument : el;
              if (target?.type === 'Identifier') pushNet(target, `${label} → '${target.name}'`, target.name);
            }
            return true;
          }
          return false;
        };
        if (par?.type === 'VariableDeclarator' && par.init === child && bindPattern(par.id)) return;
        if (par?.type === 'AssignmentExpression' && par.right === child && bindPattern(par.left)) return;
        // Used in place (`sink(await res.text())`): the awaited expression is the value.
        pushNet(valuePath.node, label, undefined, true);
      };
      /** `promisePath` evaluates to a promise of the body: follow it to where the value comes out. */
      const promiseValue = (promisePath: any, label: string, depth: number): void => {
        if (depth > 4) return;
        const { parentPath, child } = outOfWrappers(promisePath);
        const par: any = parentPath?.node;
        if (!par) return;
        // await <promise>
        if (par.type === 'AwaitExpression') return bodyValue(parentPath, label);
        // <promise>.then(cb) — cb's first parameter is the body.
        if (par.type === 'MemberExpression' && par.object === child && !par.computed && par.property?.type === 'Identifier' && par.property.name === 'then') {
          const call: any = parentPath.parentPath;
          if (call?.node?.type === 'CallExpression' && call.node.callee === par) {
            const fn = resolveHandler(call.node.arguments[0]);
            if (fn) pushHandlerParam(fn, 'react-native:network', label);
          }
          return;
        }
        // Returned from a `.then` callback: `fetch(u).then((r) => r.json())` — the
        // promise that `.then(...)` call returns carries the same body.
        let fnPath: any;
        if ((par.type === 'ArrowFunctionExpression' && par.body === child) || par.type === 'ReturnStatement')
          fnPath = par.type === 'ReturnStatement' ? parentPath.getFunctionParent() : parentPath;
        if (!fnPath) return;
        const outer: any = fnPath.parentPath;
        const oc: any = outer?.node;
        if (
          oc?.type === 'CallExpression' && oc.arguments[0] === fnPath.node &&
          oc.callee?.type === 'MemberExpression' && !oc.callee.computed && oc.callee.property?.type === 'Identifier' && oc.callee.property.name === 'then'
        )
          promiseValue(outer, label, depth + 1);
      };
      traverse(ast, {
        // fetch(url).json() / res.text() / … — the body-read result is untrusted.
        CallExpression(p) {
          const callee = p.node.callee;
          if (
            callee.type === 'MemberExpression' &&
            !callee.computed &&
            callee.property.type === 'Identifier' &&
            NETWORK_BODY_METHODS.has(callee.property.name) &&
            // A body READ takes no argument (`res.json()`, `r.text()`). With one it is
            // a response WRITE — `res.status(200).json(data)`, `Response.json(data)`,
            // `reply.json(x)` — which was labelled a network source in every server
            // case (2026-12-07 coverage round): never input, only noise.
            p.node.arguments.length === 0 &&
            // Not an express/body-parser middleware factory (`express.text()`).
            !(callee.object.type === 'Identifier' && middlewareModuleBindings.has(callee.object.name))
          )
          {
            const label = `response.${callee.property.name}() (network)`;
            // The call itself yields a PROMISE; kept as a fallback anchor.
            pushNet(p.node, label);
            // The body is where the promise is CONSUMED: the awaited value, or the
            // parameter of the `.then` callback that receives it. Anchoring only on
            // the call left every fetch flow dead at the `await` — Jelly has no
            // promise object for an unresolved call, so no edge leaves its result.
            promiseValue(p, label, 0);
          }
        },
        // XMLHttpRequest: `xhr.responseText` / `.response` / `.responseXML`, read off a
        // binding initialised with `new XMLHttpRequest()`, off `this` inside one of its
        // handlers, or off the handler's `event.target`.
        NewExpression(p) {
          if (p.node.callee.type !== 'Identifier' || p.node.callee.name !== 'XMLHttpRequest') return;
          const parent: any = p.parent;
          if (parent?.type === 'VariableDeclarator' && parent.id?.type === 'Identifier') xhrVars.add(parent.id.name);
          else if (parent?.type === 'AssignmentExpression' && parent.left?.type === 'Identifier') xhrVars.add(parent.left.name);
        },
        VariableDeclarator(p) {
          const init = p.node.init;
          if (!init || !isHttpCall(init)) return;
          // const res = await axios.get(u) — `res` is a response var (res.data below).
          if (p.node.id?.type === 'Identifier') {
            responseVars.add(p.node.id.name);
            return;
          }
          // const { data } = await axios.get(u) — the destructured body binding.
          if (p.node.id?.type === 'ObjectPattern') {
            for (const prop of p.node.id.properties) {
              if (
                prop.type === 'ObjectProperty' &&
                prop.key?.type === 'Identifier' &&
                prop.key.name === 'data' &&
                prop.value?.type === 'Identifier'
              )
                pushNet(prop.value, `response { data } → '${prop.value.name}' (network)`, prop.value.name);
            }
          }
        },
        // (await axios.get(u)).data / res.data (res = a response var) — the body.
        MemberExpression(p) {
          if (!p.node.computed && p.node.property.type === 'Identifier' && XHR_BODY_PROPS.has(p.node.property.name)) {
            const o: any = p.node.object;
            const prop = p.node.property.name;
            if (o.type === 'Identifier' && xhrVars.has(o.name)) pushNet(p.node, `xhr.${prop} (network)`, undefined, true);
            else if (o.type === 'ThisExpression' && inXhrHandler(p)) pushNet(p.node, `xhr.${prop} (network)`, undefined, true);
            else if (
              o.type === 'MemberExpression' && !o.computed && o.property?.type === 'Identifier' &&
              (o.property.name === 'target' || o.property.name === 'currentTarget') && o.object?.type === 'Identifier' && inXhrHandler(p)
            )
              pushNet(p.node, `xhr.${prop} (network)`, undefined, true);
            return;
          }
          if (p.node.computed || p.node.property.type !== 'Identifier' || p.node.property.name !== 'data') return;
          const obj = p.node.object;
          if (isHttpCall(obj) || (obj.type === 'Identifier' && responseVars.has(obj.name)))
            pushNet(p.node, 'response.data (network)');
        },
      });
    }

    // Pass 3: setter calls `setX(arg)` → react-state bridge.
    traverse(ast, {
      CallExpression(p) {
        const callee = p.node.callee;
        if (callee.type !== 'Identifier') return;
        const st = settersToState.get(callee.name);
        if (!st) return;
        const arg = p.node.arguments[0];
        if (!arg || arg.type === 'SpreadElement' || !arg.loc) return;
        bridges.push({
          argFile: file,
          argLine: arg.loc.start.line,
          argCol: arg.loc.start.column + 1,
          argName: arg.type === 'Identifier' ? arg.name : undefined,
          stateFile: file,
          stateName: st.stateName,
          stateLine: st.stateLine,
        });
      },
    });

    // Pass 3b: RENDER sites for the props bridge — a compiled `createElement(C, {…})`
    // / `jsx(C, {…})`, and a JSX element whose component is a CALL RESULT
    // (`dynamic`/`lazy`/`memo`). Both hand props to React, which is not analysed.
    // An ordinary `<C p={x}/>` in app source is Jelly's own JSX edge. Provenance
    // (is this React's createElement?) is checked when the site is resolved.
    {
      const callBound = new Set<string>();
      const jsxSites: RenderSite[] = [];
      traverse(ast, {
        VariableDeclarator(p) {
          if (p.node.id.type === 'Identifier' && unwrapSequence(p.node.init)?.type === 'CallExpression')
            callBound.add(p.node.id.name);
        },
        CallExpression(p) {
          if (!JSX_FACTORIES.has(calleeName(p.node.callee) ?? '')) return;
          const props = p.node.arguments[1];
          const pairs = props?.type === 'ObjectExpression' ? objectPropPairs(props) : [];
          if (pairs.length) renderSites.push({ file, kind: 'call', call: p.node, pairs });
        },
        JSXOpeningElement(p) {
          const n = p.node.name;
          if (n.type !== 'JSXIdentifier' || !/^[A-Z]/.test(n.name)) return;
          const pairs = jsxPropPairs(p.node.attributes);
          if (pairs.length) jsxSites.push({ file, kind: 'jsx', name: n.name, pairs });
        },
      });
      // A JSX element hands its props to React, which invokes the component — a
      // flow Jelly does not model for EITHER a call-bound component (dynamic/lazy/
      // memo) OR a plain one (`<CommentList html={x}/>`). Both need the react-prop
      // bridge; the resolver tries the call-bound path first, then the plain one.
      for (const s of jsxSites) renderSites.push(s);
    }

    // Pass 4: taint-transparent constructs Jelly does not propagate through
    // (string concat, template literals, JSON.parse/decodeURIComponent/…).
    const ep = (node: any): EndpointRef => ({
      file,
      line: node.loc.start.line,
      col: node.loc.start.column + 1,
      name: node.type === 'Identifier' ? node.name : undefined,
      nodeType: node.type,
    });
    /**
     * The endpoints an operand of a string-building expression contributes: itself,
     * and — for a FIELD read (`frame.file`, `opts.user.name`, also behind `x || d`) —
     * every object along the chain. A field of a tainted object is tainted, and Jelly
     * gives the read no edge from an object it has no tokens for (a parsed body, a
     * function parameter), so the read alone bridges nothing.
     */
    const operandEndpoints = (node: any): EndpointRef[] => {
      const out: EndpointRef[] = [ep(node)];
      let cur: any = node;
      if (cur?.type === 'LogicalExpression' && cur.left?.loc) {
        out.push(ep(cur.left));
        cur = cur.left;
      }
      while ((cur?.type === 'MemberExpression' || cur?.type === 'OptionalMemberExpression') && !cur.computed) {
        cur = cur.object;
        if (cur?.loc && (cur.type === 'Identifier' || cur.type === 'MemberExpression' || cur.type === 'OptionalMemberExpression')) out.push(ep(cur));
      }
      return out;
    };
    const span = (node: any): NodeSpan | undefined =>
      node?.loc
        ? {
            file,
            line: node.loc.start.line,
            col: node.loc.start.column + 1,
            endLine: node.loc.end.line,
            endCol: node.loc.end.column + 1,
          }
        : undefined;
    // Local binding -> source package, for the vulnerable-library transform bridge
    // below. Only built when the option is on (spec'd packages known).
    const vulnPkgs = opts.vulnerablePackages;
    const importedVulnPkg = new Map<string, string>();
    if (vulnPkgs && vulnPkgs.size) {
      traverse(ast, {
        ImportDeclaration(p) {
          const src = p.node.source.value;
          if (typeof src !== 'string' || !vulnPkgs.has(src)) return;
          for (const sp of p.node.specifiers) importedVulnPkg.set(sp.local.name, src);
        },
        // `const forge = require('node-forge')` / `const { X } = require('pkg')`.
        VariableDeclarator(p) {
          const init: any = unwrapInit(p.node.init);
          const isRequire = init?.type === 'CallExpression' && init.callee?.type === 'Identifier' && init.callee.name === 'require' && init.arguments?.[0]?.type === 'StringLiteral';
          if (!isRequire || !vulnPkgs.has(init.arguments[0].value)) return;
          const src = init.arguments[0].value as string;
          const id: any = p.node.id;
          if (id.type === 'Identifier') importedVulnPkg.set(id.name, src);
          else if (id.type === 'ObjectPattern') for (const pr of id.properties) if (pr.type === 'ObjectProperty' && pr.value?.type === 'Identifier') importedVulnPkg.set(pr.value.name, src);
        },
      });
      // INSTANCES of the vulnerable library: `const parser = new XMLParser(…)`,
      // `const md = forge.md.sha256.create()`, `const impl = new DOMImplementation()`
      // — a binding whose initialiser is a construction or call rooted at the
      // import (or at another such instance; iterated to a fixpoint over the
      // file's declarators). A method call on one is the library's own code
      // transforming the app's data, the same situation as a call rooted at the
      // import — `parser.parse(xml)` is `forge.util.decode64(x)` behind a receiver.
      if (importedVulnPkg.size) {
        for (let grew = true; grew; ) {
          grew = false;
          traverse(ast, {
            VariableDeclarator(p) {
              const id: any = p.node.id;
              if (id.type !== 'Identifier' || importedVulnPkg.has(id.name)) return;
              const init: any = unwrapInit(p.node.init);
              if (!init || (init.type !== 'NewExpression' && init.type !== 'CallExpression')) return;
              const root = rootIdentifier(init.callee);
              const src = root && importedVulnPkg.get(root.name);
              if (!src) return;
              importedVulnPkg.set(id.name, src);
              grew = true;
            },
          });
        }
      }
    }

    traverse(ast, {
      // `for (const x of xs)` / `for await (…)`: the loop variable is an ELEMENT of
      // the iterated value. Jelly drives for-of through the iterator protocol, which
      // yields nothing for a collection it has no tokens for (a fetched array), so
      // the collection is bridged to the variable — the loop form of
      // `array-callback-element`.
      ForOfStatement(p) {
        const right: any = p.node.right;
        const left: any = p.node.left;
        const id = left?.type === 'VariableDeclaration' ? left.declarations?.[0]?.id : left;
        if (!right?.loc || !id) return;
        const targets: any[] = [];
        if (id.type === 'Identifier') targets.push(id);
        else if (id.type === 'ObjectPattern')
          for (const prop of id.properties) {
            const v: any = prop.type === 'ObjectProperty' ? prop.value : prop.type === 'RestElement' ? prop.argument : undefined;
            if (v?.type === 'Identifier') targets.push(v);
          }
        else if (id.type === 'ArrayPattern') for (const el of id.elements) if (el?.type === 'Identifier') targets.push(el);
        // The iterated value, and — when it is a call on a value (`body.split('&')`,
        // `text.matchAll(re)`, `Object.entries(x)` aside) — the value the call is made
        // on: a native String/Array method result has no variable of its own, so the
        // call alone bridges nothing.
        const from = [ep(right)];
        let recv: any = right;
        while (recv?.type === 'CallExpression' && recv.callee?.type === 'MemberExpression' && !recv.callee.computed) recv = recv.callee.object;
        if (recv !== right && recv?.type === 'Identifier' && recv.loc) from.push(ep(recv));
        for (const t of targets) if (t.loc) passThrough.push({ from, to: ep(t), kind: 'for-of-element' });
      },
      // JSON.parse(x) / decodeURIComponent(x) / String(x) / str.concat(x) / …
      CallExpression(p) {
        // Vulnerable-library transform: `forge.util.decode64(userInput)` — the
        // RESULT inherits the argument's taint. Fires only when the callee roots at
        // an import of a spec'd (known-vulnerable) package, so user data crossing
        // that library's own helper on the way to its vulnerable sink stays tainted
        // (`const der = forge.util.decode64(x); forge.asn1.fromDer(der)`). Coarse but
        // scoped: it never touches a call outside a vulnerable library. Emitted
        // BEFORE the builtin handling below and does not return, so a call that is
        // ALSO a modelled builtin still gets its precise bridge.
        if (importedVulnPkg.size) {
          const root = rootIdentifier(p.node.callee);
          if (root && importedVulnPkg.has(root.name) && p.node.loc) {
            const from = p.node.arguments
              .filter((a: any) => a && a.type !== 'SpreadElement' && a.loc)
              .map((a: any) => ep(a));
            if (from.length) passThrough.push({ from, to: ep(p.node), kind: 'library-transform' });
          }
        }
        const callee = p.node.callee;

        // ---- promise continuations (see `PromiseValueBridge`) ---------------
        // A value entering a promise's fulfilled-values has no subset edge in
        // Jelly, so the taint walk stops dead at the last var before the
        // promise. Record the value(s) and the ALLOCATING node's span; the
        // engine resolves the `%PROMISE_FULFILLED_VALUES` var from that span.
        if (callee.type === 'MemberExpression' && !callee.computed && callee.property.type === 'Identifier') {
          const promise = span(p.node);
          // `Promise.resolve(v)` — v fulfils the promise this call allocates.
          if (
            promise &&
            callee.property.name === 'resolve' &&
            callee.object.type === 'Identifier' &&
            callee.object.name === 'Promise'
          ) {
            const arg = p.node.arguments[0];
            if (arg && arg.type !== 'SpreadElement' && arg.loc)
              promiseBridges.push({ from: [ep(arg)], promise, kind: 'promise-resolve' });
          }
          // `file.arrayBuffer().then(buf => …)` — a File/Blob reader returns a
          // promise whose FULFILLED value is the file content. Jelly does not model
          // the reader as returning a promise (the method is unmodeled), so it never
          // creates the fulfilled-values var NOR binds it to the `.then` callback's
          // parameter — the taint has no path from `file` to `buf`. Bridge the reader
          // RECEIVER straight to the `.then` callback's first parameter. Only fires
          // when the receiver is a file-reader call, so it is inert elsewhere.
          if (callee.property.name === 'then') {
            const recvCall = callee.object;
            if (
              recvCall.type === 'CallExpression' &&
              recvCall.callee.type === 'MemberExpression' &&
              !recvCall.callee.computed &&
              recvCall.callee.property.type === 'Identifier' &&
              FILE_READER_PROMISE_METHODS.has(recvCall.callee.property.name) &&
              recvCall.callee.object.loc
            ) {
              const cb = p.node.arguments[0];
              const prm =
                (cb?.type === 'ArrowFunctionExpression' || cb?.type === 'FunctionExpression') &&
                cb.params[0]?.type === 'Identifier'
                  ? cb.params[0]
                  : undefined;
              if (prm?.loc) {
                const recv = recvCall.callee.object;
                passThrough.push({
                  from: [ep(recv)],
                  to: ep(prm),
                  kind: 'promise-file-reader',
                });
                // If the param is immediately WRAPPED in a typed array before use
                // (`parse(new Uint8Array(buffer))`), Jelly materializes no var for
                // the bare param — its only occurrence is inside the native
                // constructor — so the bridge above has nothing that flows onward.
                // The `new Uint8Array(...)` expression DOES have a var (and it flows
                // to its consumer), so bridge the receiver straight to that wrap.
                if (recv.loc && prm.name) {
                  walkNodes(cb.body, (n: any) => {
                    if (
                      n.type === 'NewExpression' &&
                      n.callee?.type === 'Identifier' &&
                      BUFFER_WRAP_CTORS.has(n.callee.name) &&
                      n.arguments?.[0]?.type === 'Identifier' &&
                      n.arguments[0].name === prm.name &&
                      n.loc
                    )
                      passThrough.push({ from: [ep(recv)], to: ep(n), kind: 'promise-file-reader' });
                  });
                }
              }
            }
          }
          // `.then(cb)` — cb's plain return value fulfils the promise `.then`
          // allocates, which is what a chained `.then(a).then(b)` reads. Only an
          // INLINE callback is handled: an imported one needs cross-file binding
          // resolution, and this pass is per-file.
          if (promise && callee.property.name === 'then') {
            const cb = p.node.arguments[0];
            const from: EndpointRef[] = [];
            if (cb?.type === 'ArrowFunctionExpression' && cb.body.type !== 'BlockStatement') {
              if (cb.body.loc) from.push(ep(cb.body)); // concise body: `x => expr`
            } else if (cb?.type === 'ArrowFunctionExpression' || cb?.type === 'FunctionExpression') {
              const cbPath = p.get('arguments.0') as any;
              cbPath.traverse({
                Function(fp: any) {
                  fp.skip(); // a nested function's returns fulfil ITS caller, not this promise
                },
                ReturnStatement(rp: any) {
                  if (rp.node.argument?.loc) from.push(ep(rp.node.argument));
                },
              });
            }
            if (from.length) promiseBridges.push({ from, promise, kind: 'promise-then-return' });
          }
        }

        // A tainted value STORED INTO a container: `values.push(q)`,
        // `map.set(k, q)`, `form.append('f', q)`, `set.add(q)`.
        //
        // The sibling of `element-to-container` (`[q]`) for the shape with no
        // literal — and the one real code actually uses, since a container is
        // typically built up rather than written out. Every engine misses it for
        // the same reason the literal was missed: Jelly models the mutation as a
        // write into the container OBJECT's properties (so reading an element back
        // out works), while the sink receives the container VARIABLE, and no
        // variable-to-variable edge joins the two. The in-house engine treats the
        // call as transparent arg -> call RESULT, which nothing then reads.
        //
        // Coarse in exactly the way its siblings are: it cannot know which element
        // reaches the sink, and it does not try to. Curated method names only — an
        // arbitrary `x.foo(q)` says nothing about where `q` went.
        if (
          callee.type === 'MemberExpression' &&
          !callee.computed &&
          callee.property.type === 'Identifier' &&
          CONTAINER_MUTATORS.has(callee.property.name)
        ) {
          // The ROOT identifier of the receiver: for `state.items.push(q)` it is
          // `state`, because `state.items` usually has no variable of its own and
          // `state` is what a sink downstream receives. Same rule, and the same
          // direction of coarseness, as `property-assign-to-object`.
          let root: any = callee.object;
          while (root && (root.type === 'MemberExpression' || root.type === 'OptionalMemberExpression'))
            root = root.object;
          const from: EndpointRef[] = [];
          for (const a of p.node.arguments as any[]) {
            // `form.append(...host.childNodes)` — a spread hands the container the
            // spread operand's elements.
            const v = a?.type === 'SpreadElement' ? a.argument : a;
            if (v?.loc) from.push(ep(v));
          }
          if (root?.type === 'Identifier' && root.loc && from.length)
            passThrough.push({ from, to: ep(root), kind: 'element-to-container' });
        }

        // `recv.map((el) => …)`: the receiver's elements reach the callback's
        // element parameter (`array-callback-element`). The receiver endpoint is the
        // identifier or call expression itself (`q.split(',')` resolves to the split
        // result, which `passthrough-chain` already feeds), else the root identifier
        // of a member chain — the same coarseness as the container rules.
        if (
          callee.type === 'MemberExpression' &&
          !callee.computed &&
          callee.property.type === 'Identifier' &&
          Object.hasOwn(ARRAY_CALLBACK_ELEMENT, callee.property.name)
        ) {
          const cb: any = p.node.arguments[0];
          const param = cb?.params?.[ARRAY_CALLBACK_ELEMENT[callee.property.name]!];
          if ((cb?.type === 'ArrowFunctionExpression' || cb?.type === 'FunctionExpression') && param?.type === 'Identifier' && param.loc) {
            // The receiver chain walked down to its BASE identifier, through members
            // and method calls alike (`q.split(',')` → `q`) — the chain-walk bridge's
            // own rule, and the one endpoint that resolves by NAME to a binding
            // (a call result resolves by column and can land on the identifier read
            // beside it, which has no flow).
            let recv: any = callee.object;
            for (;;) {
              if (recv && (recv.type === 'MemberExpression' || recv.type === 'OptionalMemberExpression')) recv = recv.object;
              else if (
                recv &&
                (recv.type === 'CallExpression' || recv.type === 'OptionalCallExpression') &&
                (recv.callee.type === 'MemberExpression' || recv.callee.type === 'OptionalMemberExpression')
              )
                recv = recv.callee.object;
              // `(x.match(re) || []).map(cb)` — the data is the left operand; the
              // right is the empty default. Parentheses are kept by some parsers.
              else if (recv?.type === 'LogicalExpression') recv = recv.left;
              else if (recv?.type === 'ParenthesizedExpression') recv = recv.expression;
              else break;
            }
            if (recv?.loc) {
              // The callback is never INVOKED in Jelly's view (the method is
              // unmodelled), so its parameter has no flow var and neither do its
              // reads — the same fact `pushDirectArgCalls` works around for
              // sources. Bridge to what the body DOES with the element instead:
              // the result of every call taking it directly (a sink anchors on its
              // own result when its argument has no var), the target of an
              // assignment and the id of a declarator; the parameter itself is
              // kept for the in-house engine, which does materialise it.
              const targets: EndpointRef[] = [ep(param)];
              const seen = new Set<string>();
              const push = (node: any) => {
                if (!node?.loc) return;
                const key = `${node.loc.start.line}:${node.loc.start.column}`;
                if (!seen.has(key)) {
                  seen.add(key);
                  targets.push(ep(node));
                }
              };
              const isParam = (n: any) => n?.type === 'Identifier' && n.name === param.name;
              walkNodes(cb.body, (n: any) => {
                if ((n.type === 'CallExpression' || n.type === 'OptionalCallExpression' || n.type === 'NewExpression') && n.arguments?.some(isParam)) push(n);
                else if (n.type === 'AssignmentExpression' && isParam(n.right) && n.left?.type === 'Identifier') push(n.left);
                else if (n.type === 'VariableDeclarator' && isParam(n.init) && n.id?.type === 'Identifier') push(n.id);
              });
              passThrough.push({ from: [ep(recv)], to: targets[0]!, kind: 'array-callback-element' });
              for (const t of targets.slice(1)) passThrough.push({ from: [ep(recv)], to: t, kind: 'array-callback-element' });
            }
          }
          // `recv.map(cb)`: the RESULT holds what the callback RETURNS. The
          // chain-walk bridge carries the receiver into the result, but a
          // callback that transforms the element (`map(pem =>
          // certificateFromPem(pem))`) returns a value the receiver never held.
          // Bridged from the callback's return expressions (an arrow's expression
          // body, each `return x` of its own body — nested functions excluded).
          if ((cb?.type === 'ArrowFunctionExpression' || cb?.type === 'FunctionExpression') && ARRAY_CALLBACK_RESULT.has(callee.property.name)) {
            const returns: any[] = [];
            if (cb.body?.type !== 'BlockStatement') returns.push(cb.body);
            else
              walkNodes(cb.body, (n: any, skip: () => void) => {
                if (n.type === 'FunctionExpression' || n.type === 'ArrowFunctionExpression' || n.type === 'FunctionDeclaration') return skip();
                if (n.type === 'ReturnStatement' && n.argument) returns.push(n.argument);
              });
            const from = returns.filter((r) => r?.loc && r.type !== 'NullLiteral' && r.type !== 'BooleanLiteral' && r.type !== 'NumericLiteral').map(ep);
            if (from.length) passThrough.push({ from, to: ep(p.node), kind: 'array-callback-result' });
          }
        }

        let argIdxs: 'all' | number[] | null = null;
        let receiver = false;
        // The kind is decided HERE, at each branch, not at the shared push
        // below — four structurally different constructs converge on that one
        // `passThrough.push`, so deciding it there could only guess.
        let kind: BridgeTechnique | undefined;
        if (callee.type === 'Identifier' && GLOBAL_TRANSPARENT.has(callee.name)) {
          argIdxs = [0];
          kind = 'global-transparent';
        } else if (
          callee.type === 'MemberExpression' &&
          !callee.computed &&
          callee.property.type === 'Identifier'
        ) {
          const method = callee.property.name;
          const objName = callee.object.type === 'Identifier' ? callee.object.name : undefined;
          // `Object.hasOwn` guard: a bare `objName` like `hasOwnProperty`/`constructor`
          // (`hasOwnProperty.call(o, k)`) would otherwise resolve MEMBER_TRANSPARENT
          // through the prototype chain to a function and crash on `.has`.
          if (objName && Object.hasOwn(MEMBER_TRANSPARENT, objName) && MEMBER_TRANSPARENT[objName]!.has(method)) {
            argIdxs = [0];
            kind = 'member-transparent';
          } else if (objName === 'path' && PATH_TRANSPARENT.has(method)) {
            // `path.resolve(ROOT, file)` / `path.join(dir, name)`: the result is built from
            // EVERY segment, and the user-controlled one is rarely the first.
            argIdxs = 'all';
            kind = 'member-transparent';
          } else if (method === 'concat') {
            // str.concat(x) — String methods are unmodeled by Jelly. (Array.concat
            // is already modeled; bridging it too is a harmless over-approximation.)
            argIdxs = 'all';
            receiver = true;
            kind = 'string-concat-method';
          } else if (DOM_NODE_FACTORIES.has(method)) {
            // doc.createComment(x) — the created node carries its text/name.
            argIdxs = 'all';
            kind = 'dom-node-factory';
          } else if (FILE_READER_PROMISE_METHODS.has(method)) {
            // `await file.arrayBuffer()` — the reader's RESULT inherits the receiver's
            // taint. Jelly leaves the result unmodeled, and `await` passes a
            // non-promise value through, so this carries the await form; the `.then`
            // form is handled by the receiver→param bridge above.
            argIdxs = [];
            receiver = true;
            kind = 'promise-file-reader';
          } else if (method === 'get' || method === 'getAll') {
            // urlSearchParams.get('q') — the receiver's taint flows to the result.
            argIdxs = [];
            receiver = true;
            kind = 'searchparams-get';
          }
        }
        if ((argIdxs === null && !receiver) || !kind) return;
        const from: EndpointRef[] = [];
        const args = p.node.arguments;
        const idxs = argIdxs === 'all' ? args.map((_: unknown, i: number) => i) : (argIdxs ?? []);
        for (const i of idxs) {
          const a = args[i];
          if (a && a.type !== 'SpreadElement' && a.loc) from.push(ep(a));
        }
        if (receiver && callee.type === 'MemberExpression' && callee.object.loc) {
          from.push(ep(callee.object));
        }
        if (from.length && p.node.loc) passThrough.push({ from, to: ep(p.node), kind });
      },

      // `new URL(x)` / `new URLSearchParams(x)` — the argument flows to the object.
      // Any other `new X(args)` — the constructed INSTANCE carries its arguments
      // (`new-instance`): Jelly stores them in the fields the constructor writes,
      // not in the instance variable a sink receives.
      NewExpression(p) {
        const callee = p.node.callee;
        if (!p.node.loc) return;
        if (callee.type === 'Identifier' && URL_TRANSPARENT_CTORS.has(callee.name)) {
          const arg = p.node.arguments[0];
          if (arg && arg.type !== 'SpreadElement' && arg.loc)
            passThrough.push({ from: [ep(arg)], to: ep(p.node), kind: 'url-ctor' });
          return;
        }
        // Not for `new Function(src)` (an eval, a sink in its own right) nor
        // `new Promise(executor)` (the executor is a function; the promise bridge
        // carries the value it resolves).
        if (callee.type === 'Identifier' && (callee.name === 'Function' || callee.name === 'Promise')) return;
        const from: EndpointRef[] = [];
        for (const a of p.node.arguments as any[]) {
          if (a && a.type !== 'SpreadElement' && a.loc) from.push(ep(a));
        }
        if (from.length) passThrough.push({ from, to: ep(p.node), kind: 'new-instance' });
      },

      // `url.searchParams` — the parsed URL's query object carries its taint.
      // ONE visitor for both member-expression bridges — a second
      // `MemberExpression` key would silently shadow this one (last key wins in an
      // object literal), exactly as the note on AssignmentExpression below warns.
      MemberExpression(p) {
        const n: any = p.node;
        if (!n.loc || !n.object?.loc) return;
        // A property read off a JSON.parse RESULT (`const parsed = JSON.parse(s);
        // parsed.e`, any key, any depth): Jelly's JSON.parse model returns no object
        // token, so `parsed.e` has nothing to read from and the taint ends at
        // `parsed`. Scoped to bindings initialised by JSON.parse — a parsed
        // document is user data through and through, so every field of it is.
        {
          const parent: any = p.parentPath?.node;
          const isWrite = (parent?.type === 'AssignmentExpression' && parent.left === n) || (parent?.type === 'UpdateExpression' && parent.argument === n);
          let root: any = n.object;
          while (root && (root.type === 'MemberExpression' || root.type === 'OptionalMemberExpression')) root = root.object;
          if (!isWrite && root?.type === 'Identifier' && root.loc && isParseResultBinding(p.scope.getBinding(root.name))) {
            passThrough.push({ from: [ep(root)], to: ep(n), kind: 'parse-result-member' });
            return;
          }
        }
        // A DOM CONTENT read off a tainted node — `host.childNodes`, `el.innerHTML`,
        // `node.textContent`: the content IS what was written into the element
        // (`host.innerHTML = draft` taints `host` through `property-assign-to-
        // object`; this is the read half). A fixed list of DOM-only property names;
        // `body`, `children`, `attributes` are deliberately absent (too generic).
        if (!n.computed && n.property?.type === 'Identifier' && DOM_CONTENT_PROPS.has(n.property.name)) {
          const parent: any = p.parentPath?.node;
          const isWrite = parent?.type === 'AssignmentExpression' && parent.left === n;
          let root: any = n.object;
          while (root && (root.type === 'MemberExpression' || root.type === 'OptionalMemberExpression')) root = root.object;
          if (!isWrite && root?.type === 'Identifier' && root.loc) {
            passThrough.push({ from: [ep(root)], to: ep(n), kind: 'dom-content-read' });
            return;
          }
        }
        if (n.computed) {
          // `x[k]` for a NON-literal `k` — the computed READ inherits the base's
          // taint. The mirror of `property-assign-to-object`, and the half that was
          // missing: Jelly cannot name the property, so it records no edge from the
          // object to the result and the taint stops at the base. That is the
          // prototype-pollution gadget shape (`for (const k in src) dst[k] =
          // src[k]`) — the construct that MAKES an app vulnerable was the one the
          // pass could not follow.
          //
          // Approximate interpretation cannot fill it in: a read hint is emitted
          // only when the VALUE READ is a real object with a known allocation site
          // (`approx.ts` `$dpr`), and force-execution passes the universal Proxy,
          // whose properties have none. Measured on the exact function: 0 read
          // hints under force-execution, 2 when the same code ran with real values.
          const prop: any = n.property;
          // A literal key is resolved by Jelly to a named property and already
          // propagates; bridging it would only add imprecision.
          if (prop?.type === 'StringLiteral' || prop?.type === 'NumericLiteral') return;
          // The WRITE side (`o[k] = v`) belongs to `property-assign-to-object`.
          const parent: any = p.parentPath?.node;
          if (parent?.type === 'AssignmentExpression' && parent.left === n) return;
          if (parent?.type === 'UpdateExpression' && parent.argument === n) return;
          passThrough.push({ from: [ep(n.object)], to: ep(n), kind: 'computed-read' });
          return;
        }
        if (n.property.type !== 'Identifier') return;
        if (n.property.name !== 'searchParams') return;
        passThrough.push({ from: [ep(n.object)], to: ep(n), kind: 'url-searchparams-prop' });
      },

      // `const [a, b] = x.split('.')` / `const { e, n } = parsed` — a destructuring
      // declarator: each leaf binding is a COPY of part of the initialiser.
      // Jelly destructures from array/object TOKENS; a bridged value (a string
      // method's result, a JSON.parse result) has none, so the leaves stayed
      // clean (`destructure`). A parse result keeps its own name
      // (`parse-result-member`, the pattern form of the member read above).
      VariableDeclarator(p) {
        // `const shadow = host.attachShadow(…)`: what is written into the shadow root
        // (`shadow.innerHTML = x`, `shadow.appendChild(n)`) is content of the HOST
        // element — the node a sanitizer or a serializer is then handed.
        const shadowInit: any = p.node.init;
        const shadowId: any = p.node.id;
        if (
          shadowId?.type === 'Identifier' && shadowId.loc && shadowInit?.type === 'CallExpression' &&
          shadowInit.callee?.type === 'MemberExpression' && !shadowInit.callee.computed &&
          shadowInit.callee.property?.type === 'Identifier' && shadowInit.callee.property.name === 'attachShadow' &&
          shadowInit.callee.object?.type === 'Identifier' && shadowInit.callee.object.loc
        )
          passThrough.push({ from: [ep(shadowId)], to: ep(shadowInit.callee.object), kind: 'element-to-container' });
        const id: any = p.node.id;
        const init: any = unwrapInit(p.node.init);
        if (!init?.loc || (id.type !== 'ObjectPattern' && id.type !== 'ArrayPattern')) return;
        const fromParse = isJsonParseCall(init) || (init.type === 'Identifier' && isParseResultBinding(p.scope.getBinding(init.name)));
        const kind: BridgeTechnique = fromParse ? 'parse-result-member' : 'destructure';
        const leaves: any[] = [];
        const collect = (pat: any): void => {
          if (!pat) return;
          if (pat.type === 'Identifier') leaves.push(pat);
          else if (pat.type === 'ObjectPattern') for (const pr of pat.properties) collect(pr.type === 'RestElement' ? pr.argument : pr.value);
          else if (pat.type === 'ArrayPattern') for (const el of pat.elements) collect(el?.type === 'RestElement' ? el.argument : el);
          else if (pat.type === 'AssignmentPattern') collect(pat.left);
        };
        collect(id);
        for (const leaf of leaves) if (leaf.loc) passThrough.push({ from: [ep(init)], to: ep(leaf), kind });
      },

      // `x${a}y` — each interpolation flows into the template result.
      TemplateLiteral(p) {
        if (!p.node.expressions.length || !p.node.loc) return;
        const from = p.node.expressions.filter((e: any) => e.loc).flatMap(operandEndpoints);
        if (from.length) passThrough.push({ from, to: ep(p.node), kind: 'template-literal' });
        // A template that initialises a binding (`const position = \`${frame.file}:…\``):
        // when the literal has no variable of its own the edge above lands nowhere, so
        // the binding is a target too.
        const decl: any = p.parent;
        if (from.length && decl?.type === 'VariableDeclarator' && decl.init === p.node && decl.id?.type === 'Identifier' && decl.id.loc)
          passThrough.push({ from, to: ep(decl.id), kind: 'template-literal' });
      },

      // `a + b` — the `+` result has no Jelly var; connect operands to the
      // CONSUMER (declarator binding / assignment target).
      BinaryExpression(p) {
        if (p.node.operator !== '+') return;
        if (p.parent?.type === 'BinaryExpression' && p.parent.operator === '+') return; // inner
        const to = plusConsumer(p, ep);
        if (!to) return;
        const from = flattenPlus(p.node).filter((n: any) => n?.loc).flatMap(operandEndpoints);
        if (from.length) passThrough.push({ from, to, kind: 'plus-concat' });
      },

      // ONE visitor for both assignment bridges — a second `AssignmentExpression`
      // key would silently shadow this one (last key wins in an object literal),
      // taking `plus-assign` out with it.
      AssignmentExpression(p) {
        // `x += a` — connect the RHS operands to the target var.
        if (p.node.operator === '+=' && p.node.left.loc) {
          const from = flattenPlus(p.node.right).filter((n: any) => n?.loc).map(ep);
          if (from.length) passThrough.push({ from, to: ep(p.node.left), kind: 'plus-assign' });
          return;
        }
        // `o.p = x` / `o[k] = x` — the shape with no literal, for a config object
        // built incrementally (`cfg.headers = token`). Jelly writes the value into
        // an ObjectPropertyVar that no variable-to-variable edge reaches, so the
        // object a sink receives whole stayed clean.
        //
        // The target is the ROOT identifier of the assignment target: for
        // `a.b.c = x` it is `a`, because `a.b` usually has no variable of its own
        // and `a` is what a sink downstream actually receives. Coarser, and in the
        // direction the over-approximation contract cuts.
        const left: any = p.node.left;
        if (left?.type !== 'MemberExpression') return;
        let root: any = left.object;
        while (root && root.type === 'MemberExpression') root = root.object;
        if (root?.type !== 'Identifier' || !root.loc) return;
        const right: any = p.node.right;
        if (!right?.loc) return;
        passThrough.push({ from: [ep(right)], to: ep(root), kind: 'property-assign-to-object' });
      },

      // A tainted PROPERTY VALUE taints the object variable. Jelly writes it into
      // an ObjectPropertyVar, which no variable-to-variable edge reaches, and the
      // object variable is what a sink taking the whole object observes
      // (`api.request(config)`) — the shape real code uses.
      ObjectExpression(p) {
        if (!p.node.loc) return;
        const from = p.node.properties
          .filter((pr: any) => pr.type === 'ObjectProperty' && pr.value?.loc)
          .map((pr: any) => ep(pr.value));
        if (from.length > 0) passThrough.push({ from, to: ep(p.node), kind: 'property-to-object' });
      },
      // The array sibling: a tainted ELEMENT taints the array variable. Jelly
      // models the element write as a property, so `arr[0]` read back out carries
      // the taint — but nothing joins the element to the VARIABLE, which is what
      // a sink taking the whole array (or a spread of it) sees.
      ArrayExpression(p) {
        if (!p.node.loc) return;
        const from = p.node.elements
          .filter((e: any) => !!e && e.type !== 'SpreadElement' && !!e.loc)
          .map((e: any) => ep(e));
        if (from.length > 0) passThrough.push({ from, to: ep(p.node), kind: 'element-to-container' });
      },
      // `{ ...x }` / `[ ...x ]` — coarse: the spread source taints the container.
      // (Array spread is modeled by Jelly at element level; this coarse edge also
      // covers object spread, which Jelly only propagates with the objSpread option.)
      SpreadElement(p) {
        const container = p.parentPath?.node;
        if (container?.type !== 'ObjectExpression' && container?.type !== 'ArrayExpression') return;
        if (!p.node.argument.loc || !container.loc) return;
        passThrough.push({ from: [ep(p.node.argument)], to: ep(container), kind: 'spread' });
      },
    });

    // EventEmitter data bridge: `emitter.emit('e', ...args)` and
    // `emitter.on/once/addListener('e', (params) => …)` are wired at RUNTIME by the
    // event name — there is no static call edge — so a value emitted with user
    // input never reaches the listener's sink. Match emit↔listener by event name
    // (and receiver identifier when both are simple), then bridge each emit arg to
    // the listener param by position (and, for an object arg + destructured param,
    // by key). Over-approximation-safe: only ADDS edges, scoped to emitted values.
    {
      const EE_ON = new Set(['on', 'once', 'addListener', 'prependListener', 'prependOnceListener']);
      const isFnNode = (n: any) =>
        n?.type === 'ArrowFunctionExpression' || n?.type === 'FunctionExpression';
      const recvOf = (o: any): string | undefined => (o?.type === 'Identifier' ? o.name : undefined);
      const evOf = (a: any): string | undefined => (a?.type === 'StringLiteral' ? a.value : undefined);
      const emitSites: { recv?: string; event: string; args: any[] }[] = [];
      const onSites: { recv?: string; event: string; params: any[] }[] = [];
      traverse(ast, {
        CallExpression(p) {
          const c: any = p.node.callee;
          if (c.type !== 'MemberExpression' || c.computed || c.property.type !== 'Identifier') return;
          const method = c.property.name;
          const event = evOf(p.node.arguments[0]);
          if (!event) return;
          if (method === 'emit') {
            emitSites.push({ recv: recvOf(c.object), event, args: p.node.arguments.slice(1) });
          } else if (EE_ON.has(method) && isFnNode(p.node.arguments[1])) {
            onSites.push({ recv: recvOf(c.object), event, params: p.node.arguments[1].params ?? [] });
          }
        },
      });
      // `{ key: value }` prop → node, for matching an object emit arg to a
      // destructured listener param by key.
      const objProps = (obj: any): Map<string, any> => {
        const out = new Map<string, any>();
        for (const pr of obj.properties ?? [])
          if (pr.type === 'ObjectProperty' && !pr.computed && pr.value?.loc) {
            const k =
              pr.key?.type === 'Identifier'
                ? pr.key.name
                : pr.key?.type === 'StringLiteral'
                  ? pr.key.value
                  : undefined;
            if (k) out.set(k, pr.value);
          }
        return out;
      };
      const bindingOf = (v: any): any =>
        v?.type === 'Identifier'
          ? v
          : v?.type === 'AssignmentPattern' && v.left?.type === 'Identifier'
            ? v.left
            : undefined;
      for (const e of emitSites)
        for (const o of onSites) {
          if (e.event !== o.event) continue;
          if (e.recv && o.recv && e.recv !== o.recv) continue; // same channel when knowable
          const n = Math.min(e.args.length, o.params.length);
          for (let i = 0; i < n; i++) {
            const arg = e.args[i];
            const param = o.params[i];
            if (!arg?.loc || !param) continue;
            if (param.type === 'Identifier' && param.loc) {
              passThrough.push({ from: [ep(arg)], to: ep(param), kind: 'event-emitter' });
            } else if (param.type === 'ObjectPattern' && arg.type === 'ObjectExpression') {
              const provided = objProps(arg);
              for (const pr of param.properties) {
                if (pr.type !== 'ObjectProperty' || pr.computed) continue;
                const key =
                  pr.key?.type === 'Identifier'
                    ? pr.key.name
                    : pr.key?.type === 'StringLiteral'
                      ? pr.key.value
                      : undefined;
                const bind = bindingOf(pr.value);
                const val = key ? provided.get(key) : undefined;
                if (bind?.loc && val?.loc) passThrough.push({ from: [ep(val)], to: ep(bind), kind: 'event-emitter' });
              }
            }
          }
        }
    }

    // `f(cfg, x)` where `f` writes into a PARAMETER — the argument comes back
    // tainted. Value flow only runs argument -> parameter, so a function that
    // mutates an object it was handed leaves the caller's variable clean in the
    // graph even though at runtime it holds attacker data. Together with
    // `computed-read` this is the prototype-pollution gadget: that bridge carries
    // the taint INTO the callee, this one carries it back OUT to the variable the
    // sink actually receives.
    //
    // Two passes, because a call can precede the declaration it resolves to
    // (hoisting), and the mutated-parameter set is only known once the body is
    // walked. Restricted to functions DECLARED IN THIS FILE: cross-file would need
    // the import graph, and the endpoints resolve per file anyway.
    {
      /** function name -> indices of parameters written into by its body. */
      const mutatedParams = new Map<string, { idx: Set<number>; params: any[] }>();
      const noteFunction = (name: string | undefined, fn: any): void => {
        if (!name || !fn?.params?.length) return;
        const names = new Map<string, number>();
        fn.params.forEach((prm: any, i: number) => {
          if (prm?.type === 'Identifier') names.set(prm.name, i);
        });
        if (names.size === 0) return;
        const idx = new Set<number>();
        // Walk the body for `p[...] = …` / `p.x = …` whose ROOT is a parameter.
        // Also counts a nested call passing the parameter on (`merge(target[k], v)`),
        // which is how a recursive merge reaches deeper levels.
        const visit = (node: any): void => {
          if (!node || typeof node !== 'object') return;
          if (Array.isArray(node)) { for (const c of node) visit(c); return; }
          if (node.type === 'AssignmentExpression' && node.left?.type === 'MemberExpression') {
            let root: any = node.left;
            while (root?.type === 'MemberExpression') root = root.object;
            const i = root?.type === 'Identifier' ? names.get(root.name) : undefined;
            if (i !== undefined) idx.add(i);
          }
          for (const k of Object.keys(node)) {
            if (k === 'loc' || k === 'leadingComments' || k === 'trailingComments') continue;
            visit(node[k]);
          }
        };
        visit(fn.body);
        if (idx.size > 0) mutatedParams.set(name, { idx, params: fn.params });
      };

      traverse(ast, {
        FunctionDeclaration(p) { noteFunction(p.node.id?.name, p.node); },
        VariableDeclarator(p) {
          const init: any = p.node.init;
          if (p.node.id?.type !== 'Identifier') return;
          if (init?.type === 'FunctionExpression' || init?.type === 'ArrowFunctionExpression')
            noteFunction(p.node.id.name, init);
        },
      });

      if (mutatedParams.size > 0)
        traverse(ast, {
          CallExpression(p) {
            const callee: any = p.node.callee;
            if (callee?.type !== 'Identifier') return;
            const info = mutatedParams.get(callee.name);
            if (!info) return;
            for (const i of info.idx) {
              const arg: any = p.node.arguments[i];
              const prm: any = info.params[i];
              if (!arg?.loc || !prm?.loc) continue;
              // The parameter's own binding is what the in-body assignment tainted
              // (via `property-assign-to-object`); hand that taint to the argument.
              passThrough.push({ from: [ep(prm)], to: ep(arg), kind: 'param-mutation' });
            }
          },
        });
    }

    // Auto sink-alias discovery + call collection (deferred resolution below).
    if (autoSinkAlias) {
      // Pass A — package bindings: default/namespace imports, and instances
      // (`const api = axios.create(...)`) that forward to the same package.
      const pkgOf = new Map<string, string>();
      const importedNames = new Set<string>();
      const instanceCandidates: { name: string; base: string }[] = [];
      traverse(ast, {
        ImportDeclaration(p) {
          const src = p.node.source.value;
          if (typeof src !== 'string') return;
          for (const s of p.node.specifiers) {
            importedNames.add(s.local.name);
            if (s.type === 'ImportDefaultSpecifier' || s.type === 'ImportNamespaceSpecifier')
              pkgOf.set(s.local.name, src);
          }
        },
        VariableDeclarator(p) {
          const init = p.node.init;
          if (
            p.node.id.type === 'Identifier' &&
            init?.type === 'CallExpression' &&
            init.callee.type === 'MemberExpression' &&
            !init.callee.computed &&
            init.callee.property.type === 'Identifier' &&
            INSTANCE_FACTORIES.has(init.callee.property.name) &&
            init.callee.object.type === 'Identifier'
          )
            instanceCandidates.push({ name: p.node.id.name, base: init.callee.object.name });
        },
      });
      for (const c of instanceCandidates) {
        const pkg = pkgOf.get(c.base);
        if (pkg) pkgOf.set(c.name, pkg);
      }

      // A `{ key: <pkgBinding>.<method> }` object literal → the detached-method map
      // (key → package+method). Undefined when no property is a detached method.
      const detachedMapOf = (obj: any): WrapperMethodMap | undefined => {
        if (obj?.type !== 'ObjectExpression') return undefined;
        let m: WrapperMethodMap | undefined;
        for (const prop of obj.properties) {
          if (prop.type !== 'ObjectProperty' || prop.computed) continue;
          const key =
            prop.key?.type === 'Identifier'
              ? prop.key.name
              : prop.key?.type === 'StringLiteral'
                ? prop.key.value
                : undefined;
          const v = prop.value;
          if (
            key &&
            v?.type === 'MemberExpression' &&
            !v.computed &&
            v.property.type === 'Identifier' &&
            v.object.type === 'Identifier'
          ) {
            const pkg = pkgOf.get(v.object.name);
            if (pkg) (m ??= new Map()).set(key, { package: pkg, method: v.property.name });
          }
        }
        return m;
      };

      // Pass B — discover wrapper factories/objects (global) + factory-var
      // bindings and wrapper call sites (per file, resolved after the loop).
      const varToFactory = new Map<string, string>();
      const varToObject = new Map<string, WrapperMethodMap>();
      const localWrapperNames = new Set<string>();
      const calls: PerFileAuto['calls'] = [];
      traverse(ast, {
        ReturnStatement(p) {
          const m = detachedMapOf(p.node.argument);
          if (!m) return;
          const fnName = enclosingFunctionName(p);
          if (fnName) {
            wrapperFactories.set(fnName, m);
            localWrapperNames.add(fnName);
          }
        },
        VariableDeclarator(p) {
          if (p.node.id.type !== 'Identifier') return;
          const name = p.node.id.name;
          const init = p.node.init;
          // const OBJ = { get: ax.get } — a wrapper object (same-file).
          const objMap = detachedMapOf(init);
          if (objMap) {
            varToObject.set(name, objMap);
            localWrapperNames.add(name);
            return;
          }
          // const F = (…) => ({ get: ax.get }) — arrow factory, implicit-return object.
          if (init && (init.type === 'ArrowFunctionExpression' || init.type === 'FunctionExpression')) {
            const bodyMap = init.body?.type === 'ObjectExpression' ? detachedMapOf(init.body) : undefined;
            if (bodyMap) {
              wrapperFactories.set(name, bodyMap);
              localWrapperNames.add(name);
              return;
            }
          }
          // const V = Factory(...) — a receiver bound to a (possibly-)factory call.
          if (init?.type === 'CallExpression' && init.callee.type === 'Identifier')
            varToFactory.set(name, init.callee.name);
        },
        CallExpression(p) {
          const callee = p.node.callee;
          if (callee.type !== 'MemberExpression' || callee.computed || callee.property.type !== 'Identifier')
            return;
          const recv = callee.object;
          let recvKind: 'call' | 'ident' | undefined;
          let recvName: string | undefined;
          if (recv.type === 'CallExpression' && recv.callee.type === 'Identifier') {
            recvKind = 'call';
            recvName = recv.callee.name;
          } else if (recv.type === 'Identifier') {
            recvKind = 'ident';
            recvName = recv.name;
          }
          if (!recvKind || !recvName || !p.node.loc) return;
          const args = p.node.arguments
            .map((a: any, i: number) =>
              a?.loc
                ? { index: i, line: a.loc.start.line, col: a.loc.start.column + 1, name: a.type === 'Identifier' ? a.name : undefined }
                : null,
            )
            .filter((x: unknown): x is { index: number; line: number; col: number; name?: string } => x !== null);
          calls.push({
            method: callee.property.name,
            recvKind,
            recvName,
            line: p.node.loc.start.line,
            col: p.node.loc.start.column + 1,
            args,
          });
        },
      });
      perFileAuto.push({ file, varToFactory, varToObject, importedNames, localWrapperNames, calls });
    }
    if (settersToState.size) settersByFile.set(file, settersToState);
    if (factoryBindings.size) {
      const exported = exportedNamesOf(ast, factoryBindings);
      if (exported.size) exportedFactories.set(path.resolve(file), exported);
    }
  }

  // Join the imported-factory calls with the exporting module's factory bindings.
  for (const c of importedFactoryCalls) {
    const target = resolveRelativeModule(path.dirname(c.file), c.specifier, exportedFactories);
    const fac = target?.get(c.importedName);
    if (fac) returnedSinkHits.push({ file: c.file, line: c.line, col: c.col, factory: fac, args: c.args });
  }

  // Deferred auto sink-alias resolution: a call goes through a wrapper when its
  // receiver is a factory call (`Factory(...).m()`) or a same-file variable bound
  // to one / to a wrapper object. Factory names are matched only when local or
  // imported in that file (kills same-name collisions with unrelated functions).
  if (autoSinkAlias) {
    for (const pf of perFileAuto) {
      for (const c of pf.calls) {
        let mmap: WrapperMethodMap | undefined;
        if (c.recvKind === 'call') {
          if (
            wrapperFactories.has(c.recvName) &&
            (pf.localWrapperNames.has(c.recvName) || pf.importedNames.has(c.recvName))
          )
            mmap = wrapperFactories.get(c.recvName);
        } else {
          const fac = pf.varToFactory.get(c.recvName);
          if (fac && wrapperFactories.has(fac) && (pf.localWrapperNames.has(fac) || pf.importedNames.has(fac)))
            mmap = wrapperFactories.get(fac);
          else mmap = pf.varToObject.get(c.recvName);
        }
        const target = mmap?.get(c.method);
        if (!target) continue;
        autoSinkAliasHits.push({
          file: pf.file,
          line: c.line,
          col: c.col,
          package: target.package,
          method: target.method,
          via: c.recvName,
          args: c.args,
        });
      }
    }
  }

  // Props bridge (react-prop): a render site and the component it renders
  // usually live in different files, so this runs once every file is known,
  // through the framework scan's own component resolver. Best-effort: a resolver
  // failure costs the bridge, never the pass.
  if (renderSites.length > 0) {
    await withComponentResolver(appFiles, opts.projectPath, async (resolver) => {
      const readsByComponent = new Map<any, Map<string, EndpointRef[]>>();
      for (const site of renderSites) {
        const comp =
          site.kind === 'call'
            ? await resolver.renderCall(site.file, site.call)
            : // A `<C .../>` element: try a call-bound component (dynamic/lazy/memo)
              // first, then a plain local/relatively-imported one.
              (await resolver.callResultElement(site.file, site.name)) ??
              (await resolver.localElement(site.file, site.name));
        if (!comp) continue;
        let reads = readsByComponent.get(comp.node);
        if (!reads) readsByComponent.set(comp.node, (reads = propReadTargets(comp.file, comp.node)));
        for (const { key, value } of site.pairs) {
          // CALLBACK prop (child→parent data flow): `<Editor onChange={cb}/>`, and
          // inside Editor `onChange(x)`. React invokes the parent's `cb` with the
          // child's argument, an edge Jelly does not model. Bridge the child's
          // invocation arg to the parent callback's PARAM (the inverse of the
          // data-prop bridge below). The rest of the chain — cb's param → setState
          // → the value prop of another child → sink — is already covered.
          const cbParams: any[] | null =
            value?.type === 'ArrowFunctionExpression' || value?.type === 'FunctionExpression'
              ? (value.params ?? [])
              : null;
          if (cbParams && cbParams.length > 0) {
            const bindingNames = new Set(
              (reads.get(key) ?? []).map((t) => t.name).filter((n): n is string => !!n),
            );
            const propsParam =
              comp.node.params?.[0]?.type === 'Identifier' ? comp.node.params[0].name : undefined;
            const argLists: any[][] = [];
            walkNodes(comp.node, (n: any) => {
              if (n?.type !== 'CallExpression' && n?.type !== 'OptionalCallExpression') return;
              const c = n.callee;
              const isPropCall =
                (c?.type === 'Identifier' && bindingNames.has(c.name)) ||
                (c?.type === 'MemberExpression' &&
                  !c.computed &&
                  c.property?.type === 'Identifier' &&
                  c.property.name === key &&
                  c.object?.type === 'Identifier' &&
                  (c.object.name === propsParam || bindingNames.has(c.object.name)));
              if (isPropCall) argLists.push(n.arguments ?? []);
            });
            // The parent callback is an uncalled arrow, so its param never
            // materializes a var — bridging to the param lands on the arrow
            // (dead-end). The dominant shape is "lift state up":
            // `(v) => setState(v)`, so bridge the child's arg DIRECTLY to the
            // STATE the callback sets (via the render-site file's useState setters),
            // bypassing the inert param + setter. Falls back to the param when the
            // callback does not simply forward into a setter.
            const setters = settersByFile.get(site.file);
            const stateTargets: EndpointRef[] = [];
            for (const param of cbParams) {
              if (param?.type !== 'Identifier') continue;
              walkNodes(value.body, (n: any) => {
                if (n?.type !== 'CallExpression') return;
                const setterName = n.callee?.type === 'Identifier' ? n.callee.name : undefined;
                const st = setterName ? setters?.get(setterName) : undefined;
                if (!st) return;
                // an argument that references the callback param
                const usesParam = (n.arguments ?? []).some(
                  (a: any) => a?.type === 'Identifier' && a.name === param.name,
                );
                if (usesParam)
                  stateTargets.push({
                    file: site.file,
                    line: st.stateLine,
                    col: st.stateCol,
                    name: st.stateName,
                  });
              });
            }
            const from = (arg: any): EndpointRef => ({
              file: comp.file,
              line: arg.loc.start.line,
              col: arg.loc.start.column + 1,
              ...(arg.type === 'Identifier' ? { name: arg.name } : {}),
            });
            for (const args of argLists)
              for (let i = 0; i < Math.min(args.length, cbParams.length); i++) {
                const arg = args[i];
                const param = cbParams[i];
                if (!arg?.loc) continue;
                if (stateTargets.length > 0) {
                  for (const to of stateTargets) passThrough.push({ from: [from(arg)], to, kind: 'react-prop' });
                } else if (param?.type === 'Identifier' && param.loc) {
                  passThrough.push({
                    from: [from(arg)],
                    to: { file: site.file, line: param.loc.start.line, col: param.loc.start.column + 1, name: param.name },
                    kind: 'react-prop',
                  });
                }
              }
            continue; // handled as a callback prop
          }
          // DATA prop (parent→child): the value flows into the child's param binding.
          const targets = reads.get(key);
          if (!targets?.length || !value?.loc || isConstantNode(value)) continue;
          const from: EndpointRef = {
            file: site.file,
            line: value.loc.start.line,
            col: value.loc.start.column + 1,
            ...(value.type === 'Identifier' ? { name: value.name } : {}),
          };
          for (const to of targets) passThrough.push({ from: [from], to, kind: 'react-prop' });
        }
      }
    }).catch(() => undefined);
  }

  // The storage bridge: a value written under a LITERAL key flows to every read
  // of that key in the same store. Ordinary taint — what it carries is whatever
  // reached the write; a read no write matches (or a computed key) gets no edge
  // and stays a stored-tier source only.
  const siteOf = (a: StorageAccess): string =>
    `${opts.projectPath ? toReportPath(a.file, opts.projectPath) : path.basename(a.file)}:${a.line}`;
  for (const r of storageReads) {
    for (const w of storageWrites) {
      if (w.store !== r.store || w.key !== r.key) continue;
      passThrough.push({
        from: [w.ref],
        to: r.ref,
        kind: 'storage-key',
        note: `stored under '${r.key}' (${r.store}) at ${siteOf(w)}, read at ${siteOf(r)}`,
      });
    }
  }

  return {
    hits,
    bridges,
    passThrough,
    promiseBridges,
    sinkAliasHits,
    autoSinkAliasHits,
    returnedSinkHits,
    domXssHits,
    rnSinkHits,
    pipeSinkCalls,
    skippedFiles,
    ...(storageHits.length ? { storageHits } : {}),
  };
}

/** A render site the props bridge resolves after the per-file loop. */
type RenderSite =
  | { file: string; kind: 'call'; call: any; pairs: PropPair[] }
  | { file: string; kind: 'jsx'; name: string; pairs: PropPair[] };

/** One prop handed to a render: its name and the value expression. */
interface PropPair {
  key: string;
  value: any;
}

/** `(0, f)` → `f`: the compiled call-without-`this` guard. */
function unwrapSequence(n: any): any {
  let x = n;
  while (x?.type === 'SequenceExpression') x = x.expressions?.[x.expressions.length - 1];
  return x;
}

/** `o.k` / `o["k"]` → `k`. */
function memberKeyOf(m: any): string | undefined {
  if (!m.computed && m.property?.type === 'Identifier') return m.property.name;
  if (m.computed && m.property?.type === 'StringLiteral') return m.property.value;
  return undefined;
}

/** `{ k: v }` / `{ k }` / `{ "k": v }` → the (name, value) pairs; spreads and computed keys skipped. */
function objectPropPairs(obj: any): PropPair[] {
  const out: PropPair[] = [];
  for (const p of obj.properties ?? []) {
    if (p?.type !== 'ObjectProperty') continue;
    const key = !p.computed && p.key?.type === 'Identifier' ? p.key.name : p.key?.type === 'StringLiteral' ? p.key.value : undefined;
    if (key) out.push({ key, value: p.value });
  }
  return out;
}

/** `<C k={v} />` → the (name, value) pairs; spreads and string-literal attributes skipped. */
function jsxPropPairs(attrs: any[]): PropPair[] {
  const out: PropPair[] = [];
  for (const a of attrs ?? []) {
    if (a?.type !== 'JSXAttribute' || a.name?.type !== 'JSXIdentifier') continue;
    const v = a.value?.type === 'JSXExpressionContainer' ? a.value.expression : undefined;
    if (v && v.type !== 'JSXEmptyExpression') out.push({ key: a.name.name, value: v });
  }
  return out;
}

/**
 * A value with no variable of its own — resolving it BY LOCATION would land on
 * the nearest variable on the line, i.e. on something else. Never bridged.
 */
function isConstantNode(n: any): boolean {
  switch (n?.type) {
    case 'StringLiteral':
    case 'NumericLiteral':
    case 'BooleanLiteral':
    case 'NullLiteral':
    case 'BigIntLiteral':
    case 'RegExpLiteral':
      return true;
    case 'TemplateLiteral':
      return (n.expressions ?? []).length === 0;
    case 'ArrayExpression':
      return (n.elements ?? []).length === 0;
    case 'ObjectExpression':
      return (n.properties ?? []).length === 0;
    case 'Identifier':
      return n.name === 'undefined';
    default:
      return false;
  }
}

/** The initial state value: `useState(v)` → `v`; a lazy `useState(() => v)` → `v`. */
function stateInitValue(arg: any): any {
  if (arg?.type !== 'ArrowFunctionExpression' && arg?.type !== 'FunctionExpression') return arg;
  if (arg.body?.type !== 'BlockStatement') return arg.body;
  return (arg.body.body ?? []).find((s: any) => s.type === 'ReturnStatement')?.argument;
}

/** babel's `_slicedToArray(x, n)` (plain or runtime `(0, _slicedToArray2.default)`) and tslib's `__read(x, n)`. */
function isArrayUnpackHelper(callee: any): boolean {
  const c = unwrapSequence(callee);
  if (c?.type === 'Identifier') return /^_?(slicedToArray|__read)\d*$/.test(c.name) || c.name === '__read';
  if (c?.type === 'MemberExpression' && c.object?.type === 'Identifier')
    return /^_slicedToArray\d*$/.test(c.object.name);
  return false;
}

/**
 * The (useState call, state binding, setter name) triples of ONE compiled
 * declaration: `var _s = useState(v), x = _s[0], setX = _s[1]`, optionally
 * through `_s2 = _slicedToArray(_s, 2)` / `__read(useState(v), 2)`.
 */
function compiledStatePairs(decls: any[]): { call: any; state: any; setter?: string }[] {
  const holders = new Map<string, any>(); // holder name → the useState call
  const slots = new Map<string, { state?: any; setter?: string }>();
  const isUseStateCall = (n: any) => n?.type === 'CallExpression' && isUseStateCallee(n.callee);
  for (const d of decls ?? []) {
    if (d?.id?.type !== 'Identifier' || !d.init) continue;
    const init = unwrapSequence(d.init);
    if (isUseStateCall(init)) {
      holders.set(d.id.name, init);
    } else if (init?.type === 'CallExpression' && isArrayUnpackHelper(init.callee)) {
      const a0 = init.arguments?.[0];
      const call = a0?.type === 'Identifier' ? holders.get(a0.name) : isUseStateCall(a0) ? a0 : undefined;
      if (call) holders.set(d.id.name, call);
    } else if (
      init?.type === 'MemberExpression' &&
      init.computed &&
      init.object?.type === 'Identifier' &&
      holders.has(init.object.name) &&
      init.property?.type === 'NumericLiteral' &&
      d.id.loc
    ) {
      const slot = slots.get(init.object.name) ?? {};
      if (init.property.value === 0) slot.state = d.id;
      else if (init.property.value === 1) slot.setter = d.id.name;
      slots.set(init.object.name, slot);
    }
  }
  const out: { call: any; state: any; setter?: string }[] = [];
  for (const [holder, slot] of slots) {
    if (slot.state) out.push({ call: holders.get(holder), state: slot.state, ...(slot.setter ? { setter: slot.setter } : {}) });
  }
  return out;
}

/**
 * Where a component BINDS each of its props: `{ p }` / `{ p: alias = d }` in its
 * parameter, `var p = _ref.p` (babel's lowering of that pattern), or
 * `const { p } = props`. Keyed by prop name — the props bridge pairs by NAME.
 * A bare `props.p` read inside an expression is deliberately not a target: it has
 * no binding, and resolving it by location could land on `props` itself.
 */
function propReadTargets(file: string, fn: any): Map<string, EndpointRef[]> {
  const out = new Map<string, EndpointRef[]>();
  const add = (key: string, id: any): void => {
    if (!id?.loc) return;
    const list = out.get(key) ?? [];
    list.push({ file, line: id.loc.start.line, col: id.loc.start.column + 1, name: id.name });
    out.set(key, list);
  };
  const bindPattern = (pat: any): void => {
    for (const p of pat?.properties ?? []) {
      if (p?.type !== 'ObjectProperty') continue;
      const key = !p.computed && p.key?.type === 'Identifier' ? p.key.name : p.key?.type === 'StringLiteral' ? p.key.value : undefined;
      const v = p.value?.type === 'AssignmentPattern' ? p.value.left : p.value;
      if (key && v?.type === 'Identifier') add(key, v);
    }
  };
  const raw = fn?.params?.[0];
  const param = raw?.type === 'AssignmentPattern' ? raw.left : raw;
  if (param?.type === 'ObjectPattern') {
    bindPattern(param);
    return out;
  }
  if (param?.type !== 'Identifier') return out;
  const propsName = param.name;
  const visit = (n: any): void => {
    if (!n || typeof n !== 'object') return;
    if (n.type === 'VariableDeclarator' && n.init) {
      const init = n.init;
      if (
        n.id?.type === 'Identifier' &&
        (init.type === 'MemberExpression' || init.type === 'OptionalMemberExpression') &&
        init.object?.type === 'Identifier' &&
        init.object.name === propsName
      ) {
        const key = memberKeyOf(init);
        if (key) add(key, n.id);
      } else if (n.id?.type === 'ObjectPattern' && init.type === 'Identifier' && init.name === propsName) {
        bindPattern(n.id);
      }
    }
    for (const k of Object.keys(n)) {
      if (k === 'loc' || k === 'leadingComments' || k === 'trailingComments' || k === 'innerComments') continue;
      const c = n[k];
      if (Array.isArray(c)) for (const x of c) visit(x);
      else if (c && typeof c === 'object' && typeof c.type === 'string') visit(c);
    }
  };
  visit(fn.body);
  return out;
}

/** Flatten a nested `a + b + c` chain into its leaf operand nodes. */
function flattenPlus(node: any): any[] {
  if (node?.type === 'BinaryExpression' && node.operator === '+') {
    return [...flattenPlus(node.left), ...flattenPlus(node.right)];
  }
  return [node];
}

/** The consumer var of a `+` expression: a `const x = …` binding or `x = …` target. */
function plusConsumer(p: any, ep: (n: any) => EndpointRef): EndpointRef | undefined {
  let parent = p.parentPath;
  while (parent?.node?.type === 'BinaryExpression' && parent.node.operator === '+') {
    parent = parent.parentPath;
  }
  const pn = parent?.node;
  if (!pn) return undefined;
  if (pn.type === 'VariableDeclarator' && pn.id?.type === 'Identifier' && pn.id.loc) return ep(pn.id);
  if (pn.type === 'AssignmentExpression' && pn.operator === '=' && pn.left?.loc) return ep(pn.left);
  return undefined;
}

/** Match per-spec custom sources against a set of candidate vars-by-location. */
export function customSourceHits(sources: CustomTaintSource[] | undefined): CustomTaintSource[] {
  return sources ?? [];
}

function isUseStateCallee(callee: unknown): boolean {
  return isUseState(callee as { type: string });
}

function isUseState(node: { type: string; name?: string; property?: { type: string; name?: string } } | undefined): boolean {
  if (!node) return false;
  // `(0, _react.useState)(…)` — the compiled call-without-`this` guard.
  if (node.type === 'SequenceExpression') return isUseState(unwrapSequence(node));
  if (node.type === 'Identifier') return node.name === 'useState';
  if (node.type === 'MemberExpression')
    return node.property?.type === 'Identifier' && node.property?.name === 'useState';
  return false;
}

/** True for `route`, `props.route`, `this.props.route`, `useRoute()`. */
function isRouteObject(obj: {
  type: string;
  name?: string;
  property?: { type: string; name?: string };
  callee?: { type: string; name?: string };
}): boolean {
  if (obj.type === 'Identifier') return obj.name === 'route';
  if (obj.type === 'MemberExpression') return obj.property?.type === 'Identifier' && obj.property?.name === 'route';
  if (obj.type === 'CallExpression') return obj.callee?.type === 'Identifier' && obj.callee?.name === 'useRoute';
  return false;
}
