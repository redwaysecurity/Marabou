/**
 * Taint (data-flow) dimension — "does user input reach the vulnerable API's
 * argument?" — layered on top of Marabou's call-graph reachability.
 *
 * OVER-APPROXIMATION CONTRACT (same as the rest of Marabou): taint only ever
 * RAISES confidence, never lowers a verdict. `reaches` strengthens a finding;
 * `no-path` is NOT a safety proof (the analysis is flow-insensitive, has no
 * sanitizer model, and app-only scope does not trace inside dependencies) — it
 * means "no static data-flow path from a KNOWN user-input source was found".
 * Any failure or ambiguity is `unknown`, never silently "safe".
 */

import type { DefinitionFlowLayer, TechniqueDescriptor, ValueFlowLayer } from '../../core/flow-graph.js';

/** A user-input source located in the app (a data-flow origin). */
export interface TaintSourceHit {
  /** Human description, e.g. "TextInput onChangeText → state 'avatarUrl'". */
  label: string;
  /** Taxonomy id, e.g. 'react-native:text-input', 'react-native:route-params', 'custom'. */
  taxonomy: string;
  /** Absolute file path. */
  file: string;
  /** 1-based line of the source binding/expression. */
  line: number;
  /** 1-based column. */
  col: number;
  /** Identifier name, when the source is a named binding. */
  name?: string;
  /**
   * How to resolve this hit to a value-flow var. Default (absent): by loc+name
   * (an identifier binding). `'call'`: anchor on the CallExpression RESULT var at
   * (line, col) — used when a bare handler param (which Jelly gives no flow var)
   * is passed DIRECTLY into a call, so the call result carries the taint.
   */
  anchor?: 'call';
  /**
   * The AST node type of a NAMELESS hit (`MemberExpression`, `AwaitExpression`), when
   * the hit must resolve to that very node: `this.responseText` and its `this`
   * start at the same column, and "nearest column" alone cannot tell them apart.
   */
  nodeType?: string;
}

/** One hop in a source→sink data-flow path. */
export interface TaintPathNode {
  label: string;
  /** Display path (relative to project when possible). */
  file: string;
  line: number;
  col: number;
  /**
   * The enclosing call this value is submitted to, rendered from source — e.g.
   * `handleAvatarRequest(avatarUrl)` or `contentClient.get(url)`. Present when the
   * node is an argument of a call/`new` (resolved from the AST); absent for nodes
   * that aren't (assignment targets, modeled bridges). The UI shows this in place
   * of the bare variable `label` when available.
   */
  call?: string;
  /**
   * 1-based line of `call` — where the value is USED, as opposed to `line`,
   * which is where its variable is DECLARED. Jelly keeps ONE variable per
   * binding, anchored on the declaration node, so a hop for `let cfg;` on line 9
   * that is read by `load(cfg)` on line 16 reports `line: 9` and `callLine: 16`.
   * Without this the renderers paired the declaration line with the use's
   * text, which read as a wrong hop. Additive: absent on rows written before it
   * existed, and whenever `call` is. Mirrors `EvidenceStep.callLine`.
   */
  callLine?: number;
  /** 1-based column of `call`. */
  callCol?: number;
  /**
   * Set when the incoming edge to this node is a synthetic (modeled) bridge.
   *
   * Deliberately still the COARSE family: both renderers are keyed on these
   * three values and this shape is persisted as JSONB. See `technique` for
   * which construct it actually was.
   */
  bridge?: 'string-method' | 'react-state' | 'promise';
  /**
   * The specific construct the bridge stands in for (`template-literal`,
   * `promise-resolve`, …). Additive: absent on rows written before it existed,
   * and on hops whose incoming edge is Jelly's own.
   */
  technique?: BridgeTechnique;
  /** What the modelled hop is, in words, when the technique carries a detail (the storage key and both sites). */
  note?: string;
}

/**
 * - `reaches`  : a data-flow path from a user-input source to the sink argument.
 * - `no-path`  : sources exist but none reach the sink (NOT a safety proof).
 * - `unknown`  : no source identified, sink unresolved, or the analysis failed.
 */
export type TaintStatus = 'reaches' | 'no-path' | 'unknown';

/** A source snippet around a call site (mirrors the report's CodeSnippet). */
export interface TaintCodeSnippet {
  file: string;
  /** 1-based line of the vulnerable call (highlighted). */
  focusLine: number;
  /** 1-based line number of `lines[0]`. */
  startLine: number;
  lines: string[];
}

/** One vulnerable call site reached by user input, with its data-flow path. */
export interface TaintSinkHit {
  /** Display path of the vulnerable call site. */
  file: string;
  line: number;
  /** Callee label, e.g. "contentClient.get()". */
  label: string;
  /** Data-flow path: user-input source → this sink. */
  path: TaintPathNode[];
  /** Source snippet at this sink's call site (attached after the taint pass). */
  code?: TaintCodeSnippet;
  /** Execution runtime of the sink (web meta-frameworks): `client` | `server`. */
  runtime?: 'client' | 'server' | 'unknown';
}

/** Taint conclusion for one advisory (aggregated over its sink call sites). */
export interface TaintFindingInfo {
  status: TaintStatus;
  /** Labels of the user-input sources considered. */
  sources: string[];
  /**
   * EVERY vulnerable call site reached by user input (not just the first). A
   * finding can have several — some genuinely unguarded, some sanitized; Marabou
   * reports all of them (no sanitizer model) and leaves the guard call to triage.
   */
  sinks?: TaintSinkHit[];
  /**
   * Representative data-flow path (the first sink's path), kept for compatibility
   * and compact display. Prefer `sinks` to see every reached call site.
   */
  path?: TaintPathNode[];
  reason: string;
  /**
   * `'stored'`: the sink is reached ONLY from stored data (localStorage /
   * sessionStorage, opt-in `storageSources`) — second-order input whose attacker
   * control depends on who could write the store. Such a finding is NOT confirmed
   * (`confirmed.ts#isConfirmed`). Absent for every other result.
   */
  trust?: 'stored';
  /**
   * ADDITIVE, review level: sinks of this finding that only STORED data reaches
   * (localStorage / sessionStorage), when ordinary sources already reach others.
   * Every other field is exactly what it is without the stored tier; these sinks
   * are never part of `sinks`, never confirm anything and count toward no exit code.
   */
  reviewSinks?: TaintSinkHit[];
  /** The stored sources behind `reviewSinks`. */
  reviewSources?: string[];
}

/** Result of a taint analysis pass over an app. */
/** A reaching built-in RN sink class → its synthetic-finding info. */
export interface RnSinkFinding {
  kind: 'webview-inject' | 'open-url' | 'web-navigation';
  info: TaintFindingInfo;
}

export interface TaintAnalysisResult {
  /** advisoryId → taint info. A missing key means the advisory was not analyzed. */
  perAdvisory: Record<string, TaintFindingInfo>;
  /**
   * Built-in DOM-XSS result (web only): user input reaching a DOM sink
   * (`innerHTML`/`dangerouslySetInnerHTML`/`eval`/`document.write`). Not tied to a
   * CVE'd package — surfaced as a spec-less finding. Present only when it reaches.
   */
  domXss?: TaintFindingInfo;
  /**
   * Built-in REACT-NATIVE spec-less sinks (the RN analog of `domXss`): user input
   * reaching a WebView JS-injection (`injectJavaScript`/`injectedJavaScript`) or an
   * untrusted URL open (`Linking.openURL`/`InAppBrowser.open`). Present per reaching
   * sink CLASS. Not tied to a CVE'd package — surfaced as spec-less findings.
   */
  rnSinks?: RnSinkFinding[];
  /** Every user-input source detected in the app source. */
  sourcesDetected: TaintSourceHit[];
  /** Detected sources that did not map to a value-flow var (a mapping gap). */
  sourcesUnresolved?: number;
  /** App files that could not be parsed for sources (surfaced, not silent). */
  filesSkipped?: number;
  /**
   * The value-flow solve hit its time budget and returned a PARTIAL graph
   * (surfaced, not silent): some flows may be unexplored, so `reaches`/confirmed
   * are a lower bound — never a false verdict (taint only raises confidence).
   */
  truncated?: boolean;
  /** Engine-level failure: callers must treat every advisory as `unknown`. */
  error?: string;
  /**
   * Which value-flow engine actually built the graph. PROVENANCE, and the only
   * way to tell a run that consumed pass 1's graph from one that silently fell
   * back to solving its own — the two agree on this fixture and diverge in cost
   * and scope everywhere else, so "it passed" is not evidence the intended
   * engine ran.
   */
  backend?: TaintBackend;
  /**
   * The VALUE layer of the enriched flow graph, when `flowGraph` was requested:
   * a bounded subgraph around the chains that actually reached a sink, in which
   * every edge says whether Jelly solved it or a Marabou bridge asserts it.
   */
  flowLayer?: ValueFlowLayer;
  /**
   * The DEFINITION layer: the reached traces re-read from the program text — one
   * node per definition, one labelled transformation per edge, in order. Built
   * on every backend (it is AST-derived), when `flowGraph` was requested.
   */
  definitionLayer?: DefinitionFlowLayer;
  /** Technique id → descriptor, for the layers above. A dictionary, so the
   *  explanatory prose is stored once rather than on every edge. */
  techniques?: Record<string, TechniqueDescriptor>;
}

/**
 * The value-flow engines. The SCOPE selects between them, not the user
 * (`analyze.ts`): a prebuilt graph (`fused`, `dataflow`) wins outright, then a
 * deep scope forces `jelly`, and only an app-only scope can be served by the
 * in-house def-use graph.
 */
export type TaintBackend = 'fused' | 'dataflow' | 'jelly' | 'inhouse';

/** Per-advisory input to the taint pass: sink locations + optional custom sources. */
export interface TaintAdvisoryInput {
  advisoryId: string;
  /** Jelly match locations ("absPath:sl:sc:el:ec") — the vulnerable call sites. */
  matchLocs: string[];
  /**
   * The spec's `apiPattern`(s). Used to drop sink sites whose call shape can't be
   * the vulnerable API (e.g. a `.get()` call for a spec whose only method is
   * `.append`) — spurious matches that Jelly's approximate interpretation
   * (`--approx`) attributes to unrelated receivers. Empty → no shape filtering.
   */
  apiPatterns?: string[];
  /** Optional per-spec source overrides (augment the built-in taxonomy). */
  sources?: CustomTaintSource[];
  /** Optional app-local wrapper methods that forward user input to the API. */
  sinkAliases?: SinkAliasInput[];
  /** Optional hook/factory calls whose RETURNED value is the vulnerable callable. */
  returnedSinks?: ReturnedSinkInput[];
}

/**
 * A hook/factory whose RETURNED value is the vulnerable callable — the sink is a
 * call of the returned binding, not the factory call. E.g. `const nav = useNavigate();
 * nav(userInput)`. The taint pass binds the returned variable and anchors a sink on
 * its calls' `arg`-th argument. Only ADDS sinks (over-approximation-safe).
 */
export interface ReturnedSinkInput {
  /** Factory/hook name matched on `const x = factory()` (incl. compiled interop). */
  factory: string;
  /** Which argument of the returned callable carries user input (0-based). Default 0. */
  arg?: number;
}

/**
 * An app-local wrapper method that forwards its argument to the vulnerable API
 * (e.g. `Api(baseURL).GET(url)` → `axios.get(url)`). The taint pass anchors an
 * extra sink on the wrapper call's `arg`-th argument. Only ADDS sinks.
 */
export interface SinkAliasInput {
  /** Method matched on `<receiver>.<method>(...)` in app code. */
  method: string;
  /** Which argument carries the tainted value (0-based). Default 0. */
  arg?: number;
  /** Optional: restrict to this receiver identifier (e.g. `Api`). */
  receiver?: string;
  /** Optional: restrict to a file basename/suffix. */
  file?: string;
}

/** A per-spec source override (pins an exact user-input origin by name/location). */
export interface CustomTaintSource {
  /** File basename or path suffix to scope the match (optional). */
  file?: string;
  /** 1-based line to disambiguate (optional). */
  line?: number;
  /** Identifier/parameter name to treat as a user-input source. */
  identifier?: string;
  /** Human label (optional). */
  label?: string;
}

/** A reference to a value in the source: resolved to a Jelly var by name (if an
 * identifier) or by location (line + nearest column). */
export interface EndpointRef {
  file: string;
  line: number;
  col: number;
  /** Identifier name, when the endpoint is a named binding/read (resolved by name). */
  name?: string;
  /**
   * The endpoint's AST node type (`CallExpression`, `MemberExpression`, …), a
   * tie-breaker for the location fallback: a call, its member callee and its
   * base identifier all START at the same column, and "nearest column" alone
   * picks whichever Jelly listed first.
   */
  nodeType?: string;
}

/**
 * WHICH taint-transparent construct a synthetic value-flow edge stands in for.
 *
 * These were all recorded as `'string-method'` — one label for eleven distinct
 * producers, and a misleading one even for its own original case, since the
 * pass-through chain covers 13 ARRAY methods (`filter`/`map`/`flat`/…) as well
 * as 21 String ones. A `JSON.parse` and an `arr.map()` reached the UI reading
 * identically, so "why does this edge exist?" had no answer below the family.
 *
 * The families are preserved separately (`BRIDGE_FAMILY`) because the existing
 * per-hop `TaintPathNode.bridge` field and its renderers are keyed on them.
 */
export type BridgeTechnique =
  /** `x.trim().split(/ /)` — receiver chain over unmodeled String/Array methods. */
  | 'passthrough-chain'
  /** `decodeURIComponent(x)`, `String(x)`, `parseInt(x)`, `atob(x)`, … */
  | 'global-transparent'
  /** `JSON.parse/stringify`, `Object.values/entries/fromEntries`, … */
  | 'member-transparent'
  /** `str.concat(x)` — receiver plus every argument. */
  | 'string-concat-method'
  /** `params.get('q')` / `.getAll` — the receiver's taint reaches the result. */
  | 'searchparams-get'
  /** `new URL(x)` / `new URLSearchParams(x)`. */
  | 'url-ctor'
  /** `url.searchParams` — the parsed query object carries the URL's taint. */
  | 'url-searchparams-prop'
  /** `` `a${x}b` `` — each interpolation flows into the template result. */
  | 'template-literal'
  /** `a + b` — the `+` result has no Jelly var, so operands reach the consumer. */
  | 'plus-concat'
  /** `x += a`. */
  | 'plus-assign'
  /** `{...x}` / `[...x]` — coarse: the spread source taints the container. */
  | 'spread'
  /**
   * A tainted ELEMENT taints the CONTAINER VARIABLE — both when the container is
   * written out (`[a, b]`) and when it is built up (`values.push(a)`,
   * `form.append('f', a)`, `map.set(k, a)`, `set.add(a)`).
   *
   * Jelly models the element WRITE as a property of the container object, so
   * reading `arr[0]` back out works; what has no edge is element -> the variable
   * itself, and that variable is what a sink taking the whole container observes.
   * The in-house engine misses the mutating form for a different reason — it treats
   * an unresolved call as transparent arg -> call RESULT, and nothing reads the
   * result of a `push` — which is precisely the kind of backend-specific hole this
   * one technique now closes on both.
   *
   * Coarse on purpose: it cannot know WHICH element reaches the sink. The
   * over-approximation contract cuts this way — a false confirmation is
   * reviewable, a missed one is invisible.
   */
  | 'element-to-container'
  /**
   * `doc.createComment(x)` / `createTextNode(x)` / `createElement(x)` — a DOM
   * node factory whose RESULT carries its argument. Jelly has no DOM model (and
   * a userland DOM such as xmldom buries the value in a linked list), so the
   * created node would otherwise carry none of the text it was made from; with
   * the DOM mutators in `element-to-container` (`appendChild`, `setAttribute`)
   * the value then reaches the document a serializer or sanitizer receives.
   */
  | 'dom-node-factory'
  /**
   * `new X(x)` — the constructed INSTANCE carries its arguments. Jelly stores a
   * constructor argument in the fields the constructor writes (`this.n = x`),
   * never in the instance variable itself, so a sink that receives the whole
   * object (`e.modInverse(n)` with `n = new BigInteger(parsed.n)`) saw no flow.
   * Coarse on purpose, like `element-to-container`: the object is tainted,
   * whichever field holds the value. `new URL(x)` keeps its own `url-ctor`.
   */
  | 'new-instance'
  /**
   * `parsed.e`, `parsed['e']`, `parsed.a.b` or `const { e } = parsed` where
   * `parsed` is bound to `JSON.parse(…)`: the read inherits the parse result's
   * taint. Jelly's JSON.parse model yields no object token, so a property read
   * off the result has nothing to flow from, and the taint ends at the binding.
   * Scoped to JSON.parse bindings (a parsed document is user data in every field);
   * NOT a general "property read of a tainted object" rule.
   */
  | 'parse-result-member'
  /**
   * `const [a, b] = x.split('.')` / `const { k } = v`: a destructuring declarator
   * copies part of its initialiser into each leaf binding. Jelly destructures
   * from array/object TOKENS; a bridged, token-less value (a string method's
   * result) leaves the bindings clean. A copy, so no precision is traded beyond
   * "the whole initialiser is tainted" — the same coarseness as the container rules.
   */
  | 'destructure'
  /**
   * `recv.map(cb)` / `flatMap` / `reduce`: the result holds what the callback
   * RETURNS, which the receiver never held when the callback transforms the
   * element (`map(pem => certificateFromPem(pem))`). The callback's return
   * expressions are bridged into the call result; the receiver→result half is
   * the chain-walk bridge's.
   */
  | 'array-callback-result'
  /**
   * `host.childNodes`, `el.innerHTML`, `node.textContent` read off a tainted
   * node: the content is what was written into the element. The read half of
   * the DOM mutators in `element-to-container`; a fixed list of DOM-only
   * property names, never a general "property read of a tainted object".
   */
  | 'dom-content-read'
  /**
   * `localStorage.setItem('k', v)` … `localStorage.getItem('k')` — the same
   * LITERAL key in the same store (localStorage and sessionStorage apart), anywhere
   * in the app. The browser hands the stored string back, so the written value
   * flows to the read. A computed key, or a read with no matching write, gets no
   * edge (the read then stays a stored-tier source only).
   */
  | 'storage-key'
  /**
   * `arr.map((el) => …)` / `forEach` / `filter` / `reduce((acc, el) => …)` — the
   * callback's ELEMENT parameter carries the receiver's taint. Jelly leaves the
   * array methods unmodelled (the receiver→RESULT half is `passthrough-chain`),
   * so a value consumed INSIDE the callback (`line.split(',').map((cell) =>
   * trim(cell))`) was unreachable.
   */
  | 'array-callback-element'
  /** `for (const x of xs)` — the loop variable is an element of the iterated value. */
  | 'for-of-element'
  /**
   * `{ url: x }` — a tainted PROPERTY VALUE taints the object VARIABLE.
   *
   * The sibling of `element-to-container` for objects, and the shape that shows
   * up in real code: an HTTP config object built by a caller and handed whole to
   * the client (`api.request(config)`). Same rationale, same coarseness.
   */
  | 'property-to-object'
  /**
   * `o.p = x` / `o[k] = x` — an assignment INTO a property taints the object
   * variable `o`.
   *
   * The sibling of `property-to-object` for the shape with no literal: a config
   * object built incrementally. Jelly writes the value into an
   * `ObjectPropertyVar`, which no variable-to-variable edge reaches, so the
   * object a sink receives whole stays clean.
   */
  | 'property-assign-to-object'
  /**
   * `x[k]` for a NON-literal `k` — a computed READ inherits the object's taint.
   *
   * The mirror of `property-assign-to-object`, and the half that was missing.
   * Jelly cannot name the property being read, so it records no edge from the
   * object to the result and the taint stops at the base. That is exactly the
   * shape of a prototype-pollution gadget — `for (const k in src) dst[k] = src[k]`
   * — so the construct that MAKES an app vulnerable was the one the pass could not
   * follow. Measured on a deliberately vulnerable React app: the flow reached
   * `parsed` and died on the next line, at `const value = source[key]`.
   *
   * Coarse on purpose, like its siblings: it cannot know WHICH property is read,
   * so it assumes any of them may carry the taint. Approximate interpretation
   * cannot fill this in — a read hint requires observing a real allocated object,
   * and force-execution passes the universal Proxy, whose properties have no
   * allocation site (measured: 0 read hints for such a function, 2 for the same
   * function called with real values).
   *
   * A LITERAL key (`x['data']`, `x[0]`) is deliberately excluded: Jelly resolves
   * those to a named property and already propagates them.
   */
  | 'computed-read'
  /**
   * `f(cfg, x)` where `f`'s body writes into its FIRST parameter — the argument
   * comes back tainted.
   *
   * Value flow is one-directional: an argument flows INTO a parameter, and nothing
   * flows back. A function that mutates an object it was handed (`function
   * merge(target, source) { target[k] = source[k] }`) therefore leaves the caller's
   * object clean in the graph, even though at runtime it now holds attacker data.
   *
   * This is the other half of the prototype-pollution gadget: `computed-read` gets
   * the taint INTO the callee, and this gets it back OUT to the caller's variable,
   * which is what the sink receives (`client.get(url, config)`).
   *
   * Coarse in the same way as its siblings: the edge is emitted when a parameter is
   * the ROOT of any property-assignment target inside the body, without proving the
   * written value is the tainted one. Restricted to calls resolvable to a function
   * DECLARED IN THE SAME FILE, which is what keeps it from applying to every call
   * in the program.
   */
  | 'param-mutation'
  /** `setX(v)` → the `x` state binding (React `useState`). */
  | 'react-state'
  /** `useState(v)` / `useState(() => v)` → the `x` state binding: the INITIAL value. */
  | 'react-state-init'
  /**
   * `createElement(C, { p: v })` / `jsx(C, { p: v })`, or `<C p={v}/>` for a `C`
   * that is a call result (`dynamic`/`lazy`/`memo`) → where `C` READS `p` (`{ p }`
   * in its parameter, `var p = _ref.p`). Paired by prop NAME, so a tainted `p`
   * never reaches a sibling prop. React (and `next`) are not analysed, so nothing
   * else connects the props object to the component's parameter.
   */
  | 'react-prop'
  /** `Promise.resolve(v)` for a non-promise `v`. */
  | 'promise-resolve'
  /** A `.then(cb)` callback's plain return value. */
  | 'promise-then-return'
  /** `file.arrayBuffer()`/`.text()` — the File/Blob receiver's taint fulfils the returned promise. */
  | 'promise-file-reader'
  | 'library-transform'
  /** `emitter.emit('e', v)` → `emitter.on('e', p => …)` — data crosses a runtime
   *  event channel (no static call edge), matched by event name. */
  | 'event-emitter';

/**
 * The three coarse families the per-hop `TaintPathNode.bridge` field carries.
 *
 * Kept as a projection rather than replaced: `bridgeLabel` in the web and the
 * CLI's trace renderer are both keyed on these three values, and widening the
 * field would be a breaking change to a persisted JSONB shape for no gain. The
 * fine technique rides alongside in `TaintPathNode.technique`.
 */
export const BRIDGE_FAMILY: Record<BridgeTechnique, 'string-method' | 'react-state' | 'promise'> = {
  'passthrough-chain': 'string-method',
  'global-transparent': 'string-method',
  'member-transparent': 'string-method',
  'string-concat-method': 'string-method',
  'searchparams-get': 'string-method',
  // Family is the COARSE projection the persisted JSONB and the renderers key on;
  // 'string-method' is the value-passthrough family, which is what this is.
  'computed-read': 'string-method',
  'param-mutation': 'string-method',
  'url-ctor': 'string-method',
  'url-searchparams-prop': 'string-method',
  'template-literal': 'string-method',
  'plus-concat': 'string-method',
  'plus-assign': 'string-method',
  spread: 'string-method',
  'element-to-container': 'string-method',
  'dom-node-factory': 'string-method',
  'new-instance': 'string-method',
  'parse-result-member': 'string-method',
  destructure: 'string-method',
  'array-callback-result': 'string-method',
  'dom-content-read': 'string-method',
  'storage-key': 'string-method',
  'array-callback-element': 'string-method',
  'for-of-element': 'string-method',
  'property-to-object': 'string-method',
  'property-assign-to-object': 'string-method',
  'react-state': 'react-state',
  'react-state-init': 'react-state',
  'react-prop': 'react-state',
  'promise-resolve': 'promise',
  'promise-then-return': 'promise',
  'promise-file-reader': 'promise',
  'library-transform': 'string-method',
  'event-emitter': 'string-method',
};

/**
 * A synthetic value-flow edge the engine should add: each `from` endpoint flows
 * into `to`. Emitted by the Babel traversal for taint-transparent constructs the
 * Jelly points-to does NOT propagate (string concat, template literals, and
 * builtin calls like `JSON.parse`/`decodeURIComponent`).
 */
export interface BridgeRequest {
  from: EndpointRef[];
  to: EndpointRef;
  /** The construct this edge stands in for — see {@link BridgeTechnique}. */
  kind: BridgeTechnique;
  /** One sentence shown on the hop this edge produces (`stored under 'ref' at a.js:3, read at b.js:9`). */
  note?: string;
}

/** The source span of an AST node, as Jelly renders an allocation site. */
export interface NodeSpan {
  file: string;
  line: number;
  col: number;
  endLine: number;
  endCol: number;
}

/**
 * A value entering a promise's FULFILLED values, which Jelly models token-wise
 * instead of with a subset edge — leaving no edge for the taint walk to follow.
 *
 * Jelly writes such a value with `addTokenConstraint(token, objPropVar(promise,
 * %PROMISE_FULFILLED_VALUES))` inside a for-all-tokens listener (see
 * `vendor/jelly/src/natives/nativehelpers.ts`), so the points-to set is correct
 * but no `src → dst` subset edge is recorded. Two shapes hit this:
 *
 *   - `Promise.resolve(v)` for a NON-promise `v` (`callPromiseResolve`) — the
 *     promise-valued branch right above it DOES use a subset edge, which is why
 *     the gap is invisible until a plain value crosses it.
 *   - the plain return value of a `.then(cb)` callback, which fulfils the promise
 *     that `.then` itself allocates.
 *
 * `promise` is the span of the AST node that ALLOCATES the promise (the
 * `Promise.resolve(...)` call, or the `.then(...)` call), which is exactly what
 * Jelly prints inside the token's repr — so the right variable is found by exact
 * source span, never by name.
 *
 * `async`/`await` need no bridge: both are already modeled with subset edges
 * (`astvisitor.ts` async return, `operations.ts#awaitPromise`).
 */
export interface PromiseValueBridge {
  from: EndpointRef[];
  promise: NodeSpan;
  /** Which of the two promise shapes this is (`Promise.resolve` vs `.then`). */
  kind: 'promise-resolve' | 'promise-then-return' | 'promise-file-reader';
}

/** Input to the taint subprocess / analyzeTaint. */
export interface TaintRunInput {
  /**
   * The load closure's module resolutions (aliases, extra conditions, unbuilt
   * workspace sources, pattern `import()` targets), for a pass that solves with
   * Jelly itself — the same map pass 1 ran with (`RunJellyOptions.resolutionMap`).
   * A pass that READS pass 1's artifact or fixpoint already has them in it.
   */
  resolutionMap?: { imports: Record<string, Record<string, string[]>>; sites: Record<string, Record<string, string[]>> };
  projectPath: string;
  /** App source files to analyze (the resolved module closure). */
  appFiles: string[];
  advisories: TaintAdvisoryInput[];
  /** Opt-in: treat network responses (fetch/axios) as user-input sources. */
  networkSources?: boolean;
  /** Opt-in: report user input reaching a web NAVIGATION sink (MARABOU-DOM-NAVIGATION). Off by default. */
  navigationSinks?: boolean;
  storageSources?: boolean;
  /** Script-context pass: also detect argv / env / file-read / stdin sources (`script-sources.ts`). */
  scriptSources?: boolean;
  /** Source taxonomy to apply: `react-native` (default) or `web`. */
  platform?: 'react-native' | 'web';
  /**
   * Wall-clock budget (seconds) for the in-process Jelly value-flow solve. The
   * solver honors it and stops GRACEFULLY with a partial value-flow graph (Jelly
   * catches its own TimeoutException, finalizes, and returns). Since taint only
   * ever RAISES confidence (adds `reaches`), a truncated graph can only miss a
   * confirmation, never cause a false verdict — surfaced via `truncated`.
   * Undefined / 0 = unbounded (library/test default).
   */
  timeoutSec?: number;
  /**
   * Value-flow scope for the taint solve (`--taint-scope`). `auto` (default; also
   * what `undefined` and the deprecated alias `include-packages` resolve to — see
   * `resolveTaintScope`): also descend into `includePackages` — catches user input
   * flowing THROUGH a dependency into a vulnerable call inside dep code; forces the
   * Jelly backend and inflates the graph. `app-only`: the app closure only — fast,
   * bounded, and all the in-house def-use backend can do. `full`: descend into
   * every dependency. Deep scopes trade
   * cost + precision for that extra recall class.
   */
  scope?: 'auto' | 'app-only' | 'include-packages' | 'full';
  /** Packages to descend into under a deep scope (`auto` / its alias `include-packages`). */
  includePackages?: string[];
  /**
   * FUSED mode: the `FragmentState` of pass 1's Jelly run, reused instead of
   * solving a second fixpoint.
   *
   * This is the whole point of fusion. Pass 1 already computed a points-to
   * solution over the app AND the vulnerable package's dependency path; the value
   * flow is part of that same solution. Handing it over here means (a) one solve
   * instead of two and (b) a value-flow graph that spans dependency code, so user
   * input flowing THROUGH a dependency into a dep-internal vulnerable call becomes
   * visible — which the default app-only scope structurally cannot see.
   *
   * When set, `scope`, `includePackages` and the backend selection are all ignored:
   * the graph is already built, and its scope is pass 1's scope. Solving again here
   * would not only waste the dominant cost of the whole analysis, it would also
   * produce a NARROWER (app-only) graph than the one already in hand.
   */
  fusedFragmentState?: unknown;
  /**
   * DATAFLOW mode: path to the value-flow graph pass 1 serialized
   * (`--dataflow-json`). Read instead of solving a second fixpoint, so the graph
   * has pass 1's scope — the same value flow `fusedFragmentState` carries, but
   * loaded from disk, which lets pass 1 stay a subprocess whose heap is freed
   * before the taint pass starts.
   *
   * Ignored when `fusedFragmentState` is set (the live fixpoint is the same graph
   * without the round trip). Like fused, it overrides `scope`/`includePackages`:
   * the graph is already built, at pass 1's scope.
   */
  dataflowArtifact?: string;
  /**
   * Also build the enriched-flow-graph VALUE layer from the solved graph.
   *
   * Opt-in: walking the value flow to serialize a bounded subgraph is work a run
   * that will never render it should not pay for. Purely additive — the taint
   * result is identical whether or not this is set.
   */
  flowGraph?: boolean;
}

/**
 * Scopes that descend into dependency code and therefore need a derived include
 * list. `auto` is the canonical name; `include-packages` is its deprecated alias.
 *
 * Shared so the two derivation sites (`runReachability` and the per-package
 * orchestrator's shared pass) cannot drift — if one of them missed a scope name,
 * that scope would run deep with an EMPTY include list, which is not a shallower
 * analysis but an undefined one.
 */
export type ResolvedTaintScope = 'auto' | 'app-only' | 'full';

/**
 * Normalize a requested scope to its canonical form.
 *
 * `undefined` → `auto` (the DEFAULT), and `include-packages` → `auto` (deprecated
 * alias). Every consumer must go through this rather than comparing raw strings:
 * comparing `options.taintScope === 'auto'` silently misses the default case,
 * which then runs a DEEP scope with an EMPTY include list — not a shallower
 * analysis but an undefined one. That exact bug was caught by test, not review.
 */
export function resolveTaintScope(scope: string | undefined): ResolvedTaintScope {
  if (scope === 'app-only') return 'app-only';
  if (scope === 'full') return 'full';
  return 'auto'; // undefined (default) and the `include-packages` alias
}

/** Scopes that descend into dependency code and need a derived include list. */
export function isDeepTaintScope(scope: string | undefined): boolean {
  return resolveTaintScope(scope) === 'auto';
}

/**
 * Reject a backend/scope combination that cannot be honoured.
 *
 * The in-house value-flow engine is a Babel def-use graph over the APP'S OWN
 * SOURCE — it cannot follow data flow into dependency code, by construction. Any
 * scope deeper than `app-only` therefore requires Jelly's solver.
 *
 * This must be an ERROR, not a silent override. Before `auto` became the default,
 * `--taint-backend inhouse` did what it said; afterwards the scope check ran first
 * and the flag became a no-op, so a user could ask for the fast engine, be given
 * the slow one, and have nothing in the output say so. Returning a message here
 * (rather than logging one deep in the taint pass) lets the surfaces fail BEFORE
 * spending an analysis on a configuration they cannot satisfy.
 *
 * @returns an explanatory message when the combination is impossible, else undefined.
 */
export function taintBackendScopeConflict(
  backend: string | undefined,
  scope: string | undefined,
): string | undefined {
  if (backend !== 'inhouse') return undefined;
  const resolved = resolveTaintScope(scope);
  if (resolved === 'app-only') return undefined;
  const named = scope ? `"${scope}"` : '"auto" (the default)';
  return (
    `The in-house value-flow engine cannot be used with taint scope ${named}.\n` +
    `\n` +
    `The in-house engine analyzes only your application's own source, by ` +
    `construction — it cannot follow data flow into dependency code. ` +
    `${resolved === 'full' ? '"full"' : '"auto"'} descends into dependencies, so the ` +
    `two cannot both be honoured.\n` +
    `\n` +
    `Pick one:\n` +
    `  • drop the backend choice     — the deep scope runs on the Jelly engine\n` +
    `  • add --taint-scope app-only  — keeps the fast in-house engine, but then a ` +
    `vulnerable call INSIDE a dependency can never be confirmed`
  );
}
