# Framework models — `src/reachability/framework/`

Loaded only when working under this directory.

Cross-cutting context that stays in the root `CLAUDE.md`: framework edges are
SYNTHETIC call-graph edges that only ADD reachability, a path crossing one is
tagged `pathUsesFrameworkEdge` and says so in the verdict reason, and
`options.frameworkModels` defaults ON.

This file states the rules. Organized by CONCEPT, not by the
phase order the work happened in.

## Why

A React Native handler is never called from JS (the runtime invokes it across
the JSI boundary), so Jelly's graph has no edge to it, the BFS stops and the
finding falls to `used-in-app`. The entry→`onChangeText` chain is broken at
THREE points — the module import, the `registerComponent` provider, and the JSX
attribute — and `--approx` bridges NONE of them.

`registry.ts` is the declarative model table (`FrameworkInvocation`: a trigger +
the framework + a **cited documented guarantee**, enforced by a test);
`invocations.ts` is a Babel scan turning those into `FrameworkCallEdge`s,
resolved to Jelly function indices in the `CallGraphModel` constructor.

**Coordinates: Babel columns are 0-based, Jelly's are 1-based** — without the
`+1` every edge silently resolves to nothing and the feature appears to do
nothing at all.

This is the CONTROL-flow counterpart of the taint **bridges** (`taint/engine.ts`),
which model DATA flow over the value-flow graph in the second pass; deliberately
separate — different graph, different question, different phase.

## Soundness — what an entry may assert

An entry asserts only **"if this construct is evaluated the framework MAY invoke
this callback"** — the same standard as an ordinary call edge. Edges only ADD
reachability, so they can never manufacture a false `not-reachable`.

**Nothing is inferred from a name.** The JSX trigger fires only inside a JSX
element (a `{ onPress: fn }` config object is not a prop), a `call-arg` trigger
can pin the receiver (`AppRegistry.registerComponent`), and a handler that
cannot be resolved to a definition in the file (a prop, a cross-file re-export)
yields NO edge.

Paths crossing a synthetic edge are tagged (`pathUsesFrameworkEdge`) so a traced
JS call is never confused with a modelled one. `options.frameworkModels` is ON
by default, and `false` in tests that assert the un-modelled behaviour.

## Adding a model

Almost always a DATA edit to `registry.ts`, no engine change:

1. **Cite the documented guarantee.** A test requires one on every model, and a
   second requires one on every `RN_PLATFORM_CONTRACTS` entry.
2. **Pin the match structurally** — `from` (receiver provenance), `on` (JSX
   element), `requires` (declared dependency), or `chainRoot`. Never by method
   or attribute name alone: `onMessage` equally matches a WebView prop, and
   `addListener` is among the most generic names in JS. A test enforces that
   every ENABLED platform contract carries a `from`/`on` constraint.
3. **If the construct carries a user-input payload**, add the `source` facet to
   the same entry — do not restate it in `taint/registry.ts` (see below).
4. **If the invocation guarantee is not established**, ship it `invokes: false`:
   a taint source and no edge.
5. **Measure on the corpus** and check the neutrality bar.
   A verdict promotion with `confirmedCount` unchanged is the correct shape; a
   NEW `confirmed` is what to audit.
6. **A promotion is pinned by a fixture + e2e** run with `frameworkModels` off
   and on (`framework-callback.e2e.test.ts`, `local-component-prop.e2e.test.ts`).

## One declaration, two facets

A `FrameworkInvocation` carries an optional `source: CallbackDataFacet`
(`taxonomy`/`kind`/`paths`), and `taint/registry.ts` DERIVES `JSX_SOURCE_ATTRS`,
`RN_HANDLER_PATHS` and `CALLBACK_SOURCES` from it (via
`JSX_SOURCE_CONTRACTS`/`JSX_SOURCE_PATHS`/`CALLBACK_SOURCE_CONTRACTS`) instead of
restating them. The exported shapes are unchanged, so `sources.ts` is untouched,
and `contract-unification.test.ts` pins the derived tables against the
pre-refactor literals.

The reason: the two tables had drifted, and `CALLBACK_SOURCES` used a shape
structurally IDENTICAL to the `call-arg` trigger with nothing tying them
together — a construct could be listed as a user-input source with nothing
saying it is ever called. Adding an RN callback source is now an edit to ONE
contract.

`invokes: false` declares the data facet WITHOUT the control facet: the
control-flow indexes skip the entry, so it contributes a taint source and no
edge. Today exactly one contract is data-only — **`onChangeValue`**, because no
single documented owner establishes who calls it.

The CONSUMERS stay separate on purpose: control becomes a synthetic call-graph
edge in pass 1, data becomes a taint source in pass 2 over a different graph.
This unified the declaration, not the code paths.

## Trigger kinds

Six, in `registry.ts`:

- **`jsx-attr`** — an attribute on a JSX element. Constrainable by `on` (below).
- **`call-arg`** — a callback at `argIndex` of a call. `trigger.resolve` selects
  the resolver: **`'handler'`** (default) → `resolveHandlerNode`;
  **`'component-provider'`** → `resolveRootComponent`, which searches the
  argument for a component BEHIND it (`() => App`, an imported default export).
  Pointing `component-provider` at a plain callback silently drops EVERY inline
  arrow — it looks for a returned identifier and finds a statement body — which
  is what once made Redux/React Navigation/Express not merely unlisted but
  inexpressible.
- **`call-arg-prop`** — `{ method, argIndex, prop, from? }`: the contract arrives
  as ONE options object. Matches the property on the object literal at
  `argIndex`, handling `{ queryFn }`, `{ queryFn: fn }` and `{ queryFn() {} }`.
- **`entry-default-export`** — the module's default export is invoked by the
  runtime. Covers the **Expo managed workflow**, where the app registers nothing
  itself (`main` points at `node_modules/expo/AppEntry.js`, which is
  `import App from '../../App'; registerRootComponent(App)`): that file is
  OUTSIDE the app closure, so `call-arg` never fires and entry detection lands
  on the component file, leaving the root component with no caller and every
  handler edge below it orphaned. It fires on file-system ROUTE files too, which
  Next/Remix/SvelteKit/Nuxt equally guarantee — hence the framework label
  `entry-module`, not `expo`, which would mis-attribute real evidence. It
  correctly does NOT fire where registration is explicit, nor on a
  default-exported non-function.
- **`component-prop`** — the structural local-component proof (below).
- **`import-call`** — a call to one specific IMPORTED function, keyed by
  (module specifier, exported name) rather than by the name it is bound to.
  Carries the lazy-loading and compiled-rendering models (below).

## Pinning a match

### Receiver provenance — `trigger.from = { packages, producers? }`

`store.subscribe(fn)` is a Redux contract only if `store` IS a Redux store;
matching the method name would equally accept an RxJS observable or an
EventEmitter — the name-inference mistake one level up from the callback.

The receiver (or the bare callee, for `handleSubmit(…)` destructured out of
`useForm()`) is traced through the file's own `import`/`require` to either an
imported binding of `packages` or the RESULT of calling one of `producers` —
plus **ONE hop through a relative import** (or an internal workspace package,
via `resolveWorkspaceModule`), because the dominant Redux idiom
builds the store in its own module (`export const store = configureStore(…)`)
and imports it everywhere else, which same-file provenance alone would miss
entirely. A receiver whose origin cannot be established — above all React
Navigation's `navigation` arriving as a PROP — yields NO edge.

`receiverFactory` handles the case where the receiver is a call RESULT and there
is no binding to trace: `messaging().onMessage(cb)` takes the factory's own name
and checks ITS package, the dominant shape of the Firebase modular API.

### JSX element constraint — `trigger.on`

`'intrinsic'` matches a lowercase tag, which is React's own rule for "a built-in
element I render and wire", versus a capitalized one where the identical
attribute is an ordinary prop the component may ignore — so `<button onClick={h}>`
gets an edge and `<MyComponent onClick={h}>` does not. `on: ['Formik']` pins
named components. An **omitted `on` keeps RN's any-element behaviour** (its core
components are all capitalized and wrappers conventionally forward the prop).

### JSX element provenance — `JsxElementConstraint = { importedFrom }`

The JSX counterpart of `CallProvenance`: the element's identifier must itself be
an imported binding of the named package(s). `jsxModelAppliesTo` takes an
`elementPackage` lookup fed from `idx.fromPackage`, and **with no lookup the
form matches NOTHING** (no proof → no edge). The lookup resolves the ROOT of a
namespaced tag (`<SelectPrimitive.Root>`).

It exists because the same attribute names split into two populations:
`onBlur`/`onFocus` on `<TextInput>` (react-native, documented) AND on app
wrappers like `<InputTextField>` (no guarantee at all). Under it: RN
`onFocus`/`onBlur`/`onChange` (+ `@react-native-community/datetimepicker`
`onChange`), `onPressIn`/`onPressOut`, `onLayout` (+ `react-native-reanimated`),
Image `onLoad`/`onError`, react-native-webview's
`onShouldStartLoadWithRequest`/`onNavigationStateChange`, the two scanner
contracts (`onBarCodeRead`/`onCodeScanned`), and Radix's
`onValueChange`/`onOpenChange`/`onCheckedChange`/`onPressedChange`/`onSelect` — the last
stating Radix's OWN guarantee rather than borrowing React Native's, which is
what the dependency gate correctly withheld.

A shadcn-style re-export is deliberately NOT matched — that is the structural
prop proof's job, and it resolves THROUGH this contract once the wrapper
forwards to the primitive.

**RN's ORIGINAL entries stay unconstrained on purpose**: their broad any-element
behaviour is measured and shipped (rn_field's `used-in-app` 24→0 depends on wrappers
forwarding the prop), so narrowing them is a separate change needing its own
measurement.

### Chain-root provenance — `CallProvenance.chainRoot`, opt-in per contract

`trpc.organisation.member.invite.accept.useMutation({onSuccess})` is proved by
what `trpc` IS, since every segment between is a generated router path existing
only in the types. **Never global** — allowing chain roots everywhere would let
`store.some.nested.subscribe(cb)` satisfy Redux.

It needs `resolveWorkspaceModule`, because the client is typically defined in an
internal WORKSPACE package (`import { trpc } from '@documenso/trpc/react'`) — a
bare specifier no relative resolver reaches. It matches the specifier tail
against the closure first, requiring a UNIQUE match there so an ambiguous tail
resolves to nothing; failing that, it walks up from the importing file's
directory (8 levels) probing `packages/`|`libs/`|`` on disk and takes the FIRST
candidate that exists.

**tRPC's ARG INDEX differs from plain TanStack** (a query takes the procedure
INPUT first) — get it wrong and the scan silently reads the input object.

### Dependency gating — `requires`, `requiredPackages`, `readDeclaredDependencies`

A model may declare `requires: string[]`; contracts already pinned by
`from`/`on.importedFrom` DERIVE it (a resolved import is the stronger proof), so
only the unconstrained RN/Formik/Expo entries declare it explicitly.

This fixes ATTRIBUTION, not just recall: a Next.js app with zero react-native
was producing edges that cited React Native's docs, because
`<Select onValueChange>` from Radix shares an attribute name with RN's `Switch`.
The edges may be real; the justification was not.

`readDeclaredDependencies` walks the project + up to 4 ancestor manifests (a
workspace hoists `react-native`/`react-dom` to the root) and **FAILS OPEN** — no
manifest disables gating rather than gating everything away, since the gate
exists to fix attribution and failing closed would silently drop every edge.
Omitting the set entirely keeps library callers on the old behaviour.

The structural `component-prop` proof is deliberately **UNGATED**: it cites no
framework, so no dependency can qualify or disqualify it.

### Ordering — most specific first

`JSX_INVOCATION_ATTRS` is a LIST per attribute (like `CALL_INVOCATION_METHODS`):
`onSubmit` legitimately carries React DOM's guarantee on `<form>` and Formik's on
`<Formik>`. The scan is driven from the `JSXOpeningElement`, not the attribute,
and takes the FIRST model whose constraint matches — so the lists are sorted
**element provenance > named components > intrinsic > unconstrained**.

Without that sort, RN's unconstrained `onValueChange` shadowed the pinned Radix
one and the evidence cited the wrong framework's docs. A test forbids two models
for one attribute sharing a constraint, which would silently shadow.

Note the unconstrained RN entries stay greedy by design and are contained by the
DEPENDENCY GATE, not by the ordering — **which is why unit tests covering an
attribute that RN also claims must pass a declared-dependency set.**

## Local component prop invocation — `component-prop`

`LOCAL_COMPONENT_PROP_INVOCATION` is the one model that is not about a
framework, and the generic mechanism the framework tables are not: it needs no
metadata and benefits every framework at once.

`<MyButton onTap={h}/>` guarantees nothing and no registry could ever list
`onTap` — it is the app author's invention — but the component is IN the
analyzed source, so the question is answered by READING it rather than guessing.

An edge is emitted only on structural proof:

1. the component CALLS the prop (`onTap()`, `props.onTap()`, honouring aliased
   and defaulted destructuring and a `...rest` props object), or
2. it forwards the prop to a JSX attribute whose OWN model applies
   (`<TextInput onChangeText={onTextChange}>` — RN's documented guarantee takes
   over), or
3. it forwards to another LOCAL component whose prop is itself proved, bounded
   by `MAX_PROP_FORWARD_DEPTH = 3` with a visited set (a cyclic forward
   terminates as UNPROVEN, never as "assume yes").

A prop merely stored in an object, pushed to an array, or handed to a component
outside the analyzed source yields NO edge. Consulted only when the handler
itself already resolves, and memoized per component (`invokedPropsCache`), so
the cost is nil.

## Lazy loading and compiled rendering — `import-call`

Jelly models JSX itself (`<Chart/>` in app source is a call to `Chart`,
`operations.ts` `callComponent`). Two shapes defeat it, and both are how a
MICRO-FRONTEND is built:

1. **A component that is a call result.** `const Page = dynamic(() =>
   import('@acme/page')); <Page/>` — `Page` came out of `next` (or React's
   `lazy`/`memo`/`forwardRef`), which Jelly does not analyse, so `<Page/>`
   resolves to nothing and the loaded package hangs off no caller.
2. **Compiled packages.** A published `dist/` has no JSX left: it is
   `_react["default"].createElement(Comp)` / `(0, _jsxRuntime.jsx)(Comp)`, calls
   into `react`, which is not analysed either — so no render inside the package
   is an edge.

Four contracts: `next/dynamic` and `React.lazy` (`resolve: 'handler'`, `lazy:
true` — the loader is invoked, and rendering the RESULT renders what the loader
loads), `React.createElement` and `jsx`/`jsxs`/`jsxDEV` from
`react/jsx-runtime`/`react/jsx-dev-runtime` (`resolve: 'component'`).

**Provenance, not names.** `importedSymbolOf` resolves a callee through the
file's own bindings to (specifier, export): ESM imports, `require`, and the
compiled interop wrappers (`_interopRequireDefault`/`Wildcard`,
`__importDefault`/`Star`, swc's spelling), unwrapping `(0, x)`. A member of a
DEFAULT import is treated as a named export, because a CommonJS module's default
IS its module object — that is what `React.createElement` and
`_react["default"].createElement` both rely on. These bindings live in their OWN
maps (`bindings`, `callInits`, `cjsExports`, `exportAliases`, `reexports`), NOT
in `imports`/`fromPackage`: widening those to CommonJS would change what the
older models match without that change having been measured.

**The component resolver** (`resolveComponent` / `resolveWrappedComponent` /
`resolveExport`) follows a local function, an ESM import, `mod.X` /
`mod["default"]`, a `dynamic`/`lazy` binding (to the loaded module's default
export, or the member a `.then(m => m.X)` / `(await import(…)).X` picks), and
React's `memo`/`forwardRef`; into CJS exports (`exports.X =`, `exports["default"]
=` past babel's hoisted `void 0`, `module.exports =`, and babel's
`Object.defineProperty(exports, "X", { get })` barrels) and ESM `export { a as b
}` / re-exports. Bounded by `MAX_COMPONENT_HOPS`. The loader forms include the
COMPILED one a package ships: `function () { return Promise.resolve().then(
function () { return _interopRequireWildcard(require("./x")); }); }`.

**The render site is the caller, not the `dynamic()` call.** A compiled package
calls `dynamic()` at MODULE scope and renders the result elsewhere
(`createElement(WelcomePage)` inside a router function); the module scope of a
lazily loaded file is not itself reachable, so an edge from the `dynamic()` call
would hang off nothing. The render edge goes from the function holding the
`<Page/>` / `createElement(Page)` to the loaded component, attributed to the lazy
model (`via`). The loader edge is emitted too, so Jelly's own `import()` edge
inside it makes the loaded modules' scopes reachable.

**Only into the analysed closure.** `resolveModuleFile` accepts a target only
when its file is in the scan's file set (the closure). A package outside it
yields no edge — the call graph would drop the endpoint anyway, and following
`React.Fragment` into `react` would parse node_modules for nothing. A computed
specifier (`import(name)`), an opaque `.then` transform, or a name bound twice in
one file (ambiguous `callInits`) likewise resolves to nothing.

`<Page/>` in app JSX is handled only for CALL-INITIALISED bindings; an ordinary
component is left to Jelly's own JSX edge. That holds for CONTROL flow only: the
taint pass's `react-prop` DATA bridge needs the plain case too (Jelly does not
carry a prop into the component's param), so `withComponentResolver` also exposes
`localElement` (over `resolveLocalComponent`), used by `taint/sources.ts` and by
nothing here. Render edges are deduplicated
(`pushRenderEdge`), and for the render models the scan tracks the enclosing
function on the way down instead of re-deriving it per call (`enclosingFunctionNode` is quadratic when a
compiled file holds hundreds of `createElement`s).

## Frameworks modelled

The `framework:` tags in `registry.ts` are the source of truth — grep it rather
than trusting a list here. Currently **94 contracts across 20 `framework`
identifiers**, of which 10 are `RN_PLATFORM_CONTRACTS` and 15 also carry a
`source` facet (the taint taxonomy derives from those, so one construct is
declared once). By trigger kind: 45 `jsx-attr`, 26 `call-arg-prop`, 12
`call-arg`, 4 `import-call`, 2 `next-root-file-export` (the function a `middleware.*` / `proxy.*` file
exports, and the `instrumentation.*` hooks: called by the Next server, only in a file entry detection
found through `entrypoints/next-root-files.ts`), 1 `use-server-export`, 1 `component-prop`, 1
`entry-default-export`, 1 `worker-start`, 1 `worker-message-handler`. Three of the 20 ids are not
third-party frameworks — `entry-module`, the framework-less `app-component` and
the browser's own `web-workers` — so 17 named libraries are modelled. These
counts are asserted against the registry by
`test/reachability/documented-counts.test.ts`, which fails when a doc falls
behind. The list: `react-native` (by far the most contracts), `radix-ui`,
`tanstack-query`, `firebase-messaging`, `trpc`, `formik`, `expo-notifications`,
`redux`, `react-navigation`, `react-native-vision-camera`, `react-native-camera`,
`react-hook-form`, `react-dom`, `react` (createElement, the JSX runtime,
`lazy`), `next` (`next/dynamic`), `expo`, `entry-module`, `apollo`, and the
framework-less `app-component` (the `component-prop` proof).

**Web workers are not in `invocations.ts`.** The two `web-workers` models (`worker-start`,
`worker-message-handler`) are emitted by `worker-edges.ts`: a `new Worker(new URL(literal,
import.meta.url))` — or the same on a blob-URL wrapper class the LOAD CLOSURE accepted
(`alignment.wrappers`: every use passes such a literal) — gets an edge to the worker file's module
scope, and `self.onmessage = fn` gets one to `fn`, but only in a file that is started as a script
(a worker-start target or a closure root). A wrapper that failed the closure's check gets no edge.
The data side is the existing `worker message event` source; a `postMessage(arg)` → `event.data`
bridge is not modelled.

Worth knowing per framework:

- **React DOM** — 15 event handlers: `onClick`/`onChange`/`onInput`/`onSubmit`/
  `onKeyDown`/`onKeyUp`/`onFocus`/`onBlur`/`onPointerDown`/`onPointerEnter`/
  `onPointerLeave`/`onMouseDown`/`onMouseEnter`/`onWheel`/`onLoad`, all
  `on: 'intrinsic'`.
- **TanStack Query** — `queryFn` on
  `useQuery`/`useSuspenseQuery`/`useInfiniteQuery`/`useSuspenseInfiniteQuery`,
  plus `mutationFn`/`onMutate`/`onSuccess`/`onError`/`onSettled` on **`useMutation`
  ONLY** (and `onSuccess`/`onError`/`onSettled` in the per-call options of a
  `useMutation` result's `mutate(vars, {…})`): `onSuccess`/`onError`/`onSettled`
  were removed from `useQuery` in v5, so modelling them there would
  assert a guarantee the library WITHDREW (pinned by a test).
- **Apollo** — `onCompleted`/`onError` (`onComplete`/`onError` on `useSubscription`) at argument 1 on all four hooks, after the GraphQL document (`useMutation`/`useSubscription` were wrongly modelled at argument 0 until 2026-09-15, so they never fired).
- **Redux** — `store.subscribe` only. `dispatch` is deliberately absent: it
  invokes REDUCERS, which Jelly already links through the ordinary
  `createStore(reducer)` argument, so a model would add nothing.
- **RN platform contracts** (`RN_PLATFORM_CONTRACTS`) — enabled with `from`
  provenance: `Linking.addEventListener`/`addListener`, the 3 firebase-messaging
  handlers, the 2 expo-notifications listeners; with element provenance:
  `onBarCodeRead` (react-native-camera), `onCodeScanned`
  (react-native-vision-camera).

## Known gaps and deliberate non-decisions

- **Express/Fastify** are unmodelled — they need variadic handler args. Note
  Express additionally depends on ENTRY-POINT fallback: a plain Express server
  matches no entry registration, so it is rooted only through the declared-entry
  fallback (`package.json` `main` or the file its `start` script runs,
  `entrypoints/detect.ts`); without one, entry detection fails outright,
  regardless of call-edge quality.
- **Formik's `useFormik({ onSubmit })` and Redux's `startListening({ effect })`**
  are unmodelled. The options-object shape they need now EXISTS (`call-arg-prop`),
  so what is missing is the contract and its measurement, not the mechanism.
  (`registry.ts`'s comment above `REDUX_INVOCATIONS` still says the scanner
  "does not yet have" that shape — stale since `call-arg-prop` landed.)
- **`obj: 'AppRegistry'` is still a NAME pin**, deliberately not migrated to
  `from`: provenance would be stricter and could regress an app whose import
  shape the scan does not follow. Retiring it needs its own measurement.
- **Narrowing RN's unconstrained JSX entries** is a separate change needing its
  own measurement (see JSX element provenance above).
- **The render resolver's edges:** CLASS components (`createElement(MyClass)` —
  React calls `render()`, not the constructor Jelly would name), HOCs other than
  `memo`/`forwardRef` (`connect(…)(C)`, `styled(C)`), `export *` barrels, and a
  loader with a computed specifier all resolve to NO edge. **Module Federation**
  and any remote loaded by URL at runtime are out of reach by construction: the
  code is not on disk.
