/**
 * FRAMEWORK INVOCATION REGISTRY — declarative control-flow semantics.
 *
 * Marabou already has a declarative registry for what frameworks do to *data*
 * (`taint/registry.ts`: which callback payloads are user input). This is its
 * control-flow counterpart: which callbacks a framework **invokes**.
 *
 * WHY IT IS NEEDED. Jelly's call graph only contains edges it can see in the
 * JavaScript. A React Native handler is never called from JS — the runtime invokes
 * it across the JSI boundary — so the enclosing function has zero callers and the
 * reachability BFS stops. Measured on a minimal fixture, the chain from the entry
 * to a `onChangeText` handler is broken at THREE points: the module import, the
 * `registerComponent` factory, and the JSX attribute. `--approx` does not bridge
 * any of them (verified).
 *
 * THE SOUNDNESS ARGUMENT. An entry here asserts only what the framework's own
 * contract guarantees: *"if this construct is evaluated, the framework may invoke
 * this callback"*. That is exactly what reachability means — the same standard as
 * an ordinary call edge, which also may or may not execute at runtime (a call
 * inside an `if` is still a call-graph edge).
 *
 * A synthetic edge only ever ADDS reachability, so it can never manufacture a
 * false `not-reachable` — the error the whole tool is built to avoid. A wrong
 * entry can at worst promote a finding to `reachable` that should have stayed
 * `used-in-app`; both already sit in the confirmed cut, so the blast radius is a
 * verdict label and an evidence path, never a missed vulnerability.
 *
 * THE RULE FOR ADDING ENTRIES. Every entry must cite a documented framework
 * guarantee. Never infer an invocation from a name alone: `onFoo` on a plain
 * object is not a framework callback, which is why the JSX table is keyed by
 * attribute AND only applied inside a JSX element.
 *
 * Adding a framework (React DOM, Express, Fastify, Redux, React Navigation…) is a
 * DATA edit here plus, at most, a new `trigger` kind in `invocations.ts` — never a
 * change to the call graph, the BFS or the verdict engine.
 */

import type { TechniqueDescriptor } from '../../core/flow-graph.js';

/**
 * Which JSX elements an attribute model applies to.
 *
 * `'intrinsic'` means a LOWERCASE tag — `<button>`, `<form>`, `<input>`. React
 * treats a lowercase JSX type as a built-in DOM element it renders and wires
 * itself, and a capitalized one as a component, where the same attribute is only
 * an ordinary prop the component is free to ignore. That distinction is exactly
 * the line the "never infer from a name" rule draws: `<button onClick={h}>` is a
 * documented guarantee, `<MyComponent onClick={h}>` is not.
 *
 * A `string[]` pins named components (`<Formik onSubmit={…}>`).
 *
 * `{ importedFrom }` is the STRONGEST form: the element's identifier must be an
 * imported binding of one of those packages, so `<TextInput onBlur={h}>` earns an
 * edge when `TextInput` really came from `react-native`, and an app's own
 * `<InputTextField onBlur={h}>` wrapper does not. It is the JSX counterpart of
 * `CallProvenance`, and it is what lets a documented component prop be modelled
 * without the model leaking onto every same-named prop in the codebase.
 *
 * Omitting the field applies the model to any element. That is deliberately kept
 * for React Native's original entries (`onPress`, `onChangeText`, …), whose broad
 * behaviour is measured and shipped: RN wrappers conventionally forward the prop
 * down to a real Pressable/TextInput, and narrowing them now would drop edges
 * that a real app depends on (`used-in-app` 24 -> 0 on rn_field rests on it). New
 * entries adopt the stricter `importedFrom` standard instead; tightening the old
 * ones is a separate change that needs its own measurement.
 */
export type JsxElementConstraint = 'intrinsic' | string[] | { importedFrom: string[] };

/**
 * Where the receiver (or bare callee) of a modelled call must COME FROM.
 *
 * This is what lets a framework be pinned without trusting a variable name.
 * `store.subscribe(fn)` is a Redux contract only if `store` really is a Redux
 * store; matching the bare method name would equally accept an RxJS observable,
 * an EventEmitter, or anything else that happens to expose `subscribe` — the
 * "infer from the name" mistake, one level up from the callback.
 *
 * The receiver is traced back through the file's own imports:
 *  - `packages` alone — the receiver IS an imported binding of one of these
 *    packages (`AppRegistry` from `react-native`);
 *  - `packages` + `producers` — the receiver is the RESULT of calling one of
 *    those imported functions (`const store = configureStore(…)`), including
 *    through a destructuring (`const { handleSubmit } = useForm()`).
 *
 * Both `import` and `require` forms are followed. A receiver whose origin
 * cannot be established — most importantly one arriving as a PROP, which is how
 * React Navigation's `navigation` object usually travels — yields NO edge. That
 * is the deliberate trade: a missed edge leaves the finding at `used-in-app`,
 * which is already inside the confirmed cut, whereas a guessed one would put a
 * framework's name on a call the framework never makes.
 */
export interface CallProvenance {
  packages: string[];
  producers?: string[];
  /**
   * Resolve the provenance from the ROOT of a member chain rather than from the
   * immediate receiver: `trpc.organisation.member.invite.accept.useMutation({…})`
   * is proved by what `trpc` is, since every segment between is a generated
   * router path that exists only in the types.
   *
   * Opt-in per contract, never global. Allowing chain roots everywhere would let
   * `store.some.nested.subscribe(cb)` satisfy Redux's contract, which is a
   * different API from the one the entry documents.
   */
  chainRoot?: true;
}

/** Where a framework hands control to application code. */
export type InvocationTrigger =
  /**
   * A JSX attribute holding a callback: `<TextInput onChangeText={handler} />`.
   * Scoped to JSX elements, so a plain `{ onPress: fn }` config object is never
   * mistaken for a rendered component's prop. `on` narrows further — see
   * `JsxElementConstraint`.
   */
  | { kind: 'jsx-attr'; attr: string; on?: JsxElementConstraint }
  /**
   * A callback passed to a framework registration call:
   * `AppRegistry.registerComponent(name, factory)`. `obj` pins the receiver when
   * the API is only meaningful on it.
   *
   * `resolve` selects how the argument becomes a function:
   *  - `'handler'` (default) — the argument IS the callback: an inline arrow, a
   *    named binding, a `this.method`. The shape of `store.subscribe(cb)`.
   *  - `'component-provider'` — the argument is a component or a factory
   *    RETURNING one (`() => App`), followed through the file's imports to the
   *    imported module's default export. The shape of `registerComponent`.
   * Using the provider resolver on a plain callback silently drops every inline
   * arrow (it looks for a returned identifier and finds a statement body), which
   * is why the two are distinct rather than one lenient resolver.
   */
  | {
      kind: 'call-arg';
      obj?: string;
      method: string;
      argIndex: number;
      resolve?: 'handler' | 'component-provider';
      from?: CallProvenance;
    }
  /**
   * A callback carried by a PROPERTY of an options object handed to a call:
   * `useQuery({ queryFn })`, `useMutation({ mutationFn, onSuccess })`.
   *
   * The dominant shape of modern hook-based libraries, where the whole contract
   * arrives as one config object rather than as positional callbacks. Measured
   * on the corpus, TanStack Query alone accounts for ~600 such sites — an order
   * of magnitude more than every positional server-framework registration
   * combined.
   *
   * `prop` is matched on the object literal passed at `argIndex`, and `from`
   * pins the callee exactly as for `call-arg`. Both are required in practice:
   * a bare `handler:` key appeared 147 times in an app with neither Fastify nor
   * hapi, so the key name alone proves nothing at all.
   */
  | {
      kind: 'call-arg-prop';
      method: string;
      argIndex: number;
      prop: string;
      from?: CallProvenance;
    }
  /**
   * The default export of an ENTRY FILE, when that export is a function: the
   * framework renders it as the app's root component.
   *
   * This covers the Expo **managed workflow**, where the app performs no
   * registration of its own — `package.json` points `main` at
   * `node_modules/expo/AppEntry.js`, which does `registerRootComponent(App)` on
   * the app's default export. That file lives inside `node_modules` and is
   * therefore outside the app closure the scanner sees, so the `call-arg` model
   * above never fires and entry detection instead resolves the entry to the
   * component file itself.
   *
   * Without this, the root component has no caller: the BFS roots at the entry
   * file's MODULE SCOPE, React invokes the component, and every JSX handler edge
   * below it hangs off something unreachable. Measured on a real Expo app, all 45
   * resolved handler edges produced zero extra reachability for exactly this
   * reason (29 -> 36 functions once the root is connected).
   */
  | { kind: 'entry-default-export' }
  /**
   * A function exported from a module whose first statement is the
   * `'use server'` directive: a Server Function. The framework registers every
   * such export as an endpoint and invokes it when a client posts to it — no
   * JavaScript in the app calls it (a `<form action={fn}>` only references it,
   * usually from another file, where a JSX-attribute model cannot resolve it).
   */
  | { kind: 'use-server-export' }
  /**
   * A function exported, under one of `exports` (`default` = the default
   * export), from a file Next.js runs by NAME: the request interceptor
   * (`middleware.*`, `proxy.*` in Next 16) or the startup hooks
   * (`instrumentation.*`). Nothing in the app imports such a file or calls the
   * function — the Next server does, for every matching request or once at
   * start. The file is recognised by the shared matcher
   * (`entrypoints/next-root-files.ts`) and must be a detected ENTRY.
   */
  | { kind: 'next-root-file-export'; file: 'middleware' | 'instrumentation'; exports: string[] }
  /**
   * A callback prop handed to a component defined in the ANALYZED SOURCE, which
   * that component provably invokes. Unlike every other trigger this one is not
   * keyed by a framework's API at all — it is discovered structurally, by
   * reading the receiving component, so it carries no attribute or method name.
   */
  | { kind: 'component-prop' }
  /**
   * A call to one specific IMPORTED function, identified by where it came from
   * rather than by the name it is bound to: `import dynamic from 'next/dynamic'`,
   * `React.createElement`, and every COMPILED spelling of the same symbol —
   * `(0, _dynamic["default"])(…)` behind `_interopRequireDefault(require(…))`,
   * `_react["default"].createElement(…)`, `(0, _jsxRuntime.jsx)(…)`.
   *
   * Keyed by (module specifier, exported name), which is provenance, not a
   * name: a renamed import still matches and a same-named function from
   * anywhere else does not. It exists because a published package's `dist/` is
   * compiled — the JSX Jelly would have modelled has become calls into React's
   * runtime, which lives in a package Jelly does not analyse.
   *
   * `resolve` says what the argument at `argIndex` is:
   *  - `'handler'` — a callback the function invokes (`dynamic`'s loader);
   *  - `'component'` — a component the call RENDERS (`createElement(type)`),
   *    followed through imports, `require`, lazy bindings and `memo`/`forwardRef`
   *    to the function React calls.
   * `lazy` marks a call whose RESULT is a component: rendering that result
   * renders whatever the loader resolves to (`dynamic`, `React.lazy`).
   */
  | {
      kind: 'import-call';
      specifiers: string[];
      exports: string[];
      argIndex: number;
      resolve: 'handler' | 'component';
      lazy?: true;
    }
  /**
   * A worker started from a script the source names: `new Worker(new URL('./w.js',
   * import.meta.url))`, the same with `SharedWorker`, or a blob-URL wrapper class
   * constructed with such a URL (`worker-wrappers.ts`). The browser runs that
   * script's top level; no JavaScript call leads there. Found by
   * `framework/worker-edges.ts`, keyed by the constructor, never by a name the
   * app chose: a wrapper is a class the load closure checked at every use.
   */
  | { kind: 'worker-start' }
  /**
   * `self.onmessage = fn` (also `globalThis.` and the bare global) at the top
   * level of a script that is STARTED as a worker: the browser calls `fn` for
   * each message posted to the worker. Only in a file a `worker-start` site, a
   * worker URL, a copy rule or a served directory names — in a page the same
   * assignment is a window message handler, a different contract.
   */
  | { kind: 'worker-message-handler' };

/**
 * The DATA facet of a framework contract: what the callback is handed.
 *
 * A framework construct makes two separate statements — *"I will invoke this
 * callback"* (control) and *"what I hand it is attacker-controlled"* (data) —
 * and Marabou needs both, in different passes. Declaring them in one place is
 * what stops the two halves from drifting apart: `<TextInput onChangeText>` was
 * described in two tables, and a construct could be listed as a user-input
 * source while nothing said it was ever called.
 *
 * The CONSUMERS stay separate on purpose. The control facet becomes a synthetic
 * call-graph edge in pass 1; the data facet becomes a taint source in pass 2,
 * over a different graph. This unifies the declaration, not the code paths.
 */
export interface CallbackDataFacet {
  /** Source taxonomy (`react-native:text-input`, …) — drives runtime scoping. */
  taxonomy: string;
  /** Label shown on the taint source. */
  kind: string;
  /**
   * Property path(s) of the callback parameter that carry the payload
   * (`event.nativeEvent.data`). Absent → the whole parameter is user input.
   * A property READ materializes a flow var where a bare parameter of an
   * uncalled callback does not, which is what makes these actually propagate.
   */
  paths?: string[][];
}

export interface FrameworkInvocation {
  trigger: InvocationTrigger;
  /** Framework that owns the guarantee (grouping + evidence rendering). */
  framework: string;
  /** Short label shown on the evidence path — what the framework does. */
  label: string;
  /**
   * The documented guarantee this entry rests on. Prose, not consumed by the
   * engine: it exists so a reviewer can check the claim rather than trust it.
   */
  guarantee: string;
  /**
   * Set `false` for a construct declared ONLY for its data facet — one whose
   * invocation guarantee has not been established (or measured) yet. It then
   * contributes a taint source and NO call-graph edge. Omitted means the
   * control facet applies, which is the normal case.
   */
  invokes?: false;
  /** See `CallbackDataFacet`. Absent → the construct carries no user input. */
  source?: CallbackDataFacet;
  /**
   * Packages that must be a DEPENDENCY of the project for this model to fire.
   *
   * Measured need: a real Next.js app with zero React Native produced 59 edges
   * attributed to React Native, because `<Select onValueChange={…}>` from
   * `@radix-ui/react-select` shares an attribute name with RN's `Switch`. The
   * edge may well be real, but the justification was not — it cited React
   * Native's documentation for a Radix component. That is inference from a name
   * wearing a framework's clothes.
   *
   * Gating on the dependency list is the cheapest structural fix: a contract
   * that cites `react-native` may only speak about a project that HAS React
   * Native. It never adds an edge, it only withholds ones whose stated guarantee
   * cannot apply — so it can trade recall for correctness, never the reverse.
   *
   * Contracts already pinned by `from`/`on.importedFrom` derive this
   * automatically (see `requiredPackages`), because a resolved import IS the
   * stronger proof. Declare it explicitly only for the unconstrained entries.
   */
  requires?: string[];
}

/**
 * The STABLE id of the technique a model represents — the key the enriched flow
 * graph attributes an edge to, and the key a persisted graph is read back with.
 *
 * Built from the framework plus the trigger's DISCRIMINATING fields, because
 * those fields are the contract's identity: `requiredPackages` already derives a
 * model's gating from exactly them. Three tempting alternatives are wrong:
 *
 *  - the model's INDEX in these arrays — they are hand-edited data, so inserting
 *    a model would silently re-key every graph already written;
 *  - `label` — documented as the text shown on the evidence path, i.e. designed
 *    to be reworded;
 *  - `framework` alone — React Native has 24 models, and telling `onChangeText`
 *    from `onPress` is the entire point.
 *
 * The JSX element constraint is part of the key whenever it is present: two
 * models legitimately share an attribute across different constraints (`onChange`
 * on an intrinsic tag vs. on a Formik import), and dropping it would collide
 * them — the same Radix/React-Native confusion `requires` exists to prevent.
 *
 * `frameworkTechniqueIds` (below) pins uniqueness across the whole table by test.
 */
export function frameworkTechniqueId(model: FrameworkInvocation): string {
  const t = model.trigger;
  const base = `cg.marabou.fw:${model.framework}`;
  switch (t.kind) {
    case 'jsx-attr': {
      const on = jsxConstraintKey(t.on);
      return `${base}:jsx-attr:${t.attr}${on ? `@${on}` : ''}`;
    }
    case 'call-arg': {
      const recv = t.obj ? `${t.obj}.` : '';
      return `${base}:call-arg:${recv}${t.method}#${t.argIndex}`;
    }
    case 'call-arg-prop':
      return `${base}:call-arg-prop:${t.method}#${t.argIndex}.${t.prop}`;
    case 'entry-default-export':
      return `${base}:entry-default-export`;
    case 'use-server-export':
      return `${base}:use-server-export`;
    case 'next-root-file-export':
      return `${base}:next-root-file-export:${t.file}`;
    case 'component-prop':
      return `${base}:component-prop`;
    case 'import-call':
      return `${base}:import-call:${t.specifiers.join('|')}#${t.exports.join('|')}@${t.argIndex}`;
    case 'worker-start':
      return `${base}:worker-start`;
    case 'worker-message-handler':
      return `${base}:worker-message-handler`;
  }
}

/** Render a `JsxElementConstraint` into a key fragment (stable, order-preserving). */
function jsxConstraintKey(on: JsxElementConstraint | undefined): string | undefined {
  if (on === undefined) return undefined;
  if (on === 'intrinsic') return 'intrinsic';
  if (Array.isArray(on)) return `on:${on.join('|')}`;
  return `from:${on.importedFrom.join('|')}`;
}

/**
 * A model rendered as a technique dictionary entry.
 *
 * `guarantee` is carried VERBATIM: it is a citation with its documentation URL,
 * required on every model by test, and it is the whole answer to "why does this
 * edge exist?". Until now it was discarded at the `FrameworkCallEdge` boundary.
 */
export function frameworkTechnique(model: FrameworkInvocation): TechniqueDescriptor {
  return {
    id: frameworkTechniqueId(model),
    origin: 'marabou',
    // A framework contract ASSERTS the invocation; nothing in the JavaScript
    // expresses it. That is exactly what the reader must be able to tell apart.
    epistemics: 'modeled',
    label: model.label,
    guarantee: model.guarantee,
    framework: model.framework,
    trigger: model.trigger.kind,
  };
}

/**
 * Every model in the table, so a caller can build the technique dictionary — and
 * so a test can assert the ids are unique. A collision would silently merge two
 * frameworks' guarantees under one entry, which is precisely the mis-attribution
 * the citation requirement exists to prevent.
 */
export function allFrameworkInvocations(): FrameworkInvocation[] {
  // `FRAMEWORK_INVOCATIONS` is the whole table. `ENTRY_DEFAULT_EXPORT_INVOCATIONS`
  // is a FILTERED VIEW of it, not a separate list — concatenating the two would
  // report every entry model twice and read as an id collision.
  return FRAMEWORK_INVOCATIONS;
}

/**
 * Packages a model needs present, taking the strongest constraint it declares:
 * an explicit `requires`, else the packages its receiver/element provenance
 * already names. A model with no constraint at all is ungated.
 */
export function requiredPackages(model: FrameworkInvocation): string[] | undefined {
  if (model.requires) return model.requires;
  const t = model.trigger;
  if ((t.kind === 'call-arg' || t.kind === 'call-arg-prop') && t.from) return t.from.packages;
  if (t.kind === 'jsx-attr' && t.on && !Array.isArray(t.on) && t.on !== 'intrinsic') {
    return t.on.importedFrom;
  }
  if (t.kind === 'import-call') return [...new Set(t.specifiers.map(packageOfModuleSpecifier))];
  return undefined;
}

/** `next/dynamic` → `next`, `@scope/pkg/sub` → `@scope/pkg`. */
function packageOfModuleSpecifier(spec: string): string {
  const parts = spec.split('/');
  return spec.startsWith('@') ? parts.slice(0, 2).join('/') : parts[0]!;
}

/**
 * React Native — core components whose callback props the runtime invokes.
 *
 * Restricted to props documented on React Native's own core components. Community
 * libraries are deliberately absent: their prop names are not a contract Marabou
 * can verify, and adding them by name would be the "infer from the name" mistake.
 */
export const REACT_NATIVE_INVOCATIONS: FrameworkInvocation[] = [
  // --- text input -----------------------------------------------------------
  {
    trigger: { kind: 'jsx-attr', attr: 'onChangeText' },
    framework: 'react-native',
    label: 'RN invokes TextInput.onChangeText',
    requires: ['react-native', 'react-native-web', 'expo'],
    guarantee:
      'TextInput: "Callback that is called when the text input\'s text changes." ' +
      'reactnative.dev/docs/textinput#onchangetext',
    source: { taxonomy: 'react-native:text-input', kind: 'TextInput onChangeText' },
  },
  {
    trigger: { kind: 'jsx-attr', attr: 'onSubmitEditing' },
    framework: 'react-native',
    label: 'RN invokes TextInput.onSubmitEditing',
    requires: ['react-native', 'react-native-web', 'expo'],
    guarantee:
      'TextInput: "Callback that is called when the text input\'s submit button is pressed." ' +
      'reactnative.dev/docs/textinput#onsubmitediting',
    source: { taxonomy: 'react-native:text-input', kind: 'onSubmitEditing' },
  },
  {
    trigger: { kind: 'jsx-attr', attr: 'onEndEditing' },
    framework: 'react-native',
    label: 'RN invokes TextInput.onEndEditing',
    requires: ['react-native', 'react-native-web', 'expo'],
    guarantee:
      'TextInput: "Callback that is called when text input ends." ' +
      'reactnative.dev/docs/textinput#onendediting',
    source: { taxonomy: 'react-native:text-input', kind: 'onEndEditing' },
  },
  // --- touch / press --------------------------------------------------------
  {
    trigger: { kind: 'jsx-attr', attr: 'onPress' },
    framework: 'react-native',
    label: 'RN invokes onPress',
    requires: ['react-native', 'react-native-web', 'expo'],
    guarantee:
      'Button/Pressable/Touchable*: "Called when the touch is released." ' +
      'reactnative.dev/docs/pressable#onpress',
  },
  {
    trigger: { kind: 'jsx-attr', attr: 'onLongPress' },
    framework: 'react-native',
    label: 'RN invokes onLongPress',
    requires: ['react-native', 'react-native-web', 'expo'],
    guarantee:
      'Pressable/Touchable*: "Called if the time after onPressIn lasts longer than 500 ms." ' +
      'reactnative.dev/docs/pressable#onlongpress',
  },
  // --- selection / toggles --------------------------------------------------
  {
    trigger: { kind: 'jsx-attr', attr: 'onValueChange' },
    framework: 'react-native',
    label: 'RN invokes onValueChange',
    requires: ['react-native', 'react-native-web', 'expo'],
    guarantee:
      'Switch: "Invoked with the new value when the value changes." ' +
      'reactnative.dev/docs/switch#onvaluechange',
    source: { taxonomy: 'react-native:text-input', kind: 'onValueChange' },
  },
  // --- lists ----------------------------------------------------------------
  {
    trigger: { kind: 'jsx-attr', attr: 'onRefresh' },
    framework: 'react-native',
    label: 'RN invokes FlatList.onRefresh',
    requires: ['react-native', 'react-native-web', 'expo'],
    guarantee:
      'FlatList: "If provided, a standard RefreshControl will be added for ' +
      '\'Pull to Refresh\' functionality." reactnative.dev/docs/flatlist#onrefresh',
  },
  {
    trigger: { kind: 'jsx-attr', attr: 'onEndReached' },
    framework: 'react-native',
    label: 'RN invokes FlatList.onEndReached',
    requires: ['react-native', 'react-native-web', 'expo'],
    guarantee:
      'FlatList: "Called once when the scroll position gets within onEndReachedThreshold." ' +
      'reactnative.dev/docs/flatlist#onendreached',
  },
  // --- focus / raw change, pinned to React Native's OWN components ----------
  // These use the `importedFrom` form rather than RN's usual any-element match.
  // Measured on a real app, the same attribute names appear on `<TextInput>`
  // (react-native, documented) AND on app wrappers like `<InputTextField>` /
  // `<CalendarInput>` (no guarantee whatsoever). Matching by attribute alone
  // would model both; pinning the element's origin models only the first, and
  // leaves the wrappers to the structural prop-forwarding proof.
  {
    trigger: { kind: 'jsx-attr', attr: 'onFocus', on: { importedFrom: ['react-native'] } },
    framework: 'react-native',
    label: 'RN invokes TextInput.onFocus',
    guarantee:
      'TextInput: "Callback that is called when the text input is focused." ' +
      'reactnative.dev/docs/textinput#onfocus',
  },
  {
    trigger: { kind: 'jsx-attr', attr: 'onBlur', on: { importedFrom: ['react-native'] } },
    framework: 'react-native',
    label: 'RN invokes TextInput.onBlur',
    guarantee:
      'TextInput: "Callback that is called when the text input is blurred." ' +
      'reactnative.dev/docs/textinput#onblur',
  },
  {
    trigger: {
      kind: 'jsx-attr',
      attr: 'onChange',
      on: { importedFrom: ['react-native', '@react-native-community/datetimepicker'] },
    },
    framework: 'react-native',
    label: 'RN invokes onChange',
    guarantee:
      'TextInput: "Callback that is called when the text input\'s text changes." ' +
      'reactnative.dev/docs/textinput#onchange — and ' +
      '@react-native-community/datetimepicker: "onChange … Date change handler. This ' +
      'is called when the user changes the date or time in the UI." ' +
      'github.com/react-native-datetimepicker/datetimepicker',
  },
  // --- press lifecycle ------------------------------------------------------
  {
    trigger: { kind: 'jsx-attr', attr: 'onPressIn', on: { importedFrom: ['react-native'] } },
    framework: 'react-native',
    label: 'RN invokes onPressIn',
    guarantee:
      'Pressable: "Called immediately when a touch is engaged, before onPressOut and ' +
      'onPress." reactnative.dev/docs/pressable#onpressin',
  },
  {
    trigger: { kind: 'jsx-attr', attr: 'onPressOut', on: { importedFrom: ['react-native'] } },
    framework: 'react-native',
    label: 'RN invokes onPressOut',
    guarantee:
      'Pressable: "Called when a touch is released." ' +
      'reactnative.dev/docs/pressable#onpressout',
  },
  // --- scrolling ------------------------------------------------------------
  {
    trigger: { kind: 'jsx-attr', attr: 'onScroll' },
    framework: 'react-native',
    label: 'RN invokes ScrollView.onScroll',
    requires: ['react-native', 'react-native-web', 'expo'],
    guarantee:
      'ScrollView: "Fires at most once per frame during scrolling." ' +
      'reactnative.dev/docs/scrollview#onscroll (React DOM guarantees the same ' +
      'attribute on scrollable built-in elements: react.dev/reference/react-dom/components/common)',
  },
  // --- WebView bridge (react-native-webview, the de-facto standard) ---------
  {
    trigger: { kind: 'jsx-attr', attr: 'onMessage' },
    framework: 'react-native',
    label: 'RN invokes WebView.onMessage',
    requires: ['react-native-webview'],
    guarantee:
      'react-native-webview: "A function that is invoked when the webview calls ' +
      'window.ReactNativeWebView.postMessage." github.com/react-native-webview/react-native-webview',
    source: { taxonomy: 'react-native:webview-message', kind: 'WebView onMessage', paths: [['nativeEvent', 'data']] },
  },
  {
    // Element provenance, not `requires`: both attribute names are specific
    // enough to be app inventions on a wrapper, and the WebView import is the
    // proof that this is the library's own contract.
    trigger: {
      kind: 'jsx-attr',
      attr: 'onShouldStartLoadWithRequest',
      on: { importedFrom: ['react-native-webview'] },
    },
    framework: 'react-native',
    label: 'RN invokes WebView.onShouldStartLoadWithRequest',
    guarantee:
      'react-native-webview: "Allows custom handling of any web view requests. ' +
      'Return true from the function to continue loading the request and false to ' +
      'stop loading." Invoked per navigation request. ' +
      'github.com/react-native-webview/react-native-webview/blob/master/docs/Reference.md',
    // NOTE the payload (request.url) is remote-influenced and is a plausible taint
    // SOURCE, but the data facet is a separate claim needing its own measurement —
    // declared here as control-only on purpose.
  },
  {
    trigger: {
      kind: 'jsx-attr',
      attr: 'onNavigationStateChange',
      on: { importedFrom: ['react-native-webview'] },
    },
    framework: 'react-native',
    label: 'RN invokes WebView.onNavigationStateChange',
    guarantee:
      'react-native-webview: "Function that is invoked when the WebView loading ' +
      'starts or ends." Receives the navigation state. ' +
      'github.com/react-native-webview/react-native-webview/blob/master/docs/Reference.md',
  },
  // --- layout and images ----------------------------------------------------
  {
    // `Animated.View` resolves through the ROOT of the namespaced tag, so the
    // reanimated package is listed alongside react-native's own Animated.
    trigger: {
      kind: 'jsx-attr',
      attr: 'onLayout',
      on: { importedFrom: ['react-native', 'react-native-reanimated'] },
    },
    framework: 'react-native',
    label: 'RN invokes View.onLayout',
    guarantee:
      'View: "Invoked on mount and on layout changes." ' +
      'reactnative.dev/docs/view#onlayout',
  },
  {
    trigger: { kind: 'jsx-attr', attr: 'onLoad', on: { importedFrom: ['react-native'] } },
    framework: 'react-native',
    label: 'RN invokes Image.onLoad',
    guarantee:
      'Image: "Invoked when load completes successfully." ' +
      'reactnative.dev/docs/image#onload',
  },
  {
    trigger: { kind: 'jsx-attr', attr: 'onError', on: { importedFrom: ['react-native'] } },
    framework: 'react-native',
    label: 'RN invokes Image.onError',
    guarantee:
      'Image: "Invoked on load error." reactnative.dev/docs/image#onerror',
  },
  // --- app root -------------------------------------------------------------
  {
    trigger: {
      kind: 'call-arg',
      obj: 'AppRegistry',
      method: 'registerComponent',
      argIndex: 1,
      resolve: 'component-provider',
    },
    framework: 'react-native',
    label: 'RN renders the registered root component',
    requires: ['react-native'],
    guarantee:
      'AppRegistry: "registerComponent(appKey, componentProvider)" — RN calls the ' +
      'provider and renders the returned component when the app starts. ' +
      'reactnative.dev/docs/appregistry',
  },
  {
    trigger: {
      kind: 'call-arg',
      method: 'registerRootComponent',
      argIndex: 0,
      resolve: 'component-provider',
    },
    framework: 'expo',
    label: 'Expo renders the registered root component',
    requires: ['expo'],
    guarantee:
      'expo: "registerRootComponent(component) … sets the initial component to render." ' +
      'docs.expo.dev/versions/latest/sdk/register-root-component/',
  },
  {
    trigger: { kind: 'use-server-export' },
    framework: 'next',
    label: 'the framework invokes an exported Server Function',
    requires: ['next'],
    guarantee:
      'react.dev/reference/rsc/use-server: "Add \'use server\' at the top of an async function body to ' +
      'mark the function as callable by the client … Instead of individually marking functions with ' +
      '\'use server\', you can add the directive to the top of a file to mark all exports within that ' +
      'file as Server Functions that can be used anywhere, including imported in client code." ' +
      'nextjs.org/docs/app/getting-started/updating-data: a Server Function is invoked through a POST ' +
      'request to the route it is used on.',
  },
  {
    trigger: { kind: 'next-root-file-export', file: 'middleware', exports: ['middleware', 'proxy', 'default'] },
    framework: 'next',
    label: 'Next.js calls the exported middleware / proxy function for each matching request',
    requires: ['next'],
    guarantee:
      'nextjs.org/docs/app/api-reference/file-conventions/proxy: "The proxy.js|ts file is used to write ' +
      'Proxy and run code on the server before a request is completed … The file must export a single ' +
      'function, either as a default export or named proxy." The same page: "The middleware file ' +
      'convention is deprecated and has been renamed to proxy" — before Next 16 the file is ' +
      'middleware.js|ts and the export is named middleware.',
  },
  {
    trigger: { kind: 'next-root-file-export', file: 'instrumentation', exports: ['register', 'onRequestError', 'onRouterTransitionStart'] },
    framework: 'next',
    label: 'Next.js calls the exported instrumentation hook',
    requires: ['next'],
    guarantee:
      'nextjs.org/docs/app/api-reference/file-conventions/instrumentation: "The file exports a register ' +
      'function that is called once when a new Next.js server instance is initiated", and "You can ' +
      'optionally export an onRequestError function to track server errors". ' +
      'instrumentation-client: "onRouterTransitionStart … is called when navigation begins".',
  },
  {
    trigger: { kind: 'entry-default-export' },
    framework: 'entry-module',
    label: 'the framework renders the entry module’s default export',
    guarantee:
      'Two documented contracts share this shape. (1) File-system routing: Next.js ' +
      '("the default export of a page file is the page component" — ' +
      'nextjs.org/docs/app/api-reference/file-conventions/page), Remix, SvelteKit and ' +
      'Nuxt all render the default export of a route module, and entry detection ' +
      'roots at every one of those files. (2) Expo managed workflow: package.json ' +
      '`main` is `node_modules/expo/AppEntry.js`, which is literally ' +
      '`import App from "../../App"; registerRootComponent(App)`, so the entry ' +
      'module\'s default export IS the root component. ' +
      'docs.expo.dev/versions/latest/sdk/register-root-component/',
  },
];

/**
 * React DOM — event handlers on BUILT-IN elements.
 *
 * Every entry is pinned to `'intrinsic'` (a lowercase JSX tag). React itself
 * attaches the listener for a built-in element, which is the documented
 * guarantee; on a capitalized type the identical attribute is an ordinary prop
 * that the component may drop on the floor. Pinning is what keeps
 * `<MyComponent onClick={h}/>` from minting an edge — the exact case the
 * "never infer from a name" rule names.
 *
 * The shared reference for all of them, quoted once instead of per entry:
 * react.dev/reference/react-dom/components/common#common-props — "These events
 * fire for built-in browser components" — plus
 * react.dev/learn/responding-to-events.
 */
const DOM_EVENT_GUARANTEE =
  'React DOM attaches this listener to the built-in element it renders; the ' +
  'handler runs when the browser fires the event. Applied to lowercase (built-in) ' +
  'JSX tags only, never to a component prop of the same name. ' +
  'react.dev/reference/react-dom/components/common#common-props';

export const REACT_DOM_INVOCATIONS: FrameworkInvocation[] = (
  [
    ['onClick', 'a click on the element'],
    ['onChange', 'a change to the value of an input/select/textarea'],
    ['onInput', 'input into an editable element'],
    ['onSubmit', 'a form submission'],
    ['onKeyDown', 'a key press'],
    ['onKeyUp', 'a key release'],
    ['onFocus', 'the element receiving focus'],
    ['onBlur', 'the element losing focus'],
    // Pointer/mouse events: the same synthetic-event guarantee, measured on the
    // corpus as the largest uncovered react-dom population (canvas- and
    // menu-heavy apps wire behaviour to these rather than to onClick).
    ['onPointerDown', 'a pointer being pressed on the element'],
    ['onPointerEnter', 'a pointer entering the element'],
    ['onPointerLeave', 'a pointer leaving the element'],
    ['onMouseDown', 'a mouse button being pressed on the element'],
    ['onMouseEnter', 'the mouse entering the element'],
    ['onWheel', 'a wheel scroll over the element'],
    // Resource events, on the elements that load one (img/iframe/script/media).
    ['onLoad', 'the element\'s resource finishing loading'],
  ] as const
).map(([attr, when]) => ({
  trigger: { kind: 'jsx-attr' as const, attr, on: 'intrinsic' as const },
  framework: 'react-dom',
  label: `React DOM invokes ${attr}`,
  guarantee: `Fired on ${when}. ${DOM_EVENT_GUARANTEE}`,
}));

/**
 * Formik — the form contract, pinned to the `<Formik>` component itself.
 *
 * `onSubmit` shares its attribute name with the built-in `<form onSubmit>`
 * above; the two are separate entries because they rest on different guarantees
 * and apply to different elements, and the element constraint is what tells them
 * apart at scan time.
 *
 * `onReset` and the render-prop children are deliberately absent: the first is
 * conditional on a reset being triggered through Formik's own API rather than on
 * the form being used, and the second is a component, not a callback contract.
 */
export const FORMIK_INVOCATIONS: FrameworkInvocation[] = [
  {
    trigger: { kind: 'jsx-attr', attr: 'onSubmit', on: ['Formik'] },
    framework: 'formik',
    label: 'Formik invokes onSubmit',
    requires: ['formik'],
    guarantee:
      'Formik: "onSubmit: (values, formikBag) => void | Promise<any> — Your ' +
      'submission handler. This is required." formik.org/docs/api/formik#onsubmit',
  },
  {
    trigger: { kind: 'jsx-attr', attr: 'validate', on: ['Formik'] },
    framework: 'formik',
    label: 'Formik invokes validate',
    requires: ['formik'],
    guarantee:
      'Formik: "validate?: (values: Values) => FormikErrors<Values> | Promise<any> — ' +
      'Validate the form\'s values"; Formik calls it on change/blur/submit per ' +
      'validateOnChange/validateOnBlur. formik.org/docs/api/formik#validate',
  },
];

/**
 * Redux — the store subscription.
 *
 * `dispatch` is deliberately absent: it invokes REDUCERS, which Jelly already
 * links through the ordinary `createStore(reducer)` argument, so a model would
 * add nothing. `createListenerMiddleware`'s `startListening({ effect })` is not
 * modelled yet. The original reason — the callback rides in an options OBJECT —
 * no longer holds (`call-arg-prop` covers that shape); it is an open model to add,
 * not a limitation of the scanner.
 */
export const REDUX_INVOCATIONS: FrameworkInvocation[] = [
  {
    trigger: {
      kind: 'call-arg',
      method: 'subscribe',
      argIndex: 0,
      from: {
        packages: ['redux', '@reduxjs/toolkit'],
        producers: ['createStore', 'configureStore', 'legacy_createStore'],
      },
    },
    framework: 'redux',
    label: 'Redux invokes a store subscriber',
    guarantee:
      'redux: "subscribe(listener) — Adds a change listener. It will be called any ' +
      'time an action is dispatched." redux.js.org/api/store#subscribelistener',
  },
];

/**
 * React Navigation — screen lifecycle events.
 *
 * Pinned to a `useNavigation()` result. The dominant idiom passes `navigation`
 * as a SCREEN PROP instead, whose origin this scan cannot establish, so those
 * call sites produce no edge; `addListener` is far too generic a name to match
 * unpinned (`Linking.addListener`, `EventEmitter.addListener`).
 */
export const REACT_NAVIGATION_INVOCATIONS: FrameworkInvocation[] = [
  {
    trigger: {
      kind: 'call-arg',
      method: 'addListener',
      argIndex: 1,
      from: { packages: ['@react-navigation/native'], producers: ['useNavigation'] },
    },
    framework: 'react-navigation',
    label: 'React Navigation invokes a screen event listener',
    guarantee:
      '@react-navigation/native: "navigation.addListener(type, callback) … the ' +
      'callback will be called when the event fires" — focus, blur, state, ' +
      'beforeRemove. reactnavigation.org/docs/navigation-events',
  },
];

/**
 * react-hook-form — the validated submit handler.
 *
 * `handleSubmit(onValid)` does not call `onValid` immediately: it RETURNS a
 * submit handler that calls it once validation passes. That is the same
 * conditional standard every other entry rests on ("if this construct is
 * evaluated, the framework may invoke this callback") — an `onPress` handler
 * likewise runs only if someone presses.
 *
 * `onInvalid` (the second argument) is omitted: it fires only on a validation
 * FAILURE path, which is a weaker and rarely interesting guarantee.
 */
export const REACT_HOOK_FORM_INVOCATIONS: FrameworkInvocation[] = [
  {
    trigger: {
      kind: 'call-arg',
      method: 'handleSubmit',
      argIndex: 0,
      from: { packages: ['react-hook-form'], producers: ['useForm', 'useFormContext'] },
    },
    framework: 'react-hook-form',
    label: 'react-hook-form invokes the validated submit handler',
    guarantee:
      'react-hook-form: "handleSubmit(onValid) … This function will receive the form ' +
      'data if form validation is successful." react-hook-form.com/docs/useform/handlesubmit',
  },
];

/**
 * The app's OWN components — the one model that is not about a framework.
 *
 * `<MyButton onTap={h} />` guarantees nothing by itself: `onTap` is an ordinary
 * prop the component may ignore, and no registry could ever list it, because the
 * name is the app author's invention. But the component is IN the analyzed
 * source, so the question can be answered by reading it instead of guessing:
 * an edge is emitted only when that component provably invokes the prop, either
 * by calling it (`onTap()`, `props.onTap()`) or by handing it to an attribute
 * that is ITSELF modelled (`<Pressable onPress={onTap}>` — React Native then
 * invokes it, by the same documented guarantee that entry already cites).
 *
 * This is the generic counterpart of the framework tables: it needs no metadata,
 * benefits every framework at once, and rests on the same standard as an
 * ordinary call edge — the construct may run, therefore the callback may be
 * invoked. What cannot be proved (a component outside the analyzed source, a
 * prop only forwarded to an unmodelled destination, a chain deeper than the
 * search bound) yields no edge.
 */
export const LOCAL_COMPONENT_PROP_INVOCATION: FrameworkInvocation = {
  trigger: { kind: 'component-prop' },
  framework: 'app-component',
  label: 'a component in the app invokes this prop',
  guarantee:
    'Structural, not documentary: the receiving component is defined in the ' +
    'analyzed source and was READ, and the prop is either called there directly ' +
    'or forwarded to an attribute whose own framework guarantee is already ' +
    'modelled. Nothing is inferred from the prop name — an unproven prop yields ' +
    'no edge.',
};

/**
 * React Native platform listeners and scanner components.
 *
 * These carry BOTH facets and were the other half of the duplication: they used
 * to be declared only in `taint/registry.ts` as user-input sources, with nothing
 * saying the framework ever calls them — so the payload was tainted while the
 * handler stayed unreachable.
 *
 * Each is pinned by PROVENANCE rather than by method name, which is what makes
 * enabling the control facet safe: `onMessage` alone would match a WebView prop
 * or any emitter, and `addListener` is among the most generic names in JS. The
 * receiver must trace to the owning package — including the `messaging()` factory
 * form, where the receiver is a call RESULT and the factory's own name carries
 * the provenance.
 *
 * `onChangeValue` stays `invokes: false`: no single documented owner establishes
 * who calls it, so it contributes a taint source and no edge.
 */
export const RN_PLATFORM_CONTRACTS: FrameworkInvocation[] = [
  // --- JSX payloads without an established invocation model ------------------
  {
    trigger: { kind: 'jsx-attr', attr: 'onChangeValue' },
    framework: 'react-native',
    label: 'onChangeValue payload',
    requires: ['react-native'],
    guarantee:
      'Community input components expose `onChangeValue` with the new value as the ' +
      'payload. Declared for the DATA facet only — no single documented owner was ' +
      'established for the invocation guarantee, so it emits no edge.',
    invokes: false,
    source: { taxonomy: 'react-native:text-input', kind: 'onChangeValue' },
  },
  {
    trigger: {
      kind: 'jsx-attr',
      attr: 'onBarCodeRead',
      on: { importedFrom: ['react-native-camera', 'react-native-camera-kit'] },
    },
    framework: 'react-native-camera',
    label: 'camera invokes onBarCodeRead',
    guarantee:
      'react-native-camera: "Will call the specified method when a barcode is ' +
      'detected in the camera\'s view," handing the decoded data. Pinned to the ' +
      'camera component itself; an app wrapper around it is covered by the ' +
      'structural prop proof instead.',
    source: { taxonomy: 'react-native:scanner', kind: 'onBarCodeRead' },
  },
  {
    trigger: {
      kind: 'jsx-attr',
      attr: 'onCodeScanned',
      on: { importedFrom: ['react-native-vision-camera'] },
    },
    framework: 'react-native-vision-camera',
    label: 'camera invokes onCodeScanned',
    guarantee:
      'react-native-vision-camera: the Camera calls onCodeScanned with the scanned ' +
      'codes once a code enters the frame. Pinned to the Camera component itself.',
    source: { taxonomy: 'react-native:scanner', kind: 'onCodeScanned' },
  },
  // --- callback registrations whose payload is attacker-supplied -------------
  {
    trigger: {
      kind: 'call-arg',
      obj: 'Linking',
      method: 'addEventListener',
      argIndex: 1,
      from: { packages: ['react-native'] },
    },
    framework: 'react-native',
    label: 'Linking url event',
    guarantee:
      'Linking: the `url` event fires when the app is opened by a deep link, ' +
      'handing `{ url }`. reactnative.dev/docs/linking',
    source: { taxonomy: 'react-native:deep-link', kind: 'Linking url event', paths: [['url']] },
  },
  {
    trigger: {
      kind: 'call-arg',
      obj: 'Linking',
      method: 'addListener',
      argIndex: 1,
      from: { packages: ['react-native'] },
    },
    framework: 'react-native',
    label: 'Linking url event',
    guarantee: 'Linking: as above, the EventEmitter spelling. reactnative.dev/docs/linking',
    source: { taxonomy: 'react-native:deep-link', kind: 'Linking url event', paths: [['url']] },
  },
  {
    trigger: {
      kind: 'call-arg',
      method: 'onMessage',
      argIndex: 0,
      from: { packages: ['@react-native-firebase/messaging'], producers: ['messaging'] },
    },
    framework: 'firebase-messaging',
    label: 'messaging onMessage',
    guarantee:
      '@react-native-firebase/messaging: onMessage fires for a remote message ' +
      'received while the app is in the foreground; `.data`/`.notification` are ' +
      'attacker-supplied.',
    source: {
      taxonomy: 'react-native:push',
      kind: 'messaging onMessage',
      paths: [['data'], ['notification']],
    },
  },
  {
    trigger: {
      kind: 'call-arg',
      method: 'onNotificationOpenedApp',
      argIndex: 0,
      from: { packages: ['@react-native-firebase/messaging'], producers: ['messaging'] },
    },
    framework: 'firebase-messaging',
    label: 'notification opened',
    guarantee:
      '@react-native-firebase/messaging: fires when a notification opens the app ' +
      'from background, handing the remote message.',
    source: {
      taxonomy: 'react-native:push',
      kind: 'notification opened',
      paths: [['data'], ['notification']],
    },
  },
  {
    trigger: {
      kind: 'call-arg',
      method: 'setBackgroundMessageHandler',
      argIndex: 0,
      from: { packages: ['@react-native-firebase/messaging'], producers: ['messaging'] },
    },
    framework: 'firebase-messaging',
    label: 'background message',
    guarantee:
      '@react-native-firebase/messaging: the handler runs for a message delivered ' +
      'while the app is in the background or quit.',
    source: {
      taxonomy: 'react-native:push',
      kind: 'background message',
      paths: [['data'], ['notification']],
    },
  },
  {
    trigger: {
      kind: 'call-arg',
      method: 'addNotificationResponseReceivedListener',
      argIndex: 0,
      from: { packages: ['expo-notifications'] },
    },
    framework: 'expo-notifications',
    label: 'notification response',
    guarantee:
      'expo-notifications: the listener fires when the user interacts with a ' +
      'notification. The payload chain is deeper than the shallow anchor used here.',
    source: { taxonomy: 'react-native:push', kind: 'notification response' },
  },
  {
    trigger: {
      kind: 'call-arg',
      method: 'addNotificationReceivedListener',
      argIndex: 0,
      from: { packages: ['expo-notifications'] },
    },
    framework: 'expo-notifications',
    label: 'notification received',
    guarantee: 'expo-notifications: the listener fires when a notification arrives.',
    source: { taxonomy: 'react-native:push', kind: 'notification received' },
  },
];


/**
 * TanStack Query — the largest measured population of callback props anywhere in
 * the corpus (~600 sites across three real apps), and entirely invisible to a
 * positional-argument trigger because the whole contract arrives in one options
 * object.
 *
 * Split by HOOK on purpose. `onSuccess`/`onError`/`onSettled` were deprecated on
 * queries in v4 and REMOVED from `useQuery` in v5, while remaining fully
 * supported on `useMutation`; modelling them on the query hooks would assert a
 * guarantee the library withdrew. Every entry is pinned to the package, because
 * `onSuccess`/`onError` are among the most reused option names in JavaScript.
 */
export const TANSTACK_QUERY_INVOCATIONS: FrameworkInvocation[] = [
  ...['useQuery', 'useSuspenseQuery', 'useInfiniteQuery', 'useSuspenseInfiniteQuery'].map(
    (method) => ({
      trigger: {
        kind: 'call-arg-prop' as const,
        method,
        argIndex: 0,
        prop: 'queryFn',
        from: { packages: ['@tanstack/react-query', '@tanstack/query-core'] },
      },
      framework: 'tanstack-query',
      label: `TanStack Query invokes ${method} queryFn`,
      guarantee:
        'TanStack Query: "queryFn: (context) => Promise<TData> — The function that ' +
        'the query will use to request data." The client calls it to fetch. ' +
        'tanstack.com/query/latest/docs/framework/react/reference/useQuery',
    }),
  ),
  {
    trigger: {
      kind: 'call-arg-prop',
      method: 'useMutation',
      argIndex: 0,
      prop: 'mutationFn',
      from: { packages: ['@tanstack/react-query', '@tanstack/query-core'] },
    },
    framework: 'tanstack-query',
    label: 'TanStack Query invokes mutationFn',
    guarantee:
      'TanStack Query: "mutationFn: (variables) => Promise<TData> — A function that ' +
      'performs an asynchronous task and returns a promise." Called by `mutate`. ' +
      'tanstack.com/query/latest/docs/framework/react/reference/useMutation',
  },
  ...['onSuccess', 'onError', 'onSettled'].map((prop) => ({
    trigger: {
      kind: 'call-arg-prop' as const,
      method: 'useMutation',
      argIndex: 0,
      prop,
      from: { packages: ['@tanstack/react-query', '@tanstack/query-core'] },
    },
    framework: 'tanstack-query',
    label: `TanStack Query invokes useMutation ${prop}`,
    guarantee:
      `TanStack Query useMutation: "${prop} … will fire when the mutation ` +
      `${prop === 'onError' ? 'encounters an error' : prop === 'onSettled' ? 'is either successfully fetched or encounters an error' : 'is successful'}". ` +
      'Deliberately NOT modelled on useQuery, where these were removed in v5. ' +
      'tanstack.com/query/latest/docs/framework/react/reference/useMutation',
  })),
  {
    trigger: {
      kind: 'call-arg-prop',
      method: 'useMutation',
      argIndex: 0,
      prop: 'onMutate',
      from: { packages: ['@tanstack/react-query', '@tanstack/query-core'] },
    },
    framework: 'tanstack-query',
    label: 'TanStack Query invokes useMutation onMutate',
    guarantee:
      'TanStack Query useMutation: "onMutate: (variables) => Promise<TContext | void> ' +
      '— This function will fire before the mutation function is fired." Same ' +
      'lifecycle as onSuccess/onError/onSettled, and equally present in v5. ' +
      'tanstack.com/query/latest/docs/framework/react/reference/useMutation',
  },
  // The per-CALL callbacks: `mutate(vars, { onSuccess })`. A different argument
  // index and a different receiver — `mutate` is destructured out of the hook's
  // result, which is the `producers` (bare-callee) shape react-hook-form uses for
  // `handleSubmit`. Without the provenance this would match any `mutate(…)`.
  ...['onSuccess', 'onError', 'onSettled'].map((prop) => ({
    trigger: {
      kind: 'call-arg-prop' as const,
      method: 'mutate',
      argIndex: 1,
      prop,
      from: {
        packages: ['@tanstack/react-query', '@tanstack/query-core'],
        producers: ['useMutation'],
      },
    },
    framework: 'tanstack-query',
    label: `TanStack Query invokes mutate ${prop}`,
    guarantee:
      'TanStack Query useMutation: "mutate(variables, { onSuccess, onError, onSettled })" ' +
      '— "these callbacks … will be fired in addition to the ones defined on useMutation". ' +
      'tanstack.com/query/latest/docs/framework/react/reference/useMutation',
  })),
];

/**
 * Apollo Client — the same options-object shape, one package over.
 *
 * The callbacks sit at argument 1 on EVERY hook, because the GraphQL document is
 * argument 0: `useQuery(QUERY, options)`, `useLazyQuery(QUERY, options)`,
 * `useMutation(MUTATION, options)`, `useSubscription(SUBSCRIPTION, options)`
 * (`@apollo/client/react/hooks/*.d.ts`). `useMutation`/`useSubscription` were once
 * modelled at argument 0 — the document — so those contracts never fired.
 *
 * The callback NAMES differ: queries and mutations complete through `onCompleted`,
 * a subscription through `onComplete` (`BaseSubscriptionOptions` has no
 * `onCompleted`). Only the hooks whose documentation states the callback fires are
 * modelled.
 */
export const APOLLO_INVOCATIONS: FrameworkInvocation[] = [
  'useQuery',
  'useLazyQuery',
  'useMutation',
  'useSubscription',
].flatMap((method) =>
  [method === 'useSubscription' ? 'onComplete' : 'onCompleted', 'onError'].map((prop) => ({
    trigger: {
      kind: 'call-arg-prop' as const,
      method,
      argIndex: 1,
      prop,
      from: { packages: ['@apollo/client'] },
    },
    framework: 'apollo',
    label: `Apollo invokes ${method} ${prop}`,
    guarantee:
      `@apollo/client ${method}: "${prop}" is a callback the hook executes once the ` +
      `operation ${prop === 'onError' ? 'errors' : 'completes'}. ` +
      (method === 'useSubscription'
        ? 'apollographql.com/docs/react/data/subscriptions'
        : method === 'useMutation'
          ? 'apollographql.com/docs/react/data/mutations'
          : 'apollographql.com/docs/react/data/queries'),
  })),
);


/**
 * tRPC — TanStack Query reached through a generated router proxy.
 *
 * `trpc.organisation.member.invite.accept.useMutation({ onSuccess })` is a
 * TanStack mutation underneath: tRPC documents that its hooks accept the
 * TanStack options and forwards them. What no positional or receiver rule can
 * see is WHICH object `useMutation` belongs to — every segment between `trpc`
 * and the hook is a router path that exists only in the types. Hence
 * `chainRoot`: the proof is what `trpc` itself is, namely the result of
 * `createTRPCReact`/`createTRPCNext` from a tRPC package.
 *
 * Measured: 120 such sites in one real app, all correctly refused before this,
 * because provenance would not accept a dynamic member chain.
 *
 * ARGUMENT INDEX differs from plain TanStack: a tRPC query takes the procedure
 * INPUT first (`useQuery(input, opts)`), while a mutation takes options first.
 * Getting this wrong would silently match the input object instead.
 */
const TRPC_FROM = {
  packages: ['@trpc/react-query', '@trpc/next', '@trpc/client'],
  producers: ['createTRPCReact', 'createTRPCNext', 'createTRPCClient'],
  chainRoot: true as const,
};

export const TRPC_INVOCATIONS: FrameworkInvocation[] = [
  ...['onSuccess', 'onError', 'onSettled'].map((prop) => ({
    trigger: {
      kind: 'call-arg-prop' as const,
      method: 'useMutation',
      argIndex: 0,
      prop,
      from: TRPC_FROM,
    },
    framework: 'trpc',
    label: `tRPC invokes useMutation ${prop}`,
    guarantee:
      'tRPC react-query: "useMutation … accepts the same options as TanStack ' +
      `Query's useMutation", so ${prop} fires on the documented TanStack ` +
      'schedule. trpc.io/docs/client/react/useMutation',
  })),
  ...['onSuccess', 'onError', 'onSettled'].map((prop) => ({
    trigger: {
      kind: 'call-arg-prop' as const,
      method: 'useQuery',
      argIndex: 1,
      prop,
      from: TRPC_FROM,
    },
    framework: 'trpc',
    label: `tRPC invokes useQuery ${prop}`,
    guarantee:
      'tRPC react-query: "useQuery(input, opts)" — the procedure INPUT is the ' +
      'first argument and the TanStack options the second. trpc.io/docs/client/react/useQuery',
  })),
];


/**
 * Radix UI — the primitives behind most modern React design systems.
 *
 * These entered the registry because of a DEFECT the corpus exposed: a Next.js
 * app with zero React Native produced 59 edges citing React Native's `Switch`
 * documentation, purely because `onValueChange` is also a Radix Select prop.
 * Dependency gating (P4) correctly withheld those edges, which left the sites
 * unmodelled — this is the honest way to recover them: state Radix's OWN
 * guarantee instead of borrowing another framework's.
 *
 * Pinned by element provenance, and the lookup resolves the ROOT of a namespaced
 * tag, since these are used as `<Select.Root>` / `<SelectPrimitive.Root>` after
 * a namespace import. A design system that re-exports them as its own component
 * (`<Select>` from `@/components/ui/select`) is NOT matched here — that is the
 * structural prop-forwarding proof's job, and it resolves through this contract
 * once the wrapper hands the prop to the primitive.
 */
const RADIX_VALUE_CHANGE = [
  '@radix-ui/react-select', '@radix-ui/react-tabs', '@radix-ui/react-radio-group',
  '@radix-ui/react-slider', '@radix-ui/react-toggle-group', '@radix-ui/react-accordion',
  '@radix-ui/react-navigation-menu',
];
const RADIX_OPEN_CHANGE = [
  '@radix-ui/react-dialog', '@radix-ui/react-alert-dialog', '@radix-ui/react-popover',
  '@radix-ui/react-dropdown-menu', '@radix-ui/react-context-menu', '@radix-ui/react-collapsible',
  '@radix-ui/react-tooltip', '@radix-ui/react-hover-card', '@radix-ui/react-menubar',
];
const RADIX_CHECKED_CHANGE = [
  '@radix-ui/react-checkbox', '@radix-ui/react-switch', '@radix-ui/react-dropdown-menu',
  '@radix-ui/react-context-menu', '@radix-ui/react-menubar',
];
/** `Item`'s `onSelect` — the same contract on all three menu primitives. */
const RADIX_ITEM_SELECT = [
  '@radix-ui/react-dropdown-menu', '@radix-ui/react-context-menu', '@radix-ui/react-menubar',
];

export const RADIX_INVOCATIONS: FrameworkInvocation[] = [
  {
    trigger: { kind: 'jsx-attr', attr: 'onValueChange', on: { importedFrom: RADIX_VALUE_CHANGE } },
    framework: 'radix-ui',
    label: 'Radix invokes onValueChange',
    guarantee:
      'Radix UI: "onValueChange — Event handler called when the value changes." ' +
      'Documented on Select/Tabs/RadioGroup/Slider/ToggleGroup/Accordion Root. ' +
      'radix-ui.com/primitives/docs/components/select',
  },
  {
    trigger: { kind: 'jsx-attr', attr: 'onOpenChange', on: { importedFrom: RADIX_OPEN_CHANGE } },
    framework: 'radix-ui',
    label: 'Radix invokes onOpenChange',
    guarantee:
      'Radix UI: "onOpenChange — Event handler called when the open state of the ' +
      'component changes." Documented on Dialog/Popover/DropdownMenu/Collapsible/ ' +
      'Tooltip Root. radix-ui.com/primitives/docs/components/dialog',
  },
  {
    trigger: { kind: 'jsx-attr', attr: 'onCheckedChange', on: { importedFrom: RADIX_CHECKED_CHANGE } },
    framework: 'radix-ui',
    label: 'Radix invokes onCheckedChange',
    guarantee:
      'Radix UI: "onCheckedChange — Event handler called when the checked state ' +
      'changes." Documented on Checkbox/Switch Root and the CheckboxItem menu ' +
      'items. radix-ui.com/primitives/docs/components/checkbox',
  },
  {
    trigger: {
      kind: 'jsx-attr',
      attr: 'onPressedChange',
      on: { importedFrom: ['@radix-ui/react-toggle', '@radix-ui/react-toggle-group'] },
    },
    framework: 'radix-ui',
    label: 'Radix invokes onPressedChange',
    guarantee:
      'Radix UI Toggle: "onPressedChange — Event handler called when the pressed ' +
      'state of the toggle changes." radix-ui.com/primitives/docs/components/toggle',
  },
  {
    // The shadcn-style `<DropdownMenuItem>` wrapper is deliberately NOT matched
    // here — it re-exports the primitive, so the structural prop proof resolves
    // THROUGH this contract once the wrapper forwards the prop.
    trigger: { kind: 'jsx-attr', attr: 'onSelect', on: { importedFrom: RADIX_ITEM_SELECT } },
    framework: 'radix-ui',
    label: 'Radix invokes onSelect',
    guarantee:
      'Radix UI DropdownMenu.Item: "onSelect — Event handler called when the user ' +
      'selects an item (via mouse or keyboard)." Documented identically on ' +
      'ContextMenu.Item and Menubar.Item. ' +
      'radix-ui.com/primitives/docs/components/dropdown-menu',
  },
];

/**
 * Lazy loading and compiled rendering — the edges a MICRO-FRONTEND loses.
 *
 * Jelly models JSX itself: `<Chart/>` in the app's own source is a call to
 * `Chart`. Two shapes defeat it, and both are how a micro-frontend is built:
 *
 *  - `const Page = dynamic(() => import('@acme/page'))` — the component is the
 *    RESULT of a call into `next`, which is outside the analysis, so `<Page/>`
 *    resolves to nothing and the whole package hangs off no caller;
 *  - a published package's `dist/` is COMPILED: its JSX has become
 *    `React.createElement(Comp)` / `jsx(Comp)`, calls into `react`, which is not
 *    analysed either — so no render inside the package is an edge.
 *
 * Measured on mfe_web: 73 of 78 pages load one of 24 `@acme` packages this
 * way, and 673 of their 3852 compiled files render through `createElement` — the
 * UI was reachable only up to the page that loads it.
 *
 * A lazy call's component is the loaded MODULE's default export (or the member
 * the loader picks with `.then(m => m.X)`), and a render target is accepted only
 * when its file is in the analysed closure: a package the analysis does not
 * include yields no edge rather than a guess.
 */
export const LAZY_AND_RENDER_INVOCATIONS: FrameworkInvocation[] = [
  {
    trigger: {
      kind: 'import-call',
      specifiers: ['next/dynamic'],
      exports: ['default'],
      argIndex: 0,
      resolve: 'handler',
      lazy: true,
    },
    framework: 'next',
    label: 'Next.js loads and renders a dynamic() component',
    guarantee:
      'next/dynamic takes a loader returning a Promise of a module (`() => import(…)`); ' +
      'Next calls the loader when the returned component is rendered (or preloaded) and ' +
      'renders the module\'s default export, or the member the promise resolves to. It is ' +
      'documented as a composite of React.lazy and Suspense. ' +
      'nextjs.org/docs/pages/building-your-application/optimizing/lazy-loading',
  },
  {
    trigger: {
      kind: 'import-call',
      specifiers: ['react'],
      exports: ['lazy'],
      argIndex: 0,
      resolve: 'handler',
      lazy: true,
    },
    framework: 'react',
    label: 'React loads and renders a lazy() component',
    guarantee:
      'React lazy(load): React calls `load` the first time the returned component is ' +
      'rendered, and renders the default export of the module the promise resolves to. ' +
      'react.dev/reference/react/lazy',
  },
  {
    trigger: {
      kind: 'import-call',
      specifiers: ['react'],
      exports: ['createElement'],
      argIndex: 0,
      resolve: 'component',
    },
    framework: 'react',
    label: 'React renders the component passed to createElement',
    guarantee:
      'React createElement(type, props, …children): `type` may be a component, and ' +
      'rendering the returned element makes React call it. Classic compiled JSX is ' +
      'exactly this call. react.dev/reference/react/createElement',
  },
  {
    trigger: {
      kind: 'import-call',
      specifiers: ['react/jsx-runtime', 'react/jsx-dev-runtime'],
      exports: ['jsx', 'jsxs', 'jsxDEV'],
      argIndex: 0,
      resolve: 'component',
    },
    framework: 'react',
    label: 'React renders the component passed to the JSX runtime',
    guarantee:
      'The automatic JSX runtime compiles `<Comp/>` to `jsx(Comp, props)` from ' +
      'react/jsx-runtime — the same element construction as createElement(type), so ' +
      'rendering it makes React call Comp. ' +
      'legacy.reactjs.org/blog/2020/09/22/introducing-the-new-jsx-transform.html',
  },
];

/** Every framework model currently registered. */
/**
 * Web Workers — the browser starts the script and delivers its messages.
 * Structural, not name-based: see the two trigger kinds.
 */
export const WEB_WORKER_INVOCATIONS: FrameworkInvocation[] = [
  {
    trigger: { kind: 'worker-start' },
    framework: 'web-workers',
    label: 'the browser runs the worker script',
    guarantee:
      'The Worker(scriptURL) constructor fetches the script at scriptURL and runs it as the top level of a new ' +
      'worker global scope; SharedWorker does the same for the first connection. ' +
      'html.spec.whatwg.org/multipage/workers.html#dom-worker',
  },
  {
    trigger: { kind: 'worker-message-handler' },
    framework: 'web-workers',
    label: 'the browser delivers a posted message to the worker',
    guarantee:
      'worker.postMessage(message) queues a message event on the worker global scope, and the onmessage event ' +
      'handler IDL attribute of DedicatedWorkerGlobalScope is invoked for it. ' +
      'html.spec.whatwg.org/multipage/workers.html#handler-dedicatedworkerglobalscope-onmessage',
  },
];

export const FRAMEWORK_INVOCATIONS: FrameworkInvocation[] = [
  LOCAL_COMPONENT_PROP_INVOCATION,
  ...RN_PLATFORM_CONTRACTS,
  ...REACT_NATIVE_INVOCATIONS,
  ...REACT_DOM_INVOCATIONS,
  ...FORMIK_INVOCATIONS,
  ...REDUX_INVOCATIONS,
  ...REACT_NAVIGATION_INVOCATIONS,
  ...REACT_HOOK_FORM_INVOCATIONS,
  ...TANSTACK_QUERY_INVOCATIONS,
  ...APOLLO_INVOCATIONS,
  ...TRPC_INVOCATIONS,
  ...RADIX_INVOCATIONS,
  ...LAZY_AND_RENDER_INVOCATIONS,
  ...WEB_WORKER_INVOCATIONS,
];

/**
 * JSX-attribute triggers, indexed by attribute name (the scan's hot lookup).
 *
 * A LIST per attribute, mirroring `CALL_INVOCATION_METHODS`: one attribute can
 * carry genuinely different guarantees on different elements — `onSubmit` is
 * React DOM's on `<form>` and Formik's on `<Formik>`. The scan takes the first
 * entry whose element constraint matches, so each element gets the one model
 * that actually applies to it and the evidence names the right framework.
 */
export const JSX_INVOCATION_ATTRS = new Map<string, FrameworkInvocation[]>();
for (const m of FRAMEWORK_INVOCATIONS) {
  if (m.trigger.kind !== 'jsx-attr' || m.invokes === false) continue;
  const list = JSX_INVOCATION_ATTRS.get(m.trigger.attr) ?? [];
  list.push(m);
  JSX_INVOCATION_ATTRS.set(m.trigger.attr, list);
}
// MOST SPECIFIC FIRST. The scan takes the first model whose element constraint
// matches, so an UNCONSTRAINED entry placed earlier would shadow every pinned
// one for that attribute — React Native's any-element `onValueChange` would
// claim `<Select.Root>` and the evidence would cite the wrong framework's docs.
// Ordering by how much the constraint proves keeps attribution honest:
// element provenance > named components > intrinsic tags > unconstrained.
const JSX_CONSTRAINT_RANK = (m: FrameworkInvocation): number => {
  const on = m.trigger.kind === 'jsx-attr' ? m.trigger.on : undefined;
  if (on === undefined) return 3;
  if (on === 'intrinsic') return 2;
  return Array.isArray(on) ? 1 : 0;
};
for (const list of JSX_INVOCATION_ATTRS.values()) {
  list.sort((a, b) => JSX_CONSTRAINT_RANK(a) - JSX_CONSTRAINT_RANK(b));
}

/**
 * Does `model` apply to a JSX element named `elementName`?
 *
 * `intrinsic` = a lowercase tag, which is React's own rule for "this is a
 * built-in element I render" (a capitalized type is a component). Shared by the
 * scanner and its tests so the soundness rule has exactly one definition.
 */
export function jsxModelAppliesTo(
  model: FrameworkInvocation,
  elementName: string,
  /**
   * Where each local name in the file was imported from. Required only by the
   * `{ importedFrom }` form; omitting it makes that form match NOTHING, which is
   * the safe direction (no proof available → no edge).
   */
  elementPackage?: (name: string) => string | undefined,
): boolean {
  if (model.trigger.kind !== 'jsx-attr') return false;
  const on = model.trigger.on;
  if (on === undefined) return true;
  // A member/namespaced tag (`<Foo.Bar>`) is never a built-in element.
  if (on === 'intrinsic') return /^[a-z][a-z0-9-]*$/.test(elementName);
  if (Array.isArray(on)) return on.includes(elementName);
  const pkg = elementPackage?.(elementName);
  return pkg !== undefined && on.importedFrom.includes(pkg);
}

/** `'use server'` module exports (Server Functions the framework invokes). */
export const USE_SERVER_EXPORT_INVOCATIONS: FrameworkInvocation[] =
  FRAMEWORK_INVOCATIONS.filter((m) => m.trigger.kind === 'use-server-export');

/** Exports of the files Next.js runs by name (middleware / proxy, instrumentation). */
export const NEXT_ROOT_FILE_EXPORT_INVOCATIONS: FrameworkInvocation[] =
  FRAMEWORK_INVOCATIONS.filter((m) => m.trigger.kind === 'next-root-file-export');

/** Entry-file default-export triggers (the app root component). */
export const ENTRY_DEFAULT_EXPORT_INVOCATIONS: FrameworkInvocation[] =
  FRAMEWORK_INVOCATIONS.filter((m) => m.trigger.kind === 'entry-default-export');

/** Call-argument triggers, indexed by method name (a method may have >1 entry). */
export const CALL_INVOCATION_METHODS = new Map<string, FrameworkInvocation[]>();
for (const m of FRAMEWORK_INVOCATIONS) {
  if ((m.trigger.kind !== 'call-arg' && m.trigger.kind !== 'call-arg-prop') || m.invokes === false)
    continue;
  const list = CALL_INVOCATION_METHODS.get(m.trigger.method) ?? [];
  list.push(m);
  CALL_INVOCATION_METHODS.set(m.trigger.method, list);
}

/** Imported-symbol triggers (`import-call`), in registry order. */
export const IMPORT_CALL_INVOCATIONS: FrameworkInvocation[] = FRAMEWORK_INVOCATIONS.filter(
  (m) => m.trigger.kind === 'import-call' && m.invokes !== false,
);


// --- derived views for the TAINT pass ---------------------------------------
// The data facet, projected into the exact shapes `taint/sources.ts` already
// consumes. Deriving instead of duplicating is the whole point of P3: one
// construct is described once, and the two passes each take the half they need.

/** JSX attributes whose payload is user input → `{ taxonomy, kind }`. */
export const JSX_SOURCE_CONTRACTS = new Map<string, { taxonomy: string; kind: string }>(
  FRAMEWORK_INVOCATIONS.flatMap((m) =>
    m.trigger.kind === 'jsx-attr' && m.source
      ? [[m.trigger.attr, { taxonomy: m.source.taxonomy, kind: m.source.kind }] as const]
      : [],
  ),
);

/** JSX attributes whose payload is a PROPERTY of the event, not the bare param. */
export const JSX_SOURCE_PATHS: Record<string, string[][]> = Object.fromEntries(
  FRAMEWORK_INVOCATIONS.flatMap((m) =>
    m.trigger.kind === 'jsx-attr' && m.source?.paths ? [[m.trigger.attr, m.source.paths]] : [],
  ),
);

/** Calls whose Nth argument is a user-input CALLBACK. */
export const CALLBACK_SOURCE_CONTRACTS = FRAMEWORK_INVOCATIONS.flatMap((m) =>
  m.trigger.kind === 'call-arg' && m.source
    ? [
        {
          ...(m.trigger.obj ? { obj: m.trigger.obj } : {}),
          method: m.trigger.method,
          argIndex: m.trigger.argIndex,
          taxonomy: m.source.taxonomy,
          label: m.source.kind,
          ...(m.source.paths ? { paths: m.source.paths } : {}),
        },
      ]
    : [],
);
