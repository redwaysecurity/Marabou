import { afterAll, afterEach, describe, expect, it } from 'vitest';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { scanFrameworkInvocations } from '../../src/reachability/framework/invocations.js';
import {
  CALL_INVOCATION_METHODS,
  FRAMEWORK_INVOCATIONS,
  JSX_INVOCATION_ATTRS,
} from '../../src/reachability/framework/registry.js';

/**
 * Unit tests for the framework-invocation SCANNER — no Jelly, no call graph.
 * They pin the two things that make the models sound:
 *   1. an edge is produced only where a framework's contract guarantees a call;
 *   2. anything the scan cannot PROVE yields no edge at all (dropping an edge is
 *      safe — the finding stays `used-in-app`, which is already in the confirmed
 *      cut — whereas inventing one would misattribute reachability).
 */
const roots: string[] = [];
afterAll(async () => {
  for (const r of roots) await fs.rm(r, { recursive: true, force: true });
});

/** Write `files` into a fresh temp dir and scan it. */
async function scan(files: Record<string, string>) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-fw-'));
  roots.push(dir);
  const written: string[] = [];
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, rel);
    await fs.mkdir(path.dirname(abs), { recursive: true });
    await fs.writeFile(abs, content);
    written.push(abs);
  }
  return { dir, edges: await scanFrameworkInvocations(written) };
}


/**
 * Scan with an explicit declared-dependency set — what the pipeline always
 * passes. Needed whenever an attribute is ALSO claimed by an unconstrained
 * model (React Native's `onValueChange` matches any element), because the
 * dependency gate is what keeps that model out of a non-RN project.
 */
async function scanWithDeps(files: Record<string, string>, deps: string[]) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-fw-'));
  roots.push(dir);
  const written: string[] = [];
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, rel);
    await fs.mkdir(path.dirname(abs), { recursive: true });
    await fs.writeFile(abs, content);
    written.push(abs);
  }
  return scanFrameworkInvocations(written, [], new Set(deps));
}

/** As {@link scanWithDeps}, with the files named in `entries` as the detected entry points. */
async function scanWithEntries(files: Record<string, string>, entries: string[], deps: string[]) {
  const dir = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-fw-')));
  roots.push(dir);
  const written: string[] = [];
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, rel);
    await fs.mkdir(path.dirname(abs), { recursive: true });
    await fs.writeFile(abs, content);
    written.push(abs);
  }
  return scanFrameworkInvocations(written, entries.map((e) => path.join(dir, e)), new Set(deps), dir);
}

const labels = (edges: Awaited<ReturnType<typeof scan>>['edges']) =>
  edges.map((e) => e.model.label).sort();

describe('framework registry', () => {
  it('every model cites a documented guarantee', () => {
    // The rule that keeps this sound: an entry may never rest on a name alone.
    for (const m of FRAMEWORK_INVOCATIONS) {
      expect(m.guarantee.length, `${m.label} has no guarantee`).toBeGreaterThan(20);
      expect(m.framework.length).toBeGreaterThan(0);
    }
  });

  it('indexes JSX attributes and call methods without losing entries', () => {
    // `invokes: false` contracts are declared for their DATA facet only, so they
    // must NOT reach the control-flow indexes — that exclusion is the mechanism
    // keeping the unification behaviour-neutral.
    const invoking = FRAMEWORK_INVOCATIONS.filter((m) => m.invokes !== false);
    const jsx = invoking.filter((m) => m.trigger.kind === 'jsx-attr').length;
    // Both call-shaped triggers share one index, keyed by method name.
    const calls = invoking.filter(
      (m) => m.trigger.kind === 'call-arg' || m.trigger.kind === 'call-arg-prop',
    ).length;
    // Both indexes are LISTS per key: one attribute can carry different
    // guarantees on different elements (`onSubmit` on `<form>` vs `<Formik>`).
    expect([...JSX_INVOCATION_ATTRS.values()].flat()).toHaveLength(jsx);
    expect([...CALL_INVOCATION_METHODS.values()].flat()).toHaveLength(calls);
  });

  it('gives every attribute shared by two frameworks a distinct element constraint', () => {
    // Two models for one attribute are only distinguishable if their element
    // constraints differ — otherwise the first would always shadow the second.
    for (const [attr, models] of JSX_INVOCATION_ATTRS) {
      if (models.length < 2) continue;
      const constraints = models.map((m) =>
        JSON.stringify(m.trigger.kind === 'jsx-attr' ? (m.trigger.on ?? null) : null),
      );
      expect(new Set(constraints).size, `${attr} has ambiguous models`).toBe(models.length);
    }
  });
});

describe('scanFrameworkInvocations — JSX handlers', () => {
  it('links a named handler referenced by a JSX prop', async () => {
    const { edges } = await scan({
      'App.tsx': `
        import { TextInput } from 'react-native';
        function handleInput(t) { return t; }
        export default function App() {
          return <TextInput onChangeText={handleInput} />;
        }`,
    });
    expect(labels(edges)).toEqual(['RN invokes TextInput.onChangeText']);
    // Caller = the component evaluating the JSX; callee = the handler.
    expect(edges[0]!.callee.startLine).toBe(3);
    expect(edges[0]!.caller.startLine).toBe(4);
  });

  it('links an inline arrow handler', async () => {
    const { edges } = await scan({
      'App.tsx': `
        import { Button } from 'react-native';
        export default function App() {
          return <Button onPress={() => console.log('x')} />;
        }`,
    });
    expect(labels(edges)).toEqual(['RN invokes onPress']);
  });

  it('unwraps useCallback, the dominant modern-React shape', async () => {
    const { edges } = await scan({
      'App.tsx': `
        import { TextInput } from 'react-native';
        export default function App() {
          const onText = useCallback((t) => sink(t), []);
          return <TextInput onChangeText={onText} />;
        }`,
    });
    expect(labels(edges)).toEqual(['RN invokes TextInput.onChangeText']);
  });

  it('links a class handler assigned to this', async () => {
    const { edges } = await scan({
      'App.tsx': `
        import { Button } from 'react-native';
        export default class App extends React.Component {
          handlePress = () => { sink(1); };
          render() { return <Button onPress={this.handlePress} />; }
        }`,
    });
    expect(labels(edges)).toEqual(['RN invokes onPress']);
  });

  it('does NOT link an unknown attribute', async () => {
    // `onWhatever` is not in the registry: no documented guarantee, no edge.
    const { edges } = await scan({
      'App.tsx': `
        export default function App() {
          return <Thing onWhatever={handler} />;
        }
        function handler() {}`,
    });
    expect(edges).toEqual([]);
  });

  it('does NOT link a plain object property that merely looks like a prop', async () => {
    // The trigger is scoped to JSX attributes. A config object with an `onPress`
    // key is not a rendered component, so inferring a call would be the
    // "guess from the name" mistake the registry exists to avoid.
    const { edges } = await scan({
      'config.ts': `
        function handler() {}
        export const config = { onPress: handler, onChangeText: handler };`,
    });
    expect(edges).toEqual([]);
  });

  it('does NOT link a handler it cannot resolve to a definition', async () => {
    // Arrives as a prop — the definition is in another component, unprovable here.
    const { edges } = await scan({
      'App.tsx': `
        import { Button } from 'react-native';
        export default function App(props) {
          return <Button onPress={props.onTap} />;
        }`,
    });
    expect(edges).toEqual([]);
  });
});

describe('scanFrameworkInvocations — root component registration', () => {
  it('follows registerComponent through the provider and the import', async () => {
    const { edges } = await scan({
      'index.js': `
        import { AppRegistry } from 'react-native';
        import App from './src/App';
        AppRegistry.registerComponent('app', () => App);`,
      'src/App.tsx': `
        export default function App() { return null; }`,
    });
    expect(labels(edges)).toEqual(['RN renders the registered root component']);
    // The callee must land in the OTHER file — the import was followed.
    expect(edges[0]!.callee.file.endsWith('src/App.tsx')).toBe(true);
    expect(edges[0]!.caller.file.endsWith('index.js')).toBe(true);
  });

  it('supports Expo registerRootComponent taking the component directly', async () => {
    const { edges } = await scan({
      'index.js': `
        import { registerRootComponent } from 'expo';
        import App from './App';
        registerRootComponent(App);`,
      'App.tsx': `export default function App() { return null; }`,
    });
    expect(labels(edges)).toEqual(['Expo renders the registered root component']);
  });

  it('honours the receiver pin — registerComponent on another object is not RN', async () => {
    const { edges } = await scan({
      'index.js': `
        import App from './App';
        MyOwnRegistry.registerComponent('app', () => App);`,
      'App.tsx': `export default function App() { return null; }`,
    });
    expect(edges).toEqual([]);
  });

  it('does NOT link a provider whose component cannot be resolved', async () => {
    const { edges } = await scan({
      'index.js': `
        import { AppRegistry } from 'react-native';
        AppRegistry.registerComponent('app', () => require('./dynamic').default);`,
    });
    expect(edges).toEqual([]);
  });
});

describe('scanFrameworkInvocations — entry-file root component (Expo managed)', () => {
  // Expo managed workflow: package.json `main` points into node_modules
  // (expo/AppEntry.js), which registers the app's default export. That file is
  // outside the app closure, so entry detection lands on the component file
  // itself and the root component ends up with no caller — orphaning every
  // handler edge below it. Measured on a real Expo app: 45 resolved handler
  // edges bought ZERO reachability until the root was connected (29 -> 36).
  it('links the entry file module scope to its default-exported component', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-fw-'));
    roots.push(dir);
    const app = path.join(dir, 'App.tsx');
    await fs.writeFile(
      app,
      `import { Button } from 'react-native';
       function press() { sink(1); }
       export default function App() { return <Button onPress={press} />; }`,
    );
    const edges = await scanFrameworkInvocations([app], [app]);
    expect(labels(edges).sort()).toEqual([
      'RN invokes onPress',
      'the framework renders the entry module’s default export',
    ]);
  });

  it('does NOT fire when the file is not an entry point', async () => {
    // The same file, not passed as an entry: only the handler edge remains. This
    // is what keeps the model from asserting that every default-exported
    // component in the app is framework-rendered.
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-fw-'));
    roots.push(dir);
    const f = path.join(dir, 'Screen.tsx');
    await fs.writeFile(
      f,
      `import { Button } from 'react-native';
       function press() { sink(1); }
       export default function Screen() { return <Button onPress={press} />; }`,
    );
    expect(labels(await scanFrameworkInvocations([f], []))).toEqual(['RN invokes onPress']);
  });

  it('does NOT fire when the default export is not a function', async () => {
    // A default-exported config object is not a component; inventing an edge to
    // it would be the "guess from position" mistake.
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-fw-'));
    roots.push(dir);
    const f = path.join(dir, 'config.ts');
    await fs.writeFile(f, `export default { name: 'app', version: 1 };`);
    expect(await scanFrameworkInvocations([f], [f])).toEqual([]);
  });

  it('resolves a default export that names a function declared above it', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-fw-'));
    roots.push(dir);
    const f = path.join(dir, 'App.tsx');
    await fs.writeFile(f, `function App() { return null; }
export default App;`);
    expect(labels(await scanFrameworkInvocations([f], [f]))).toEqual([
      'the framework renders the entry module’s default export',
    ]);
  });
});

describe('scanFrameworkInvocations — robustness', () => {
  it('skips an unparseable file instead of failing the scan', async () => {
    const { edges } = await scan({
      'broken.ts': 'this is (((not javascript',
      'App.tsx': `
        import { Button } from 'react-native';
        function h() {}
        export default function App() { return <Button onPress={h} />; }`,
    });
    // The good file still contributes.
    expect(labels(edges)).toEqual(['RN invokes onPress']);
  });

  it('returns nothing for an empty file list', async () => {
    expect(await scanFrameworkInvocations([])).toEqual([]);
  });
});

describe('scanFrameworkInvocations — call-arg resolution modes', () => {
  /**
   * The `handler` resolver has no registry entry yet (Redux / React Navigation
   * are Tier 2), so the MACHINERY is exercised through a temporary model. This
   * is the fix that makes those frameworks expressible at all: routing a plain
   * callback through the component-provider resolver drops every inline arrow,
   * because that resolver searches the arrow's body for a returned identifier.
   */
  // Save and RESTORE, never delete: `subscribe` is a real registry key (Redux),
  // and deleting it would silently disarm that model for every later test.
  const saved = new Map<string, unknown>();
  const inject = (method: string, model: unknown) => {
    if (!saved.has(method)) saved.set(method, CALL_INVOCATION_METHODS.get(method));
    CALL_INVOCATION_METHODS.set(method, [model as never]);
  };
  afterEach(() => {
    for (const [method, original] of saved) {
      if (original === undefined) CALL_INVOCATION_METHODS.delete(method);
      else CALL_INVOCATION_METHODS.set(method, original as never);
    }
    saved.clear();
  });

  const model = (method: string, resolve?: 'handler' | 'component-provider') => ({
    trigger: { kind: 'call-arg' as const, method, argIndex: 0, ...(resolve ? { resolve } : {}) },
    framework: 'test',
    label: `test ${method}`,
    guarantee: 'a documented guarantee, long enough for the registry test',
  });

  it('resolves an INLINE ARROW callback (the shape the provider resolver drops)', async () => {
    inject('subscribe', model('subscribe', 'handler'));
    const { edges } = await scan({
      'Store.ts': `
        export function init(store) {
          store.subscribe(() => { refresh(1); });
        }`,
    });
    expect(labels(edges)).toEqual(['test subscribe']);
  });

  it('resolves a concise-body arrow callback', async () => {
    inject('subscribe', model('subscribe', 'handler'));
    const { edges } = await scan({
      'Store.ts': `
        export function init(store) { store.subscribe(() => refresh(2)); }`,
    });
    expect(labels(edges)).toEqual(['test subscribe']);
  });

  it('resolves a named binding passed as the callback', async () => {
    inject('subscribe', model('subscribe', 'handler'));
    const { edges } = await scan({
      'Store.ts': `
        const onChange = () => { refresh(3); };
        export function init(store) { store.subscribe(onChange); }`,
    });
    expect(labels(edges)).toEqual(['test subscribe']);
  });

  it('defaults to the handler resolver when no mode is declared', async () => {
    inject('subscribe', model('subscribe'));
    const { edges } = await scan({
      'Store.ts': `export function init(s) { s.subscribe(() => { refresh(4); }); }`,
    });
    expect(labels(edges)).toEqual(['test subscribe']);
  });

  it('still drops an inline arrow under the component-provider resolver', async () => {
    // Pinned deliberately: a provider is a component factory, and a statement
    // body returning nothing is not one. This is why the modes are separate.
    inject('registerThing', model('registerThing', 'component-provider'));
    const { edges } = await scan({
      'Reg.ts': `registerThing(() => { sideEffect(); });`,
    });
    expect(edges).toEqual([]);
  });

  it('does NOT invent an edge for a callback it cannot resolve', async () => {
    inject('subscribe', model('subscribe', 'handler'));
    const { edges } = await scan({
      'Store.ts': `
        export function init(store, fromProps) { store.subscribe(fromProps); }`,
    });
    expect(edges).toEqual([]);
  });
});

describe('scanFrameworkInvocations — options-object callbacks (P5)', () => {
  it('links queryFn and the useMutation callbacks', async () => {
    const { edges } = await scan({
      'Todos.tsx': `
        import { useQuery, useMutation } from '@tanstack/react-query';
        export default function Todos() {
          const fetchTodos = async () => { return api.list(); };
          const q = useQuery({ queryKey: ['t'], queryFn: fetchTodos });
          const m = useMutation({
            mutationFn: async (v) => { return api.save(v); },
            onSuccess: () => { toast('ok'); },
            onError: (e) => { report(e); },
          });
          return null;
        }`,
    });
    expect(labels(edges)).toEqual([
      'TanStack Query invokes mutationFn',
      'TanStack Query invokes useMutation onError',
      'TanStack Query invokes useMutation onSuccess',
      'TanStack Query invokes useQuery queryFn',
    ]);
  });

  it('supports the shorthand and method forms of the property', async () => {
    const { edges } = await scan({
      'A.tsx': `
        import { useQuery } from '@tanstack/react-query';
        export default function A() {
          const queryFn = async () => { return load(); };
          return useQuery({ queryFn });
        }`,
      'B.tsx': `
        import { useQuery } from '@tanstack/react-query';
        export default function B() {
          return useQuery({ queryFn() { return load(); } });
        }`,
    });
    expect(labels(edges)).toEqual([
      'TanStack Query invokes useQuery queryFn',
      'TanStack Query invokes useQuery queryFn',
    ]);
  });

  it('does NOT model onSuccess on useQuery — removed from queries in v5', async () => {
    // Modelling it there would assert a guarantee the library withdrew.
    const { edges } = await scan({
      'Q.tsx': `
        import { useQuery } from '@tanstack/react-query';
        export default function Q() {
          return useQuery({ queryKey: ['x'], onSuccess: () => { done(); } });
        }`,
    });
    expect(edges).toEqual([]);
  });

  it('does NOT link a same-named option on a call from another package', async () => {
    // `onSuccess`/`onError` are among the most reused option names in JS, and a
    // bare `handler:` key was measured 147 times in an app with no Fastify.
    const { edges } = await scan({
      'Other.tsx': `
        import { useMutation } from './my-own-hooks';
        export default function Other() {
          return useMutation({ mutationFn: async () => { save(); }, onSuccess: () => { ok(); } });
        }`,
      'my-own-hooks.ts': `export function useMutation(o) { return o; }`,
    });
    expect(edges).toEqual([]);
  });

  it('links Apollo onCompleted at the options argument after the document', async () => {
    const { edges } = await scan({
      'G.tsx': `
        import { useQuery } from '@apollo/client';
        export default function G() {
          const done = (d) => { render(d); };
          return useQuery(QUERY, { onCompleted: done });
        }`,
    });
    expect(labels(edges)).toEqual(['Apollo invokes useQuery onCompleted']);
  });

  it('links Apollo useMutation/useSubscription callbacks at argument 1, not the document', async () => {
    // Regression: both were modelled at argument 0 — the GraphQL document, never an
    // object literal — so their contracts could not fire.
    const { edges } = await scan({
      'M.tsx': `
        import { useMutation, useSubscription } from '@apollo/client';
        export default function M() {
          const saved = (d) => { render(d); };
          const failed = (e) => { report(e); };
          const ended = () => { close(); };
          useSubscription(SUBSCRIPTION, { onComplete: ended });
          return useMutation(MUTATION, { onCompleted: saved, onError: failed });
        }`,
    });
    expect(labels(edges).sort()).toEqual([
      'Apollo invokes useMutation onCompleted',
      'Apollo invokes useMutation onError',
      'Apollo invokes useSubscription onComplete',
    ]);
  });

  it('does NOT model onCompleted on useSubscription — its callback is onComplete', async () => {
    const { edges } = await scan({
      'S.tsx': `
        import { useSubscription } from '@apollo/client';
        export default function S() {
          const done = () => { close(); };
          return useSubscription(SUBSCRIPTION, { onCompleted: done });
        }`,
    });
    expect(edges).toEqual([]);
  });
});

describe('scanFrameworkInvocations — Radix UI', () => {
  it('links Radix callbacks on a namespaced primitive', async () => {
    // `<SelectPrimitive.Root>` after a namespace import: the ROOT carries the
    // provenance, so the element name must be resolved through it.
    const { edges } = await scan({
      'Select.tsx': `
        import * as SelectPrimitive from '@radix-ui/react-select';
        export default function Select() {
          const pick = (v) => { apply(v); };
          return <SelectPrimitive.Root onValueChange={pick} />;
        }`,
      'Dialog.tsx': `
        import * as Dialog from '@radix-ui/react-dialog';
        export default function D() {
          const toggle = (o) => { track(o); };
          return <Dialog.Root onOpenChange={toggle} />;
        }`,
    });
    expect(labels(edges)).toEqual([
      'Radix invokes onOpenChange',
      'Radix invokes onValueChange',
    ]);
  });

  it('does NOT link the same prop on a non-Radix component', async () => {
    // The defect this contract exists to fix cuts both ways: a same-named prop
    // on someone else's component still proves nothing.
    const edges = await scanWithDeps(
      {
        'X.tsx': `
        import { Thing } from 'some-other-lib';
        export default function X() {
          const pick = (v) => { apply(v); };
          return <Thing onValueChange={pick} />;
        }`,
      },
      ['react', 'react-dom', '@radix-ui/react-select'],
    );
    expect(edges).toEqual([]);
  });

  it('reaches a design-system wrapper through the structural prop proof', async () => {
    // shadcn-style: the app re-exports the primitive as its own component. The
    // Radix contract does not match `<Select>`, but reading the wrapper shows it
    // forwards the prop to a primitive that IS modelled.
    const edges = await scanWithDeps(
      {
        'Page.tsx': `
        import { Select } from './ui/select';
        export default function Page() {
          const pick = (v) => { apply(v); };
          return <Select onValueChange={pick} />;
        }`,
        'ui/select.tsx': `
        import * as SelectPrimitive from '@radix-ui/react-select';
        export function Select({ onValueChange }) {
          return <SelectPrimitive.Root onValueChange={onValueChange} />;
        }`,
      },
      ['react', 'react-dom', '@radix-ui/react-select'],
    );
    expect(edges.map((e) => e.model.label)).toContain('a component in the app invokes this prop');
  });
});

describe('scanFrameworkInvocations — chain-root provenance (tRPC)', () => {
  it('proves a generated router chain from what its ROOT is', async () => {
    // Every segment between `trpc` and the hook is a router path that exists
    // only in the types, so neither the receiver nor the callee identifies the
    // library. The root does.
    const { edges } = await scan({
      'trpc.ts': `
        import { createTRPCReact } from '@trpc/react-query';
        export const trpc = createTRPCReact();`,
      'Invite.tsx': `
        import { trpc } from './trpc';
        export default function Invite() {
          const m = trpc.organisation.member.invite.accept.useMutation({
            onSuccess: () => { refresh(); },
          });
          return null;
        }`,
    });
    expect(labels(edges)).toEqual(['tRPC invokes useMutation onSuccess']);
  });

  it('reads tRPC query options at argument 1, after the procedure input', async () => {
    const { edges } = await scan({
      'trpc.ts': `
        import { createTRPCReact } from '@trpc/react-query';
        export const trpc = createTRPCReact();`,
      'List.tsx': `
        import { trpc } from './trpc';
        export default function List() {
          return trpc.team.email.get.useQuery({ teamId: 1 }, { onError: (e) => { report(e); } });
        }`,
    });
    expect(labels(edges)).toEqual(['tRPC invokes useQuery onError']);
  });

  it('does NOT accept a chain whose root is not a tRPC client', async () => {
    const { edges } = await scan({
      'api.ts': `export const api = buildOwnClient();`,
      'X.tsx': `
        import { api } from './api';
        export default function X() {
          return api.some.path.useMutation({ onSuccess: () => { done(); } });
        }`,
    });
    expect(edges).toEqual([]);
  });

  it('resolves the client through an internal WORKSPACE package', async () => {
    // The monorepo shape that made this fail on a real app: the client is
    // defined in a shared package imported by a BARE specifier, so no relative
    // resolver reaches it even though the file is in the repository.
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-ws-'));
    roots.push(dir);
    const pkgFile = path.join(dir, 'packages', 'trpc', 'react', 'index.tsx');
    await fs.mkdir(path.dirname(pkgFile), { recursive: true });
    await fs.writeFile(
      pkgFile,
      `import { createTRPCReact } from '@trpc/react-query';\nexport const trpc = createTRPCReact();\n`,
    );
    const appFile = path.join(dir, 'apps', 'web', 'Page.tsx');
    await fs.mkdir(path.dirname(appFile), { recursive: true });
    await fs.writeFile(
      appFile,
      `import { trpc } from '@acme/trpc/react';
       export default function Page() {
         return trpc.doc.sign.useMutation({ onSuccess: () => { done(); } });
       }`,
    );
    const edges = await scanFrameworkInvocations([appFile]);
    expect(edges.map((e) => e.model.label)).toEqual(['tRPC invokes useMutation onSuccess']);
  });
});

describe('scanFrameworkInvocations — dependency gating (P4)', () => {
  const src = {
    'Filters.tsx': `
      export default function Filters() {
        const pick = (v) => { apply(v); };
        return <Select onValueChange={pick} />;
      }`,
  };

  it('does NOT attribute a Radix prop to React Native in an app without it', async () => {
    // The measured defect: a real Next.js app with ZERO react-native produced 59
    // edges citing React Native's Switch docs, because @radix-ui/react-select
    // exposes the same attribute name. The edge may be real; the justification
    // was not, and a stated guarantee must be able to apply.
    const edges = await scanWithDeps(src, ['react', 'react-dom', '@radix-ui/react-select']);
    expect(edges).toEqual([]);
  });

  it('still fires the same model when React Native IS a dependency', async () => {
    const edges = await scanWithDeps(src, ['react', 'react-native']);
    expect(edges.map((e) => e.model.label)).toEqual(['RN invokes onValueChange']);
  });

  it('accepts react-native-web as satisfying the React Native contracts', async () => {
    const edges = await scanWithDeps(src, ['react', 'react-native-web']);
    expect(edges.map((e) => e.model.label)).toEqual(['RN invokes onValueChange']);
  });

  it('leaves the structural component-prop proof ungated', async () => {
    // It cites no framework, so no dependency can qualify or disqualify it.
    const edges = await scanWithDeps(
      {
        'Page.tsx': `
          import MyButton from './MyButton';
          export default function Page() {
            const save = () => { persist(); };
            return <MyButton onTap={save} />;
          }`,
        'MyButton.tsx': `
          export default function MyButton({ onTap }) { return <View>{onTap()}</View>; }`,
      },
      ['react'],
    );
    expect(edges.map((e) => e.model.framework)).toEqual(['app-component']);
  });

  it('applies every model when no dependency set is supplied', async () => {
    // Library callers and the other tests must keep the previous behaviour.
    const { edges } = await scan(src);
    expect(edges.map((e) => e.model.label)).toEqual(['RN invokes onValueChange']);
  });
});

describe('scanFrameworkInvocations — RN platform listeners (P3b)', () => {
  it('links a deep-link listener whose Linking came from react-native', async () => {
    const { edges } = await scan({
      'deep.ts': `
        import { Linking } from 'react-native';
        export function watch() {
          Linking.addEventListener('url', (e) => { route(e.url); });
        }`,
    });
    expect(labels(edges)).toEqual(['Linking url event']);
  });

  it('does NOT link addEventListener on an unrelated object named Linking', async () => {
    // `addListener`/`addEventListener` are among the most generic names in JS —
    // the pin is what makes enabling this safe.
    const { edges } = await scan({
      'other.ts': `
        import { Linking } from './my-linking-shim';
        export function watch() {
          Linking.addEventListener('url', (e) => { route(e.url); });
        }`,
      'my-linking-shim.ts': `export const Linking = makeEmitter();`,
    });
    expect(edges).toEqual([]);
  });

  it('links a firebase handler through the messaging() FACTORY receiver', async () => {
    // The receiver is a call RESULT, so there is no binding to trace — the
    // factory's own name carries the provenance.
    const { edges } = await scan({
      'push.ts': `
        import messaging from '@react-native-firebase/messaging';
        export function listen() {
          messaging().onMessage((m) => { handle(m.data); });
        }`,
    });
    expect(labels(edges)).toEqual(['messaging onMessage']);
  });

  it('does NOT link onMessage on a factory from another package', async () => {
    const { edges } = await scan({
      'ws.ts': `
        import socket from 'some-socket-lib';
        export function listen() {
          socket().onMessage((m) => { handle(m.data); });
        }`,
    });
    expect(edges).toEqual([]);
  });

  it('links an expo notification listener', async () => {
    const { edges } = await scan({
      'notif.ts': `
        import * as Notifications from 'expo-notifications';
        export function listen() {
          Notifications.addNotificationReceivedListener((n) => { show(n); });
        }`,
    });
    expect(labels(edges)).toEqual(['notification received']);
  });

  it('links onCodeScanned on a vision-camera Camera', async () => {
    const { edges } = await scan({
      'Scan.tsx': `
        import { Camera } from 'react-native-vision-camera';
        export default function Scan() {
          const onCodeScanned = (codes) => { open(codes[0].value); };
          return <Camera onCodeScanned={onCodeScanned} />;
        }`,
    });
    expect(labels(edges)).toEqual(['camera invokes onCodeScanned']);
  });

  it('keeps onChangeValue a DATA-only contract (no documented owner)', async () => {
    const { edges } = await scan({
      'Field.tsx': `
        export default function Field() {
          const h = (v) => { save(v); };
          return <SomeInput onChangeValue={h} />;
        }`,
    });
    expect(edges).toEqual([]);
  });
});

describe('scanFrameworkInvocations — local component props (P1, structural)', () => {
  it('links a prop the receiving component CALLS', async () => {
    const { edges } = await scan({
      'Page.tsx': `
        import MyButton from './MyButton';
        export default function Page() {
          const save = () => { persist(); };
          return <MyButton onTap={save} />;
        }`,
      'MyButton.tsx': `
        export default function MyButton({ onTap }) {
          return <View>{run(() => onTap())}</View>;
        }`,
    });
    expect(labels(edges)).toEqual(['a component in the app invokes this prop']);
  });

  it('links a prop FORWARDED to an attribute that is already modelled', async () => {
    // The wrapper population the element-provenance rule deliberately excluded:
    // <InputTextField onBlur> is not a documented contract, but the component
    // hands it to <TextInput onBlur>, which IS.
    const { edges } = await scan({
      'Form.tsx': `
        import InputTextField from './InputTextField';
        export default function Form() {
          const blur = () => { validate(); };
          return <InputTextField onBlur={blur} />;
        }`,
      'InputTextField.tsx': `
        import { TextInput } from 'react-native';
        export default function InputTextField({ onBlur }) {
          return <TextInput onBlur={onBlur} />;
        }`,
    });
    expect(labels(edges)).toContain('a component in the app invokes this prop');
  });

  it('resolves the prop through an ALIASED destructuring', async () => {
    const { edges } = await scan({
      'Page.tsx': `
        import Row from './Row';
        export default function Page() {
          const pick = () => { choose(); };
          return <Row onPickRow={pick} />;
        }`,
      'Row.tsx': `
        export default function Row({ onPickRow: handler }) {
          return <View>{handler()}</View>;
        }`,
    });
    expect(labels(edges)).toEqual(['a component in the app invokes this prop']);
  });

  it('resolves a prop read off a props object / rest element', async () => {
    const { edges } = await scan({
      'Page.tsx': `
        import Card from './Card';
        export default function Page() {
          const go = () => { open(); };
          return <Card onOpen={go} />;
        }`,
      'Card.tsx': `
        export default function Card(props) { return <View>{props.onOpen()}</View>; }`,
    });
    expect(labels(edges)).toEqual(['a component in the app invokes this prop']);
  });

  it('does NOT link a prop the component merely RECEIVES and never uses', async () => {
    // The core negative: the component was read, and it does not invoke the prop.
    const { edges } = await scan({
      'Page.tsx': `
        import Dead from './Dead';
        export default function Page() {
          const save = () => { persist(); };
          return <Dead onSave={save} />;
        }`,
      'Dead.tsx': `
        export default function Dead({ onSave, title }) { return <Text>{title}</Text>; }`,
    });
    expect(edges).toEqual([]);
  });

  it('does NOT link a prop only STORED, never called', async () => {
    const { edges } = await scan({
      'Page.tsx': `
        import Store from './Store';
        export default function Page() {
          const cb = () => { work(); };
          return <Store onThing={cb} />;
        }`,
      'Store.tsx': `
        export default function Store({ onThing }) {
          const config = { handler: onThing };
          return <View data={config} />;
        }`,
    });
    expect(edges).toEqual([]);
  });

  it('does NOT link a prop given to a component outside the analyzed source', async () => {
    const { edges } = await scan({
      'Page.tsx': `
        import { Fancy } from 'some-ui-library';
        export default function Page() {
          const cb = () => { work(); };
          return <Fancy onWhatever={cb} />;
        }`,
    });
    expect(edges).toEqual([]);
  });

  it('follows a bounded chain of local wrappers', async () => {
    const { edges } = await scan({
      'Page.tsx': `
        import Outer from './Outer';
        export default function Page() {
          const cb = () => { work(); };
          return <Outer onGo={cb} />;
        }`,
      'Outer.tsx': `
        import Inner from './Inner';
        export default function Outer({ onGo }) { return <Inner onRun={onGo} />; }`,
      'Inner.tsx': `
        export default function Inner({ onRun }) { return <View>{onRun()}</View>; }`,
    });
    expect(labels(edges)).toContain('a component in the app invokes this prop');
  });

  it('terminates on a cyclic forward instead of looping', async () => {
    const { edges } = await scan({
      'Page.tsx': `
        import A from './A';
        export default function Page() {
          const cb = () => { work(); };
          return <A onX={cb} />;
        }`,
      'A.tsx': `
        import B from './B';
        export default function A({ onX }) { return <B onX={onX} />; }`,
      'B.tsx': `
        import A from './A';
        export default function B({ onX }) { return <A onX={onX} />; }`,
    });
    // Never proved, so no edge — and, crucially, the scan returns at all.
    expect(edges).toEqual([]);
  });
});

describe('scanFrameworkInvocations — element provenance (P2)', () => {
  it('links onFocus/onBlur/onChange on a TextInput imported from react-native', async () => {
    const { edges } = await scan({
      'Field.tsx': `
        import { TextInput } from 'react-native';
        export default function Field() {
          const focus = () => { track('focus'); };
          const blur = () => { track('blur'); };
          const change = (e) => { save(e.nativeEvent.text); };
          return <TextInput onFocus={focus} onBlur={blur} onChange={change} />;
        }`,
    });
    expect(labels(edges)).toEqual([
      'RN invokes TextInput.onBlur',
      'RN invokes TextInput.onFocus',
      'RN invokes onChange',
    ]);
  });

  it('does NOT link the same props on an APP WRAPPER of the same shape', async () => {
    // The measurement that motivated this: a real app carries both
    // `<TextInput onBlur>` (react-native, documented) and
    // `<InputTextField onBlur>` (its own wrapper, no guarantee at all). Matching
    // the attribute alone would model both. The wrapper is not abandoned — it is
    // the job of the structural prop-forwarding proof, which reads the component.
    const { edges } = await scan({
      'Field.tsx': `
        import InputTextField from './InputTextField';
        export default function Field() {
          const blur = () => { track('blur'); };
          return <InputTextField onBlur={blur} />;
        }`,
      'InputTextField.tsx': `export default function InputTextField() { return null; }`,
    });
    expect(edges).toEqual([]);
  });

  it('does NOT link a TextInput that came from somewhere else', async () => {
    const { edges } = await scan({
      'Field.tsx': `
        import { TextInput } from './my-design-system';
        export default function Field() {
          const blur = () => { track('blur'); };
          return <TextInput onBlur={blur} />;
        }`,
      'my-design-system.tsx': `export function TextInput() { return null; }`,
    });
    expect(edges).toEqual([]);
  });

  it('keeps onFocus on a built-in DOM element attributed to React DOM', async () => {
    // One attribute, two element-provenance rules. The RN model is checked first
    // and does not match a lowercase tag, so the DOM guarantee wins and the
    // evidence names the right framework.
    const { edges } = await scan({
      'Form.tsx': `
        export default function Form() {
          const f = () => { track(); };
          return <input onFocus={f} onBlur={f} onChange={f} />;
        }`,
    });
    expect(labels(edges)).toEqual([
      'React DOM invokes onBlur',
      'React DOM invokes onChange',
      'React DOM invokes onFocus',
    ]);
  });

  it('links the datetimepicker onChange from its own package', async () => {
    const { edges } = await scan({
      'When.tsx': `
        import DateTimePicker from '@react-native-community/datetimepicker';
        export default function When() {
          const onChange = (e, d) => { setDate(d); };
          return <DateTimePicker onChange={onChange} />;
        }`,
    });
    expect(labels(edges)).toEqual(['RN invokes onChange']);
  });

  it('links press lifecycle props on a react-native Pressable', async () => {
    const { edges } = await scan({
      'Btn.tsx': `
        import { Pressable } from 'react-native';
        export default function Btn() {
          const down = () => { begin(); };
          const up = () => { end(); };
          return <Pressable onPressIn={down} onPressOut={up} />;
        }`,
    });
    expect(labels(edges)).toEqual(['RN invokes onPressIn', 'RN invokes onPressOut']);
  });
});

describe('scanFrameworkInvocations — provenance-pinned frameworks (Tier 2)', () => {
  it('links a Redux store subscriber when the store came from configureStore', async () => {
    const { edges } = await scan({
      'store.ts': `
        import { configureStore } from '@reduxjs/toolkit';
        const store = configureStore({ reducer: {} });
        export function init() {
          store.subscribe(() => { persist(store.getState()); });
        }`,
    });
    expect(labels(edges)).toEqual(['Redux invokes a store subscriber']);
  });

  it('links a store created by redux createStore, via require', async () => {
    const { edges } = await scan({
      'store.js': `
        const { createStore } = require('redux');
        const store = createStore(reducer);
        function onChange() { sink(store.getState()); }
        store.subscribe(onChange);`,
    });
    expect(labels(edges)).toEqual(['Redux invokes a store subscriber']);
  });

  it('does NOT link .subscribe on a receiver that is not a Redux store', async () => {
    // The reason provenance exists. RxJS observables, EventEmitters and any
    // number of other objects expose `subscribe`; matching the method name
    // alone would attribute a Redux guarantee to code Redux never touches.
    const { edges } = await scan({
      'rx.ts': `
        import { interval } from 'rxjs';
        const source = interval(1000);
        export function go() { source.subscribe(() => { tick(); }); }`,
    });
    expect(edges).toEqual([]);
  });

  it('follows the store ONE hop through a relative import (the real Redux idiom)', async () => {
    // Redux stores are built in their own module and imported everywhere else;
    // same-file provenance alone would see nothing and drop every subscriber.
    const { edges } = await scan({
      'store.ts': `
        import { configureStore } from '@reduxjs/toolkit';
        export const store = configureStore({ reducer: {} });`,
      'Screen.tsx': `
        import { store } from './store';
        export default function Screen() {
          store.subscribe(() => { rerender(); });
          return null;
        }`,
    });
    expect(labels(edges)).toEqual(['Redux invokes a store subscriber']);
  });

  it('does NOT follow an import whose target is not a store', async () => {
    const { edges } = await scan({
      'bus.ts': `export const store = makeEventBus();`,
      'Screen.tsx': `
        import { store } from './bus';
        export default function Screen() {
          store.subscribe(() => { rerender(); });
          return null;
        }`,
    });
    expect(edges).toEqual([]);
  });

  it('does NOT link a store whose origin cannot be established', async () => {
    const { edges } = await scan({
      'unknown.ts': `
        export function init(store) { store.subscribe(() => { tick(); }); }`,
    });
    expect(edges).toEqual([]);
  });

  it('links a React Navigation listener from useNavigation()', async () => {
    const { edges } = await scan({
      'Screen.tsx': `
        import { useNavigation } from '@react-navigation/native';
        export default function Screen() {
          const navigation = useNavigation();
          navigation.addListener('focus', () => { refetch(); });
          return null;
        }`,
    });
    expect(labels(edges)).toEqual(['React Navigation invokes a screen event listener']);
  });

  it('does NOT link addListener on a navigation object arriving as a PROP', async () => {
    // The dominant React Navigation idiom, and deliberately unprovable here:
    // `addListener` is far too generic to match unpinned (Linking, EventEmitter).
    // A dropped edge leaves the finding at used-in-app, which is already
    // inside the confirmed cut.
    const { edges } = await scan({
      'Screen.tsx': `
        export default function Screen({ navigation }) {
          navigation.addListener('focus', () => { refetch(); });
          return null;
        }`,
    });
    expect(edges).toEqual([]);
  });

  it('attributes Linking.addListener to Linking, never to React Navigation', async () => {
    // Both models key on the same very generic method name; provenance is what
    // tells them apart. Since P3b enabled the Linking contract the correct
    // outcome is ONE edge with the RIGHT owner — not zero edges.
    const { edges } = await scan({
      'deep.ts': `
        import { Linking } from 'react-native';
        export function watch() { Linking.addListener('url', () => { handle(); }); }`,
    });
    expect(labels(edges)).toEqual(['Linking url event']);
    expect(edges.map((e) => e.model.framework)).not.toContain('react-navigation');
  });

  it('links react-hook-form handleSubmit destructured out of useForm()', async () => {
    const { edges } = await scan({
      'Form.tsx': `
        import { useForm } from 'react-hook-form';
        export default function Form() {
          const { handleSubmit, register } = useForm();
          const onValid = (data) => { post(data); };
          return <form onSubmit={handleSubmit(onValid)} />;
        }`,
    });
    // Only react-hook-form's edge. The `<form onSubmit>` model does NOT also
    // fire, because the attribute holds a CALL RESULT (`handleSubmit(onValid)`)
    // rather than a function this file defines — unresolvable, so no edge. The
    // wrapper is precisely what the react-hook-form model exists to see through.
    expect(labels(edges)).toEqual(['react-hook-form invokes the validated submit handler']);
  });

  it('does NOT link a handleSubmit that did not come from useForm()', async () => {
    const { edges } = await scan({
      'Form.tsx': `
        export default function Form({ handleSubmit }) {
          const onValid = (d) => { post(d); };
          return <form onSubmit={handleSubmit(onValid)} />;
        }`,
    });
    expect(edges).toEqual([]);
  });
});

describe('scanFrameworkInvocations — React DOM (built-in elements only)', () => {
  it('links every documented DOM event on a built-in element', async () => {
    const { edges } = await scan({
      'Form.tsx': `
        export default function Form() {
          const submit = (e) => { send(e); };
          return (
            <form onSubmit={submit}>
              <input onChange={submit} onInput={submit} onFocus={submit} onBlur={submit} />
              <button onClick={submit} onKeyDown={submit} onKeyUp={submit}>go</button>
            </form>
          );
        }`,
    });
    expect(labels(edges)).toEqual([
      'React DOM invokes onBlur',
      'React DOM invokes onChange',
      'React DOM invokes onClick',
      'React DOM invokes onFocus',
      'React DOM invokes onInput',
      'React DOM invokes onKeyDown',
      'React DOM invokes onKeyUp',
      'React DOM invokes onSubmit',
    ]);
  });

  it('does NOT link the same attribute on a CUSTOM component', async () => {
    // The rule from the brief: `<MyComponent onSave={h}/>` guarantees nothing,
    // and neither does `<MyComponent onClick={h}/>` — the component is free to
    // ignore the prop. Only React's built-in elements carry the guarantee.
    const { edges } = await scan({
      'App.tsx': `
        function h() {}
        export default function App() {
          return <MyButton onClick={h} onSubmit={h} onKeyDown={h} />;
        }`,
    });
    expect(edges).toEqual([]);
  });

  it('does NOT treat a namespaced or member tag as a built-in element', async () => {
    const { edges } = await scan({
      'App.tsx': `
        function h() {}
        export default function App() {
          return <Ui.button onClick={h} />;
        }`,
    });
    expect(edges).toEqual([]);
  });
});

describe('scanFrameworkInvocations — Formik', () => {
  it('links onSubmit and validate on the Formik component', async () => {
    const { edges } = await scan({
      'Login.tsx': `
        import { Formik } from 'formik';
        export default function Login() {
          const submit = (values) => { post(values); };
          const validate = (values) => { return check(values); };
          return <Formik onSubmit={submit} validate={validate} />;
        }`,
    });
    expect(labels(edges)).toEqual(['Formik invokes onSubmit', 'Formik invokes validate']);
  });

  it('attributes onSubmit to the right framework per element', async () => {
    // One attribute, two guarantees. The element decides which model applies —
    // and the evidence must name the framework that actually invokes it.
    const { edges } = await scan({
      'Both.tsx': `
        import { Formik } from 'formik';
        export default function Both() {
          const a = () => {}; const b = () => {};
          return <div><form onSubmit={a} /><Formik onSubmit={b} /></div>;
        }`,
    });
    expect(labels(edges)).toEqual(['Formik invokes onSubmit', 'React DOM invokes onSubmit']);
  });

  it('does NOT link validate on a non-Formik element', async () => {
    const { edges } = await scan({
      'App.tsx': `
        function v() {}
        export default function App() { return <MyForm validate={v} />; }`,
    });
    expect(edges).toEqual([]);
  });
});

describe("'use server' module exports are framework-invoked (Server Functions)", () => {
  it('every exported function of a use-server module gets an edge from the module scope; constants and non-directive files do not', async () => {
    const edges = await scanWithDeps(
      {
        'app/actions.js': "'use server';\nexport async function save(formData) {}\nexport const remove = async (id) => {};\nexport const LIMIT = 10;\nasync function helper() {}\nexport default async function submit() {}\n",
        'app/plain.js': "export async function notAnAction() {}\n",
        // A comment mentioning the directive is not the directive.
        'app/comment.js': "// this file has no 'use server'\nexport async function alsoNot() {}\n",
      },
      ['next'],
    );
    const server = edges.filter((e) => e.model.trigger.kind === 'use-server-export');
    expect(server.map((e) => `${path.basename(e.callee.file)}:${e.callee.startLine}`).sort()).toEqual(['actions.js:2', 'actions.js:3', 'actions.js:6']);
    expect(server.every((e) => path.basename(e.caller.file) === 'actions.js')).toBe(true);
  });

  it('is gated on next being a declared dependency', async () => {
    const edges = await scanWithDeps({ 'app/actions.js': "'use server';\nexport async function save() {}\n" }, ['react']);
    expect(edges.filter((e) => e.model.trigger.kind === 'use-server-export')).toEqual([]);
  });
});

describe('the files Next.js runs by name export functions the server calls (middleware / proxy / instrumentation)', () => {
  const callees = (edges: Awaited<ReturnType<typeof scanWithEntries>>) =>
    edges.filter((e) => e.model.trigger.kind === 'next-root-file-export').map((e) => `${path.basename(e.callee.file)}:${e.callee.startLine}`).sort();

  it('the named export, the default export and an aliased export get an edge from the module scope; other exports do not', async () => {
    const files = {
      'proxy.ts': "import { NextResponse } from 'next/server';\nexport function proxy(req) { return NextResponse.next(); }\nexport function helper() {}\nexport const config = { matcher: ['/a'] };\n",
      'src/middleware.js': "const run = (req) => null;\nexport { run as middleware };\n",
      'middleware.page.tsx': "export default async function (req) { return null; }\n",
      'instrumentation.ts': "export async function register() {}\nexport const onRequestError = async (err) => {};\nexport function proxy() {}\n",
    };
    const edges = await scanWithEntries(files, Object.keys(files), ['next']);
    expect(callees(edges)).toEqual(['instrumentation.ts:1', 'instrumentation.ts:2', 'middleware.js:1', 'middleware.page.tsx:1', 'proxy.ts:2']);
    expect(edges.filter((e) => e.model.trigger.kind === 'next-root-file-export').every((e) => e.caller.file === e.callee.file)).toBe(true);
  });

  it('only an ENTRY file counts, and only with next declared', async () => {
    const files = { 'proxy.ts': 'export function proxy(req) { return null; }\n', 'lib/middleware.ts': 'export function middleware(req) { return null; }\n' };
    // lib/middleware.ts is a helper that happens to carry the name: not a file Next runs, so not an entry.
    expect(callees(await scanWithEntries(files, ['proxy.ts'], ['next']))).toEqual(['proxy.ts:1']);
    expect(callees(await scanWithEntries(files, [], ['next']))).toEqual([]);
    expect(callees(await scanWithEntries(files, ['proxy.ts'], ['react']))).toEqual([]);
  });
});
