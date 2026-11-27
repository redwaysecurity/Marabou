import { describe, expect, it } from 'vitest';
import {
  CALLBACK_SOURCES,
  JSX_SOURCE_ATTRS,
  RN_HANDLER_PATHS,
} from '../../src/reachability/taint/registry.js';
import {
  CALL_INVOCATION_METHODS,
  RN_PLATFORM_CONTRACTS,
  FRAMEWORK_INVOCATIONS,
  JSX_INVOCATION_ATTRS,
} from '../../src/reachability/framework/registry.js';

/**
 * A framework construct makes two separate statements — "I will invoke this
 * callback" (control) and "what I hand it is attacker-controlled" (data). They
 * used to live in two tables that could drift: five JSX attributes were declared
 * twice, and `CALLBACK_SOURCES` used a shape structurally identical to the
 * `call-arg` trigger while nothing tied them together.
 *
 * They are now declared ONCE and the taint tables are derived. This file is the
 * safety net for that refactor: it pins the derived values against the literals
 * the taint pass consumed before, so "the declaration moved" can never quietly
 * become "the taint taxonomy changed". Every entry here is the OLD value.
 */
describe('unified framework contract — derived taint tables are unchanged', () => {
  it('derives exactly the JSX source attributes the taint pass had', () => {
    expect(Object.fromEntries(JSX_SOURCE_ATTRS)).toEqual({
      onChangeText: { taxonomy: 'react-native:text-input', kind: 'TextInput onChangeText' },
      onValueChange: { taxonomy: 'react-native:text-input', kind: 'onValueChange' },
      onChangeValue: { taxonomy: 'react-native:text-input', kind: 'onChangeValue' },
      onSubmitEditing: { taxonomy: 'react-native:text-input', kind: 'onSubmitEditing' },
      onEndEditing: { taxonomy: 'react-native:text-input', kind: 'onEndEditing' },
      onMessage: { taxonomy: 'react-native:webview-message', kind: 'WebView onMessage' },
      onBarCodeRead: { taxonomy: 'react-native:scanner', kind: 'onBarCodeRead' },
      onCodeScanned: { taxonomy: 'react-native:scanner', kind: 'onCodeScanned' },
    });
  });

  it('derives exactly the handler payload paths the taint pass had', () => {
    expect(RN_HANDLER_PATHS).toEqual({ onMessage: [['nativeEvent', 'data']] });
  });

  it('derives exactly the callback sources the taint pass had', () => {
    expect(CALLBACK_SOURCES).toEqual([
      { obj: 'Linking', method: 'addEventListener', argIndex: 1, taxonomy: 'react-native:deep-link', label: 'Linking url event', paths: [['url']] },
      { obj: 'Linking', method: 'addListener', argIndex: 1, taxonomy: 'react-native:deep-link', label: 'Linking url event', paths: [['url']] },
      { method: 'onMessage', argIndex: 0, taxonomy: 'react-native:push', label: 'messaging onMessage', paths: [['data'], ['notification']] },
      { method: 'onNotificationOpenedApp', argIndex: 0, taxonomy: 'react-native:push', label: 'notification opened', paths: [['data'], ['notification']] },
      { method: 'setBackgroundMessageHandler', argIndex: 0, taxonomy: 'react-native:push', label: 'background message', paths: [['data'], ['notification']] },
      { method: 'addNotificationResponseReceivedListener', argIndex: 0, taxonomy: 'react-native:push', label: 'notification response' },
      { method: 'addNotificationReceivedListener', argIndex: 0, taxonomy: 'react-native:push', label: 'notification received' },
    ]);
  });
});

describe('unified framework contract — the two facets stay independent', () => {
  it('never lets a data-only contract emit a call-graph edge', () => {
    // A construct whose invocation guarantee has no established owner declares
    // `invokes: false` and must stay OUT of the control-flow indexes: it
    // contributes a taint source and no reachability.
    for (const c of RN_PLATFORM_CONTRACTS) {
      expect(c.source, `${c.label} declares no data facet`).toBeDefined();
      if (c.invokes !== false) continue;
      if (c.trigger.kind === 'jsx-attr') {
        const listed = JSX_INVOCATION_ATTRS.get(c.trigger.attr) ?? [];
        expect(listed).not.toContain(c);
      }
      if (c.trigger.kind === 'call-arg') {
        const listed = CALL_INVOCATION_METHODS.get(c.trigger.method) ?? [];
        expect(listed).not.toContain(c);
      }
    }
  });

  it('keeps a data facet on every construct the taint pass needs', () => {
    // Guards the drift the unification exists to prevent: a construct that
    // carries user input must say so on the ONE contract, not in a second table.
    const withData = FRAMEWORK_INVOCATIONS.filter((m) => m.source);
    expect(withData.length).toBe(JSX_SOURCE_ATTRS.size + CALLBACK_SOURCES.length);
  });

  it('pins every enabled platform contract by PROVENANCE, never by name alone', () => {
    // The safety rule for turning a control facet on: `onMessage` and
    // `addListener` are among the most generic names in JavaScript, so an
    // enabled contract must constrain WHERE its receiver or element came from.
    for (const c of RN_PLATFORM_CONTRACTS) {
      if (c.invokes === false) continue;
      const t = c.trigger;
      if (t.kind === 'call-arg') {
        expect(t.from, `${t.method} is enabled without provenance`).toBeDefined();
      } else if (t.kind === 'jsx-attr') {
        expect(t.on, `${t.attr} is enabled without an element constraint`).toBeDefined();
      }
    }
  });

  it('still cites a documented guarantee on every platform contract', () => {
    for (const c of RN_PLATFORM_CONTRACTS) {
      expect(c.guarantee.length, `${c.label} has no guarantee`).toBeGreaterThan(20);
    }
  });
});
