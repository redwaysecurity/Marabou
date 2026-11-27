/**
 * Declarative taxonomy registry — the SINGLE place to add a React Native library's
 * user-input source / spec-less sink shapes WITHOUT touching the engine (the AST
 * traversal and anchoring logic in `sources.ts`). The engine READS these tables;
 * covering a new library — another image/document picker, a storage wrapper, a
 * WebView/URL-open API — is a DATA edit here, not a code change there.
 *
 * Over-approximation contract (see CLAUDE.md "Critical invariants"): every entry
 * only ADDS a source or a sink. A wrong or over-broad entry can at worst create a
 * spurious source/sink (noise the analyst reviews), never HIDE a real one — so an
 * addition here can never cause a false `not-reachable`/`safe`.
 *
 * Web (browser / server framework) sources are convention-based rather than
 * per-library and live with their def-use collectors in `sources.ts`.
 */

// --- RN JSX input events -----------------------------------------------------

/**
 * JSX event attributes whose payload is user input. Wired to a `useState` setter
 * (`attr={setX}`) → the paired state var is tainted; wired to an inline handler
 * (`attr={(p) => …}`) → the handler's first parameter is tainted.
 */
import {
  CALLBACK_SOURCE_CONTRACTS,
  JSX_SOURCE_CONTRACTS,
  JSX_SOURCE_PATHS,
} from '../framework/registry.js';

export const JSX_SOURCE_ATTRS: ReadonlyMap<string, { taxonomy: string; kind: string }> =
  JSX_SOURCE_CONTRACTS;

/** RN JSX handlers whose payload is a PROPERTY of the event, not the bare param.
 *  The WebView bridge hands `event.nativeEvent.data` (like the browser's
 *  `event.target.value`), so anchor that property read: Jelly materializes a var
 *  for a property read (a bare param of an UNCALLED handler does not), and a
 *  `const d = e.nativeEvent.data` binding then propagates normally. Covers both the
 *  inline `JSON.parse(e.nativeEvent.data)` and the stored-binding forms — the #1
 *  input of a WebView-shell RN app. */
export const RN_HANDLER_PATHS: Record<string, string[][]> = JSX_SOURCE_PATHS;

// --- RN callback sources -----------------------------------------------------

export interface CallbackSource {
  obj?: string;
  method: string;
  argIndex: number;
  taxonomy: string;
  label: string;
  /** Property path(s) of the callback param that carry the payload (like the
   *  WebView `nativeEvent.data` fix). Absent → the whole param is user input. The
   *  bare param of an uncalled callback doesn't materialize a flow var, whereas a
   *  property read does, so pinning the path is what makes these actually flow. */
  paths?: string[][];
}

/**
 * Calls whose Nth argument is a user-input CALLBACK — the callback's first
 * parameter carries attacker-controlled data. `obj` (when set) pins the receiver
 * identifier; otherwise the method name alone matches (covers call-result
 * receivers like `messaging().onMessage(cb)`).
 */
export const CALLBACK_SOURCES: CallbackSource[] = CALLBACK_SOURCE_CONTRACTS;

// --- RN storage / filesystem / picker producers ------------------------------

/** Storage receivers whose `getItem`/`getItemAsync` result is persisted user data. */
export const STORAGE_RECEIVERS = new Set([
  'AsyncStorage', 'EncryptedStorage', 'SecureStore', 'storage', 'localStorage', 'sessionStorage',
]);

/** react-native-fs reads (on the `RNFS` namespace) whose RESULT is attacker-
 *  influenceable file content — a producer source like `Clipboard.getString()`. */
export const RNFS_READ_METHODS = new Set(['readFile', 'readFileAssets', 'read', 'readDir', 'readDirAssets']);

/** Native image pickers — the callback's response carries the user-picked file. */
export const PICKER_LAUNCHERS = new Set(['launchImageLibrary', 'launchCamera']);

/** Asset fields on a picker response that carry user data/metadata. */
export const PICKER_FIELDS = new Set(['base64', 'uri', 'fileName', 'fileCopyUri', 'name', 'type']);

/** Promise-based document/image pickers — `const r = await launchImageLibraryAsync()`
 *  (EXPO: expo-image-picker / expo-document-picker — dominant in modern RN) and
 *  `const doc = await pick()` (@react-native-documents/picker). The AWAITED result's
 *  fields are user input; await-gated so a non-async `pick()` (e.g. lodash) is not a
 *  source. Its `.assets[i].uri`/`.base64`/… are anchored by the file-picker field pass. */
export const PICKER_PROMISE_METHODS = new Set([
  // @react-native-documents/picker (+ legacy react-native-document-picker)
  'pick', 'pickSingle', 'pickMultiple', 'pickDirectory',
  // expo-image-picker / expo-document-picker (Promise API)
  'launchImageLibraryAsync', 'launchCameraAsync', 'getDocumentAsync',
]);

/** Element-iterating array methods whose FIRST callback param is one array element.
 *  A multi-select picker result is consumed as `(response.assets ?? []).map(a => a.uri)`
 *  — the callback param `a` is a picked asset, so its `PICKER_FIELDS` reads are user
 *  input. `reduce` is excluded (its first param is the accumulator, not an element). */
export const PICKER_ARRAY_METHODS = new Set([
  'map', 'filter', 'forEach', 'flatMap', 'find', 'findLast', 'some', 'every',
]);

/** Array transforms whose RESULT is still the same (picker-derived) collection —
 *  used to root a receiver through a chain (`arr.filter(…).map(…)`). Superset of
 *  the callback methods plus array-returning transforms that take no callback. */
export const PICKER_CHAIN_METHODS = new Set([
  ...PICKER_ARRAY_METHODS,
  'slice', 'concat', 'sort', 'reverse', 'toSorted', 'toReversed', 'flat',
]);

/**
 * Producer calls whose RESULT is user input — a declarative table iterated by the
 * engine. Each entry matches a `<receiver>.<method>()` (or, with `receiverSet`, any
 * receiver in a scoped set) and tags the result with a taxonomy.
 *   - `receiverSet` — the method is only a source on one of these receivers
 *     (`getItem` is user data on a storage lib, not on an arbitrary object).
 *   - `receiver`    — pin a single receiver identifier (`Clipboard.getString()`).
 * To cover a new storage/clipboard/linking/fs library, add a row here.
 */
export interface ProducerSource {
  receiver?: string;
  receiverSet?: ReadonlySet<string>;
  methods: ReadonlySet<string>;
  taxonomy: string;
}
export const PRODUCER_SOURCES: ProducerSource[] = [
  // AsyncStorage / EncryptedStorage / SecureStore … getItem(Async) — persisted user data.
  { receiverSet: STORAGE_RECEIVERS, methods: new Set(['getItem', 'getItemAsync']), taxonomy: 'react-native:storage-linking' },
  // Deep-link / clipboard producers whose result is an untrusted URL / pasted text.
  { receiver: 'Linking', methods: new Set(['getInitialURL', 'useURL', 'parse']), taxonomy: 'react-native:storage-linking' },
  { receiver: 'Clipboard', methods: new Set(['getString', 'getStringAsync']), taxonomy: 'react-native:storage-linking' },
  // react-native-fs reads — file content is attacker-influenceable input.
  { receiver: 'RNFS', methods: RNFS_READ_METHODS, taxonomy: 'react-native:filesystem' },
];

// --- RN spec-less SINKS (built-in, CVE-independent) --------------------------
// The RN analog of the built-in DOM-XSS sinks: a user-input value reaching one of
// these is a JS-injection or untrusted-URL-open finding regardless of any CVE.

/** WebView JS-injection sink methods (`ref.injectJavaScript(js)`), any receiver. */
export const RN_WEBVIEW_INJECT_METHODS = new Set(['injectJavaScript']);

/** WebView JS-injection sink PROPS (`<WebView injectedJavaScript={js} />`), source
 *  and compiled JSX. */
export const RN_WEBVIEW_INJECT_PROPS = new Set([
  'injectedJavaScript', 'injectedJavaScriptBeforeContentLoaded',
]);

/** `<receiver>.<method>(url)` untrusted-URL opens — the 0th arg is the sink. */
export interface UrlOpenSink {
  receiver: string;
  method: string;
  /** Display label; defaults to `<receiver>.<method>()`. */
  label?: string;
}
export const RN_URL_OPEN_SINKS: UrlOpenSink[] = [
  { receiver: 'Linking', method: 'openURL' },
  { receiver: 'InAppBrowser', method: 'open' },
];

/** `<receiver>.<method>({ <field> })` untrusted-URL opens — the object `field`'s
 *  value is the sink (`Share.share({ url })`). */
export interface UrlOpenFieldSink {
  receiver: string;
  method: string;
  field: string;
  /** Display label; defaults to `<receiver>.<method>({<field>})`. */
  label?: string;
}
export const RN_URL_OPEN_FIELD_SINKS: UrlOpenFieldSink[] = [
  { receiver: 'Share', method: 'share', field: 'url' },
];
