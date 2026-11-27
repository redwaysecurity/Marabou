import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { detectSources } from '../../src/reachability/taint/sources.js';

/**
 * Source-detection taxonomy is pure (Babel-based, no Jelly), so it is tested
 * hermetically here. The end-to-end value-flow path is exercised against the
 * real app in the manual/CLI validation.
 */
describe('detectSources (RN user-input taxonomy)', () => {
  let tmp: string;
  beforeEach(async () => {
    tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-taint-src-'));
  });
  afterEach(async () => {
    await fs.rm(tmp, { recursive: true, force: true });
  });

  async function write(rel: string, content: string): Promise<string> {
    const abs = path.join(tmp, rel);
    await fs.mkdir(path.dirname(abs), { recursive: true });
    await fs.writeFile(abs, content, 'utf8');
    return abs;
  }

  it('detects a TextInput onChangeText wired to a useState setter as the state var', async () => {
    const file = await write(
      'Screen.tsx',
      `import { useState } from 'react';
       import { TextInput } from 'react-native';
       export default function Screen() {
         const [q, setQ] = useState('');
         return <TextInput value={q} onChangeText={setQ} />;
       }
      `,
    );
    const { hits } = await detectSources([file]);
    const q = hits.find((h) => h.name === 'q');
    expect(q).toBeDefined();
    expect(q!.taxonomy).toBe('react-native:text-input');
    // Source is anchored at the state binding (line 4), matching Jelly's
    // canonicalization of variable reads to the binding identifier.
    expect(q!.line).toBe(4);
  });

  it('detects an inline onChangeText handler parameter', async () => {
    const file = await write(
      'Inline.tsx',
      `import { TextInput } from 'react-native';
       export const C = () => <TextInput onChangeText={(text) => doThing(text)} />;
      `,
    );
    const { hits } = await detectSources([file]);
    expect(hits.some((h) => h.name === 'text' && h.taxonomy === 'react-native:text-input')).toBe(true);
  });

  it('detects route.params (react-navigation)', async () => {
    const file = await write(
      'Details.tsx',
      `export function Details({ route }: any) {
         const id = route.params.id;
         return id;
       }
      `,
    );
    const { hits } = await detectSources([file]);
    expect(hits.some((h) => h.taxonomy === 'react-native:route-params')).toBe(true);
  });

  it('emits a react-state bridge for a manual setter call setX(arg)', async () => {
    const file = await write(
      'Manual.tsx',
      `import { useState } from 'react';
       export function C(input: string) {
         const [v, setV] = useState('');
         setV(input);
         return v;
       }
      `,
    );
    const { bridges } = await detectSources([file]);
    expect(bridges.some((b) => b.stateName === 'v' && b.argName === 'input')).toBe(true);
  });

  it('detects a WebView onMessage payload (event.nativeEvent.data, webview-message)', async () => {
    const file = await write(
      'Web.tsx',
      `import { WebView } from 'react-native-webview';
       export const C = () => <WebView onMessage={(e) => handle(e.nativeEvent.data)} />;
      `,
    );
    const { hits } = await detectSources([file]);
    // The payload is the PROPERTY read event.nativeEvent.data (not the bare param
    // 'e', which an uncalled handler never materializes) — anchored by location.
    const hit = hits.find((h) => h.taxonomy === 'react-native:webview-message');
    expect(hit).toBeDefined();
    expect(hit!.label).toMatch(/nativeEvent\.data/);
  });

  it('detects native picker (direct + intermediate binding) + RNFS, not an unrelated .uri', async () => {
    const file = await write(
      'Doc.tsx',
      `import { launchImageLibrary } from 'react-native-image-picker';
       import * as RNFS from 'react-native-fs';
       export function go(nav) {
         launchImageLibrary({}, response => {
           use(response.assets[0].base64);   // direct field read
           const asset = response.assets[0]; // v2.3 intermediate binding
           use(asset.uri);
         });
         RNFS.readFile(path, 'base64');
         const x = nav.uri;   // unrelated .uri — must NOT be a file-picker source
       }
      `,
    );
    const { hits } = await detectSources([file], { platform: 'react-native' });
    const fp = hits.filter((h) => h.taxonomy === 'react-native:file-picker');
    expect(fp.some((h) => /base64/.test(h.label))).toBe(true); // direct
    expect(fp.some((h) => /uri/.test(h.label))).toBe(true); // via intermediate binding
    expect(hits.some((h) => h.taxonomy === 'react-native:filesystem' && /readFile/.test(h.label))).toBe(true);
    // Exactly the two picker fields — the unrelated `nav.uri` is NOT anchored.
    expect(fp.length).toBe(2);
  });

  it('detects built-in RN sinks (WebView injection + URL open), scoped', async () => {
    const file = await write(
      'Sinks.tsx',
      `import { Linking, Share } from 'react-native';
       import { InAppBrowser } from 'react-native-inappbrowser-reborn';
       export function go(ref, cfg) {
         ref.injectJavaScript(userJs);        // webview-inject
         Linking.openURL(userUrl);            // open-url
         InAppBrowser.open(userUrl);          // open-url
         Share.share({ url: userUrl });       // open-url (v2.5)
         Share.share({ message: 'x' });       // NOT a sink (no url field)
         cfg.open(somethingElse);             // NOT a sink (not InAppBrowser)
       }
      `,
    );
    const { rnSinkHits } = await detectSources([file], { platform: 'react-native' });
    const kinds = rnSinkHits.map((h) => h.kind).sort();
    expect(kinds).toEqual(['open-url', 'open-url', 'open-url', 'webview-inject']);
    expect(rnSinkHits.some((h) => /Share\.share/.test(h.label))).toBe(true);
    // A `.open` on a non-InAppBrowser receiver / a Share without url is not a sink.
    expect(rnSinkHits.some((h) => /cfg\.open/.test(h.label))).toBe(false);
  });

  it('does not detect RN sinks under the web taxonomy (platform isolation)', async () => {
    const file = await write(
      'W.tsx',
      `export function go(ref) { ref.injectJavaScript(x); }`,
    );
    const { rnSinkHits } = await detectSources([file], { platform: 'web' });
    expect(rnSinkHits.length).toBe(0);
  });

  it('detects Promise document-picker fields (and not a non-awaited lodash pick)', async () => {
    const file = await write(
      'Doc2.tsx',
      `import { pick, pickSingle } from '@react-native-documents/picker';
       import { launchImageLibraryAsync } from 'expo-image-picker';
       import _ from 'lodash';
       export async function go() {
         const doc = await pick();
         use(doc.uri);
         const [f] = await pickSingle();
         use(f.name);
         const r = await launchImageLibraryAsync({});   // expo (Promise API)
         const asset = r.assets[0];                     // intermediate binding grows the set
         use(asset.base64);
         const picked = _.pick(obj, keys);              // NOT awaited → not a picker source
         use(picked.uri);
       }
      `,
    );
    const { hits } = await detectSources([file], { platform: 'react-native' });
    const fp = hits.filter((h) => h.taxonomy === 'react-native:file-picker');
    expect(fp.some((h) => /uri/.test(h.label))).toBe(true);
    expect(fp.some((h) => /name/.test(h.label))).toBe(true);
    expect(fp.some((h) => /base64/.test(h.label))).toBe(true); // expo via intermediate binding
    // The awaited-picker gate excludes lodash `_.pick`.
    expect(fp.length).toBe(3);
  });

  it('anchors bindings derived from an RN callback payload (v3), same-function only', async () => {
    const file = await write(
      'Derived.tsx',
      `import { WebView } from 'react-native-webview';
       import messaging from '@react-native-firebase/messaging';
       export const W = () => <WebView onMessage={(e) => {
         const data = JSON.parse(e.nativeEvent.data);
         const url = data.url;              // derived off the parsed payload
         const other = unrelated.foo;       // NOT payload-derived → not a source
         use(url); use(other);
       }} />;
       export function P() {
         messaging().onMessage((m) => { const cmd = m.data.command; run(cmd); });
       }`,
    );
    const { hits } = await detectSources([file], { platform: 'react-native' });
    const derived = hits.filter((h) => /-derived/.test(h.label));
    expect(derived.some((h) => h.name === 'data')).toBe(true); // JSON.parse of the payload
    expect(derived.some((h) => h.name === 'url')).toBe(true); // deep chain off data
    expect(derived.some((h) => h.name === 'cmd')).toBe(true); // m.data.command
    // An unrelated binding is NOT anchored — the pass is scoped to the payload.
    expect(hits.some((h) => h.name === 'other')).toBe(false);
  });

  it('does not crash on a prototype-key receiver (hasOwnProperty.call / constructor)', async () => {
    // Regression: MEMBER_TRANSPARENT[objName] must not resolve through the object
    // prototype chain (`hasOwnProperty`/`constructor` → a function without `.has`).
    const file = await write(
      'Proto.ts',
      `export function go(obj, key) {
         if (hasOwnProperty.call(obj, key)) return 1;
         const t = toString.call(obj);
         return constructor.concat(t);
       }`,
    );
    await expect(detectSources([file], { platform: 'web' })).resolves.toBeDefined();
  });

  it('detects a scanner onCodeScanned handler param (scanner)', async () => {
    const file = await write(
      'Scan.tsx',
      `export const C = () => <Camera onCodeScanned={(codes) => use(codes)} />;
      `,
    );
    const { hits } = await detectSources([file]);
    expect(hits.some((h) => h.name === 'codes' && h.taxonomy === 'react-native:scanner')).toBe(true);
  });

  it('detects a runtime deep-link listener with a destructured { url } (deep-link)', async () => {
    const file = await write(
      'Deep.tsx',
      `import { Linking } from 'react-native';
       export function init() {
         Linking.addEventListener('url', ({ url }) => open(url));
       }
      `,
    );
    const { hits } = await detectSources([file]);
    expect(hits.some((h) => h.name === 'url' && h.taxonomy === 'react-native:deep-link')).toBe(true);
  });

  it('detects a push-message payload (m.data / m.notification, push)', async () => {
    const file = await write(
      'Push.tsx',
      `import messaging from '@react-native-firebase/messaging';
       export function init() {
         messaging().onMessage((m) => show(m.data));
       }
      `,
    );
    const { hits } = await detectSources([file]);
    // The payload is the PROPERTY read m.data (the bare param never materializes).
    const hit = hits.find((h) => h.taxonomy === 'react-native:push');
    expect(hit).toBeDefined();
    expect(hit!.label).toMatch(/m\.data|data/);
  });

  it('detects Linking.useURL() and Clipboard.getString() producer results', async () => {
    const file = await write(
      'Producers.tsx',
      `import { Linking, Clipboard } from 'react-native';
       export function C() {
         const u = Linking.useURL();
         const c = Clipboard.getString();
         return [u, c];
       }
      `,
    );
    const { hits } = await detectSources([file]);
    expect(hits.some((h) => h.label === 'Linking.useURL() result')).toBe(true);
    expect(hits.some((h) => h.label === 'Clipboard.getString() result')).toBe(true);
  });

  it('does NOT treat network responses as sources by default', async () => {
    const file = await write(
      'Net.tsx',
      `export async function load() {
         const res = await fetch('https://api.example.com/x');
         const body = await res.json();
         return body;
       }
      `,
    );
    const { hits } = await detectSources([file]); // no opts → network off
    expect(hits.some((h) => h.taxonomy === 'react-native:network')).toBe(false);
  });

  it('detects fetch body reads + axios .data as network sources when opted in', async () => {
    const fetchFile = await write(
      'Fetch.tsx',
      `export async function load() {
         const res = await fetch('https://api.example.com/x');
         return res.json();
       }
      `,
    );
    const axiosFile = await write(
      'Axios.tsx',
      `import axios from 'axios';
       export async function load(u: string) {
         const { data } = await axios.get(u);
         const body = (await axios.post(u)).data;
         return [data, body];
       }
      `,
    );
    const { hits } = await detectSources([fetchFile, axiosFile], { networkSources: true });
    const net = hits.filter((h) => h.taxonomy === 'react-native:network');
    expect(net.some((h) => h.label.includes('response.json()'))).toBe(true);
    expect(net.some((h) => h.name === 'data')).toBe(true); // const { data } = await axios.get(u)
    expect(net.some((h) => h.label === 'response.data (network)')).toBe(true); // (await axios.post(u)).data
  });

  it('detects .data off a response var bound to a direct http call (+ TS `as` cast)', async () => {
    const file = await write(
      'ResVar.tsx',
      `import axios from 'axios';
       export async function load(u: string) {
         const res = (await axios.get(u)) as { data: unknown };
         return res.data;
       }
      `,
    );
    const { hits } = await detectSources([file], { networkSources: true });
    expect(hits.some((h) => h.taxonomy === 'react-native:network' && h.label === 'response.data (network)')).toBe(true);
  });

  it('does NOT treat express/body-parser middleware factories as network sources', async () => {
    // `express.text()` / `bodyParser.json()` are the body-parser middleware
    // factories, not a fetch Response body read. Detecting them as a network
    // source is a false positive that yields a spurious `confirmed` when the same
    // call is also matched as the body-parser sink (source == sink).
    const file = await write(
      'Server.js',
      `const express = require('express');
       const bodyParser = require('body-parser');
       const app = express();
       app.use(express.text({ type: '*/*', limit: '5mb' }));
       app.use(bodyParser.json({ limit: '1mb' }));
      `,
    );
    const { hits } = await detectSources([file], { networkSources: true });
    expect(hits.some((h) => h.taxonomy === 'react-native:network')).toBe(false);
  });

  it('still detects a real res.json() when res is NOT an express binding', async () => {
    // Recall guard: the exclusion is scoped to express/body-parser module
    // bindings, so an ordinary fetch response read is untouched.
    const file = await write(
      'FetchThen.tsx',
      `export async function load() {
         const res = await fetch('https://api.example.com/x');
         return res.text();
       }
      `,
    );
    const { hits } = await detectSources([file], { networkSources: true });
    expect(hits.some((h) => h.taxonomy === 'react-native:network' && h.label.includes('response.text()'))).toBe(true);
  });

  it('scopes getItem to known storage receivers (3a — drops false sources)', async () => {
    const file = await write(
      'Storage.tsx',
      `import AsyncStorage from '@react-native-async-storage/async-storage';
       export async function C(cache: any) {
         const tok = await AsyncStorage.getItem('token'); // real source
         const miss = cache.getItem('x');                 // NOT a source
         return [tok, miss];
       }
      `,
    );
    const { hits } = await detectSources([file]);
    const storage = hits.filter((h) => h.taxonomy === 'react-native:storage-linking');
    expect(storage.some((h) => h.label === 'AsyncStorage.getItem() result')).toBe(true);
    expect(storage.some((h) => h.label.startsWith('cache.'))).toBe(false);
  });

  it('reports unparseable files via skippedFiles (3b — no silent drop)', async () => {
    const ok = await write('Ok.tsx', `export const x = 1;\n`);
    const bad = await write('Bad.tsx', `export const y = @@@ ??? %%% ;\n`);
    const { skippedFiles } = await detectSources([ok, bad]);
    expect(skippedFiles).toContain(bad);
    expect(skippedFiles).not.toContain(ok);
  });

  it('ignores non-source attributes and unparseable files', async () => {
    const ok = await write('Plain.tsx', `export const x = <View onLayout={() => {}} />;\n`);
    const bad = await write('Broken.tsx', `export const y = <<< not valid;\n`);
    const { hits } = await detectSources([ok, bad]);
    expect(hits).toHaveLength(0);
  });

  // A5: coverage for RN sources defined in the taxonomy but previously unasserted.
  it('detects onValueChange / onSubmitEditing / onBarCodeRead JSX events', async () => {
    const file = await write(
      'Inputs.tsx',
      `import { useState } from 'react';
       export default function S() {
         const [a, setA] = useState('');
         return (<View>
           <Picker onValueChange={setA} />
           <TextInput onSubmitEditing={(e) => sink(e)} />
           <Scanner onBarCodeRead={(x) => sink(x)} />
         </View>);
       }`,
    );
    const { hits } = await detectSources([file]);
    const labels = hits.map((h) => h.label);
    expect(labels).toEqual(
      expect.arrayContaining([
        "onValueChange → state 'a'",
        "onSubmitEditing handler param 'e'",
        "onBarCodeRead handler param 'x'",
      ]),
    );
    expect(new Set(hits.map((h) => h.taxonomy))).toEqual(
      new Set(['react-native:text-input', 'react-native:scanner']),
    );
  });

  it('detects SecureStore.getItemAsync / Clipboard.getStringAsync / Linking.getInitialURL producers', async () => {
    const file = await write(
      'Producers.ts',
      `export async function load() {
         const g = await SecureStore.getItemAsync('k');
         const c = await Clipboard.getStringAsync();
         const u = await Linking.getInitialURL();
         return g + c + u;
       }`,
    );
    const { hits } = await detectSources([file]);
    const labels = hits.map((h) => h.label);
    expect(labels).toEqual(
      expect.arrayContaining([
        'SecureStore.getItemAsync() result',
        'Clipboard.getStringAsync() result',
        'Linking.getInitialURL() result',
      ]),
    );
    expect(hits.every((h) => h.taxonomy === 'react-native:storage-linking')).toBe(true);
  });
});
