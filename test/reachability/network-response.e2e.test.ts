import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';
import { detectSources } from '../../src/reachability/taint/sources.js';

/**
 * A network response reaching a client sink.
 *
 * axios was found; `fetch` never was: the body read (`res.json()`) was anchored
 * on the call, which yields a PROMISE, and no edge leaves the result of a call
 * Jelly cannot resolve — the taint died at the `await` (round 4, item 5b). The
 * source is anchored where the body comes out: the awaited value (and the
 * binding it initialises) or the parameter of the `.then` callback. XHR
 * `responseText` / `response` / `responseXML` are sources too.
 *
 * Each fixture file has one library sink (`_.template`) and one DOM sink.
 */
const fixture = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures/web-network-response');
const run = async (entry: string, networkSources = true) => {
  const report = await runReachability({
    projectPath: fixture,
    specsPath: path.join(fixture, 'spec.yaml'),
    platform: 'web',
    entryPoints: [path.join(fixture, 'src', entry)],
    taint: true,
    networkSources,
  });
  const of = (id: string) => report.findings.find((f) => f.advisoryId === id)?.taint;
  return { report, lib: of('GHSA-35jh-r3h4-6jhm'), dom: of('MARABOU-DOM-XSS') };
};

const SHAPES: [string, string][] = [
  ['a-await-json.js', 'const data = await res.json() → data.html / data.tpl'],
  ['b-then-chain.js', 'fetch().then(r => r.json()).then(data => …)'],
  ['c-text-inline.js', 'sink(await res.text()) with no binding'],
  ['d-xhr.js', 'xhr.onload = () => sink(xhr.responseText)'],
  ['e-xhr-this.js', "xhr.addEventListener('load', function () { JSON.parse(this.responseText) })"],
  ['f-list-render.js', 'for (const note of await fetch().then(r => r.json())) li.innerHTML = note.text'],
  ['g-destructure.js', 'const { html, tpl } = await (await fetch()).json()'],
];

describe('network response → client sink', () => {
  for (const [entry, shape] of SHAPES) {
    it(`${entry}: ${shape} — reaches the library sink and the DOM sink`, async () => {
      const { lib, dom, report } = await run(entry);
      expect(lib?.status, 'library sink').toBe('reaches');
      expect(dom?.status, 'DOM sink').toBe('reaches');
      expect(lib?.trust).toBeUndefined();
      expect(report.confirmedCount).toBeGreaterThan(0);
    }, 180_000);
  }

  it('with network sources off, the same code has no data flow', async () => {
    const { lib, dom, report } = await run('a-await-json.js', false);
    expect(lib?.status).not.toBe('reaches');
    expect(dom).toBeUndefined();
    expect(report.confirmedCount).toBe(0);
  }, 180_000);

  it('NEGATIVE: a fetched body that goes nowhere near the sinks confirms nothing', async () => {
    const { lib, dom, report } = await run('h-not-a-response.js');
    expect(lib?.status).not.toBe('reaches');
    expect(dom).toBeUndefined();
    expect(report.confirmedCount).toBe(0);
  }, 180_000);

  it('detection: the body is anchored on the awaited binding and the then-callback parameter; XHR reads only off an XMLHttpRequest', async () => {
    const files = ['a-await-json.js', 'b-then-chain.js', 'd-xhr.js', 'e-xhr-this.js', 'g-destructure.js'].map((f) => path.join(fixture, 'src', f));
    const hits = (await detectSources(files, { platform: 'web', networkSources: true })).hits.filter((h) => h.taxonomy === 'react-native:network');
    const at = (f: string) => hits.filter((h) => h.file.endsWith(f)).map((h) => `${h.label}${h.name ? `@${h.name}` : ''}`);
    expect(at('a-await-json.js')).toContain("response.json() (network) → 'data'@data");
    expect(at('b-then-chain.js')).toContain("response.json() (network) param 'data'@data");
    expect(at('g-destructure.js')).toEqual(expect.arrayContaining(["response.json() (network) → 'html'@html", "response.json() (network) → 'tpl'@tpl"]));
    expect(at('d-xhr.js').filter((l) => l.startsWith('xhr.responseText')).length).toBe(2);
    expect(at('e-xhr-this.js')).toContain('xhr.responseText (network)');
    // Off: nothing network-derived at all.
    expect((await detectSources(files, { platform: 'web' })).hits.filter((h) => h.taxonomy === 'react-native:network')).toEqual([]);
  });

  it('a responseText read off something that is not an XMLHttpRequest is not a source', async () => {
    const hits = (await detectSources([path.join(fixture, 'src', 'h-not-a-response.js')], { platform: 'web', networkSources: true })).hits;
    expect(hits.some((h) => h.label.startsWith('xhr.'))).toBe(false);
  });

  // Flow shapes that read a false no-path on the second corpus (each with a
  // posted message as the source, so the network anchoring is not what is tested).
  for (const [entry, shape] of [
    ['i-forof-split.js', "for (const pair of body.split('&')) — the loop over a native method's result"],
    ['j-shadow-root.js', 'host.attachShadow().innerHTML = input — the host element carries its shadow content'],
    ['k-stream-wrapper.js', 'Readable.fromWeb(blob.stream()) — a stream built from a tainted blob'],
    ['l-path-segments.js', 'path.resolve(ROOT, input) / path.join(…, input) — the tainted segment is not the first'],
    ['m-field-in-template.js', 'const p = `${frame.file}:${frame.line || 1}` — a field of the tainted value, into a binding'],
  ] as const) {
    it(`${entry}: ${shape} — reaches the library sink and the DOM sink`, async () => {
      const { lib, dom } = await run(entry, false);
      expect(lib?.status, 'library sink').toBe('reaches');
      expect(dom?.status, 'DOM sink').toBe('reaches');
    }, 180_000);
  }
});

