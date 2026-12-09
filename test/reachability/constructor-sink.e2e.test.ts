import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * CONSTRUCTOR SINKS: `new X(input)`.
 *
 * A `call <pkg>.X` pattern matches the constructor call, but the sink resolver
 * only accepted CallExpression nodes: a `new` expression was dropped ("not a
 * CallExpression") or, worse, replaced by the nearest enclosing call. The second
 * corpus had 8 such advisories (`new WebSocket(url)`, `new EventSource(url)`,
 * `new Address6(req.body.address)`, `new Minimatch(pattern)` …): six read taint
 * `unknown`, two a false `no-path`.
 */
const fixture = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures/web-constructor-sink');
const run = async (entry: string) => {
  const report = await runReachability({
    projectPath: fixture,
    specsPath: path.join(fixture, 'spec.yaml'),
    platform: 'web',
    entryPoints: [path.join(fixture, 'src', entry)],
    includePackages: ['tinyws'],
    taint: true,
  });
  return { report, f: report.findings.find((x) => x.advisoryId === 'GHSA-ctor-0000-0001')!, method: report.findings.find((x) => x.advisoryId === 'GHSA-ctor-0000-0002')! };
};

describe('constructor call as a sink', () => {
  for (const [entry, line, what] of [
    ['named.js', 6, 'new Socket(url) with a named import'],
    ['namespace.js', 6, 'new ws.Socket(url, options) through a namespace'],
    ['member-chain.js', 6, 'new Socket(event.data.url): a field of the tainted value'],
  ] as const) {
    it(`${what}: the argument is the sink — reachable, taint reaches, confirmed`, async () => {
      const { report, f } = await run(entry);
      expect(f.verdict).toBe('reachable');
      expect(f.taint?.status).toBe('reaches');
      expect(f.taint?.sinks?.map((s) => `${s.file}:${s.line}`)).toEqual([`src/${entry}:${line}`]);
      expect(report.confirmedCount).toBe(1);
    }, 180_000);
  }

  it('NEGATIVE: a constructor that only gets a constant is reachable but not confirmed', async () => {
    const { report, f } = await run('constant.js');
    expect(f.verdict).toBe('reachable');
    expect(f.taint?.status).toBe('no-path');
    expect(report.confirmedCount).toBe(0);
  }, 180_000);

  it('the RECEIVER of a matched instance method is a sink: candidate.isAllowedBy(CONSTANT) with a user-built candidate', async () => {
    const { method } = await run('receiver.js');
    expect(method.verdict).toBe('reachable');
    expect(method.taint?.status).toBe('reaches');
    expect(method.taint?.sinks?.map((s) => `${s.file}:${s.line}`)).toEqual(['src/receiver.js:8']);
  }, 180_000);

  it('NEGATIVE: a receiver built from a constant does not reach', async () => {
    const { method } = await run('receiver-constant.js');
    expect(method.verdict).toBe('reachable');
    expect(method.taint?.status).toBe('no-path');
  }, 180_000);

  it('an element tree as the argument: the expression embedded in it is the sink (new ImageResponse(<svg>{label}</svg>))', async () => {
    const { f, report } = await run('jsx-argument.jsx');
    expect(f.taint?.status).toBe('reaches');
    expect(f.taint?.sinks?.map((s) => s.file)).toEqual(['src/jsx-argument.jsx']);
    expect(report.confirmedCount).toBe(1);
  }, 180_000);

  it('NEGATIVE: an element tree embedding only constants does not reach', async () => {
    const { f } = await run('jsx-constant.jsx');
    expect(f.taint?.status).toBe('no-path');
  }, 180_000);
});

