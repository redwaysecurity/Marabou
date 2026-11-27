import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * `setImmediate(cb, ...args)` passes its extra arguments to `cb` starting at index
 * 1 (unlike `setTimeout(cb, delay, ...args)`). Jelly upstream sliced from index 2
 * for all timers, so the value flow bound the WRONG argument to each parameter:
 * a request value handed to the callback was lost (false negative), and a constant
 * placed first let a later request value reach the first parameter (false
 * positive). Fixed in the fork (jelly-technical-reference §0.5 delta 14); these
 * pin the effect on the taint pass, with the real Jelly.
 */
const dir = (name: string) =>
  path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures', name);

async function lodashFinding(fixture: string) {
  const report = await runReachability({
    projectPath: dir(fixture),
    specsPath: path.join(dir(fixture), 'spec.yaml'),
    taint: true,
    platform: 'web',
    entryPoints: [path.join(dir(fixture), 'src/index.js')],
  });
  const f = report.findings.find((x) => x.package === 'lodash');
  expect(f, 'lodash finding present').toBeDefined();
  return f!;
}

describe('setImmediate callback arguments reach the right parameter (Jelly delta 14)', () => {
  it('confirms a request value passed as the first extra argument', async () => {
    const f = await lodashFinding('web-setimmediate-arg');
    expect(f.taint?.status).toBe('reaches');
    expect(f.confirmed).toBe(true);
  }, 120_000);

  it('confirms a request value bound to the second parameter', async () => {
    const f = await lodashFinding('web-setimmediate-second-param');
    expect(f.taint?.status).toBe('reaches');
    expect(f.confirmed).toBe(true);
  }, 120_000);

  it('does NOT confirm when the request value lands on a parameter the sink does not use', async () => {
    // setImmediate(render, tpl, 'safe') with render(t, s) → sink(s): tpl binds to t.
    const f = await lodashFinding('web-setimmediate-constant-sink');
    expect(f.taint?.status).toBe('no-path');
    expect(f.confirmed).toBe(false);
  }, 120_000);

  it('control: setTimeout still skips the delay argument and confirms', async () => {
    const f = await lodashFinding('web-settimeout-control');
    expect(f.taint?.status).toBe('reaches');
    expect(f.confirmed).toBe(true);
  }, 120_000);

  it('does NOT confirm the decoy whose sink parameter receives a constant', async () => {
    const f = await lodashFinding('web-setimmediate-decoy');
    expect(f.verdict).toBe('reachable');
    expect(f.taint?.status).toBe('no-path');
    expect(f.confirmed).toBe(false);
  }, 120_000);
});
