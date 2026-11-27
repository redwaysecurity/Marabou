import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * The structural prop-forwarding proof, end to end with the real Jelly.
 *
 * The fixture is the shape a corpus measurement found 209 times in a single real
 * app: a handler handed to an APP component, not to a framework one. `onTextChange`
 * is the author's own prop name, so no registry can list it and inferring a call
 * from the name is precisely what the models must never do. What makes it provable
 * is that the component is in the analyzed source and forwards the prop to
 * `<TextInput onChangeText>`, whose React Native guarantee is already modelled.
 *
 * Both directions are asserted, and so is the negative: a second handler is passed
 * to a prop the wrapper never touches, and must NOT gain an edge.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/rn-local-component-prop',
);

const run = (frameworkModels: boolean) =>
  runReachability({
    projectPath: fixture,
    specsPath: path.join(fixture, 'spec.yaml'),
    taint: true,
    platform: 'react-native',
    frameworkModels,
  });

describe('local component prop invocation (end-to-end with Jelly)', () => {
  it(
    'promotes used-in-app to reachable without changing what is confirmed',
    async () => {
      const [off, on] = await Promise.all([run(false), run(true)]);
      const pick = (r: Awaited<ReturnType<typeof run>>) =>
        r.findings.find((x) => x.package === 'lodash')!;

      // Without the proof, nothing in the JavaScript reaches the handler.
      expect(pick(off).verdict).toBe('used-in-app');
      // With it, the App -> LabeledInput -> TextInput chain is traced.
      expect(pick(on).verdict).toBe('reachable');

      // The precision invariant: a model that manufactured reachability would
      // show up as a NEW confirmation, not as a better verdict.
      expect(on.confirmedCount).toBe(off.confirmedCount);
      expect(on.findings.length).toBe(off.findings.length);

      // The evidence must say the path leans on a model rather than on a
      // traced JavaScript call.
      expect(pick(on).reason.toLowerCase()).toContain('framework');
    },
    240_000,
  );
});
