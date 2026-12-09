import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * Real-world flow-pattern gaps found via the vulnerable-app corpus, now fixed:
 *  - G1: taint via a property ASSIGNED onto `req` in middleware (`req.command = req.body`).
 *  - G2: property read off a tainted DERIVED object binding (`{...rest}` → `rest.filter`).
 *  - G3: void sink with a MEMBER-EXPRESSION arg (`_.set(store, patch.path, v)`).
 *  - G4: array element via `.map` callback → sink (`arr.map(t => _.template(t))`).
 * Each app genuinely flows user input into the vulnerable call; assert `confirmed`.
 */
const dir = (name: string) =>
  path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures', name);

/** `specs`: a BUNDLED spec file under `examples/`, when the case pins the spec's own data. */
const cases: Array<{ fixture: string; pkg: string; entry?: string; specs?: string }> = [
  { fixture: 'web-middleware-req-prop', pkg: 'shell-quote' }, // G1
  { fixture: 'web-derived-member-arg', pkg: 'qs' }, // G2
  { fixture: 'web-void-member-set', pkg: 'lodash' }, // G3
  { fixture: 'web-array-transform', pkg: 'lodash' }, // G4
  { fixture: 'web-curried-sink', pkg: 'decode-uri-component' }, // G5-ish: inline request arg → curried closure sink
  { fixture: 'web-event-emitter', pkg: 'serialize-javascript' }, // EventEmitter emit→listener
  { fixture: 'web-react-callback-prop', pkg: 'dompurify' }, // React child→parent callback prop (lift state up)
  { fixture: 'web-curried-invoke', pkg: 'lodash' }, // H1 curried-invoke `_.template(v)(data)`
  { fixture: 'web-for-of-loop', pkg: 'axios' }, // H2 for-of loop element
  { fixture: 'web-array-from', pkg: 'underscore' }, // H3 Array.from(tainted)
  { fixture: 'web-nested-destructure', pkg: 'axios' }, // H4 nested destructuring
  { fixture: 'web-for-await-stream', pkg: 'js-yaml' }, // H5 for-await-of over the request
  { fixture: 'web-string-replace-cb', pkg: 'lodash' }, // H7 String.replace callback match
  { fixture: 'web-ws-message', pkg: 'js-yaml', entry: 'src/index.js' }, // H8 WebSocket message source
  { fixture: 'web-generator-forof', pkg: 'decode-uri-component' }, // H6 for-of over a generator passthrough
  { fixture: 'web-returned-sink-import', pkg: 'ajv' }, // returnedSinks: the compiled validator exported from another module
  { fixture: 'web-library-instance', pkg: 'fast-xml-parser' }, // library-transform through an INSTANCE (`parser.parse(x)`)
  { fixture: 'web-inline-new', pkg: 'fast-xml-parser' }, // the same, with the instance built INLINE (`new XMLParser().parse(x)`)
  { fixture: 'web-server-action', pkg: 'lodash' }, // a Server Action's FormData parameter, read with a `|| ''` fallback into a binding
  { fixture: 'web-server-action-inline', pkg: 'lodash' }, // the `(prevState, formData)` shape, `formData.get()` passed INLINE to the sink
  { fixture: 'web-postcss-process', pkg: 'postcss', specs: 'CVE-2026-41305.yaml' }, // the CSS enters at `.process()`
  { fixture: 'web-nanoid-size', pkg: 'nanoid', specs: 'CVE-2026-67213.yaml' }, // the size goes to the RETURNED generator
  { fixture: 'web-nanoid-nonsecure', pkg: 'nanoid', specs: 'CVE-2026-67214.yaml' }, // same, nanoid/non-secure
];

describe('real-world taint flow-pattern gaps (end-to-end with Jelly)', () => {
  for (const { fixture, pkg, entry, specs } of cases) {
    it(
      `${fixture}: user input reaches the ${pkg} sink (confirmed)`,
      async () => {
        const report = await runReachability({
          projectPath: dir(fixture),
          specsPath: specs ? path.resolve(dir(''), '../examples', specs) : path.join(dir(fixture), 'spec.yaml'),
          taint: true,
          platform: 'web',
          ...(entry ? { entryPoints: [path.join(dir(fixture), entry)] } : {}),
        });
        const f = report.findings.find((x) => x.package === pkg);
        expect(f, `${pkg} finding present`).toBeDefined();
        expect(f!.taint?.status).toBe('reaches');
        expect(f!.confirmed).toBe(true);
      },
      120_000,
    );
  }
});
