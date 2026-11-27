/**
 * Reference for writing a vulnerable-function spec, rendered where specs are
 * managed (the global library and a project's own specs).
 *
 * It documents the SCHEMA, field by field, because that is what a person writing
 * a spec actually needs and the only alternative today is reading
 * `src/reachability/spec/schema.ts`. Every field, its type, whether it is
 * required, and — where the value is constrained — the accepted values.
 *
 * Kept in sync BY HAND with that schema: this is the same hand-mirroring
 * `web/src/types.ts` does for the server's response shapes. If you add a field
 * there, add its row here.
 */
import { useState } from 'react';

interface Field {
  name: string;
  required: boolean;
  type: string;
  what: string;
  values: string;
}

/** The top-level spec fields, in the order they are usually written. */
const FIELDS: Field[] = [
  {
    name: 'advisoryId',
    required: true,
    type: 'string',
    what:
      'Identifies the advisory. Used as the vulnerability id handed to Jelly and as the key of the ' +
      'resulting finding — one spec entry produces one finding per package.',
    values: 'A GHSA / OSV / CVE id, e.g. GHSA-35jh-r3h4-6jhm. Any non-empty string is accepted.',
  },
  {
    name: 'package',
    required: true,
    type: 'string',
    what: 'The npm package the vulnerable API belongs to. Must be the REAL package name, as installed.',
    values: 'e.g. lodash, axios, @babel/traverse. For an npm alias, use the package it points to.',
  },
  {
    name: 'versionRange',
    required: true,
    type: 'semver range',
    what:
      'The AFFECTED versions. The installed version is checked against this range before anything ' +
      'runs — a package outside it is never sent to the analysis, so a wrong range silently ' +
      'disables the spec.',
    values:
      '<4.17.21 · >=1.0.0 <1.2.3 · <1.20.6 || >=2.0.0 <2.3.0 (use the OSV "affected ranges" verbatim ' +
      'when you can).',
  },
  {
    name: 'apiPattern',
    required: true,
    type: 'string | string[]',
    what:
      'THE field that decides precision: the access path of the vulnerable API. See the pattern ' +
      'reference below. List every shape the API can be called through (named import, default, ' +
      'deep import) — patterns only ADD match sites, they never hide one.',
    values: 'call <lodash>.template · import <semver> · read <pkg>.prop — see the DSL table.',
  },
  {
    name: 'aliases',
    required: false,
    type: 'string[]',
    what: 'Cross-references, shown next to the advisory id in the UI. Defaults to an empty list.',
    values: 'Usually the CVE(s): [CVE-2021-23337].',
  },
  {
    name: 'vulnerableSymbol',
    required: false,
    type: 'string',
    what:
      'The one-line headline of the finding: names the exact symbol AND what goes wrong with it. ' +
      'It is what a reader sees FIRST — rendered as the subtitle under the package name on the ' +
      'Inspect card, and again in the scan diff — so it has to carry the whole point on its own, ' +
      'without the advisory open next to it. Purely informational: it never affects matching, the ' +
      'verdict, or the confirmed cut. ' +
      'IMPORTANT — unlike `description`, it is SNAPSHOTTED onto the finding when the analysis runs, ' +
      'not joined live from the spec. Editing it therefore changes only findings produced AFTER the ' +
      'edit; re-analyse the package to update the ones you already have. Omit it and the finding ' +
      'simply has no subtitle, which makes a list of them much harder to scan.',
    values:
      'The shape that works: <symbol> — <what goes wrong> (<CWE>). ' +
      '"_.template — command/code injection via an attacker-influenced template or options (CWE-94)" · ' +
      '"FormData#append — unescaped CR/LF in the field name (CWE-93)" · ' +
      '"tar.replace() — infinite loop on a negative entry size (CWE-835)". ' +
      'Name the symbol as it is CALLED, not as the advisory titles it: "_.template", not "lodash".',
  },
  {
    name: 'description',
    required: false,
    type: 'string (multi-line)',
    what:
      'The full advisory prose, shown verbatim on the finding\'s Inspect card so the analyst can ' +
      'read it without leaving the tool. Purely informational — it never affects matching or the ' +
      'verdict. Newlines and paragraphs are preserved. Joined LIVE from the spec, so editing it ' +
      'updates every existing finding without re-scanning.',
    values:
      'Free text. The useful shape: what the flaw is · how it is triggered · impact · how to assess ' +
      'reachability (what makes a match real vs. not) · the fixed version.',
  },
  {
    name: 'notes',
    required: false,
    type: 'string',
    what: 'Short triage note for whoever reads the finding. Free-form.',
    values: 'e.g. "EXPLOITABLE when the template is attacker-influenced. Fix: >= 4.17.21."',
  },
  {
    name: 'requiresFeature',
    required: false,
    type: 'enum',
    what:
      'RELEVANCE gate for advisories whose affected surface is a project CONVENTION rather than an ' +
      'importable module (a Next.js middleware bypass only matters if the app HAS a middleware). ' +
      'The finding is dropped only when the feature is confidently ABSENT — never when detection ' +
      'could not run. It never changes the reachability verdict.',
    values: 'middleware · server-actions · ssr · app-router',
  },
  {
    name: 'informational',
    required: false,
    type: 'boolean',
    what:
      'Marks the spec as package-level: detection is by PRESENCE, so the finding can be ' +
      'reachability-classified but taint can never confirm it. Omit it and it is DERIVED — a spec ' +
      'with no `call` pattern is informational automatically. Set it explicitly only to override.',
    values: 'true · false (default: derived from apiPattern)',
  },
];

/** The Jelly access-path DSL, which is what `apiPattern` speaks. */
const PATTERNS: Array<{ pattern: string; matches: string; note: string }> = [
  {
    pattern: 'call <pkg>.fn',
    matches: 'a CALL of the `fn` member of the package',
    note: 'The only kind taint can confirm — a call has an argument to trace.',
  },
  {
    pattern: 'call <pkg>.a.b',
    matches: 'a nested member call, e.g. `pkg.a.b(...)`',
    note: 'Chain as deep as the real API is.',
  },
  {
    pattern: 'call <pkg>',
    matches: 'a call of the package export itself, e.g. `bodyParser(opts)`',
    note: 'For packages whose default export is the callable.',
  },
  {
    pattern: 'call <pkg/sub>',
    matches: 'a deep/subpath import called directly',
    note: "`require('lodash/template')(x)` — common in RN for bundle size.",
  },
  {
    pattern: 'call <pkg>.default.fn',
    matches: 'the ESM-interop shape of the same call',
    note: 'Add it alongside the plain form; compiled code often looks like this.',
  },
  {
    pattern: 'read <pkg>.prop',
    matches: 'a READ of a member',
    note: 'Presence signal — informational, never taint-confirmed.',
  },
  {
    pattern: 'write <pkg>.prop',
    matches: 'a WRITE to a member',
    note: 'Presence signal.',
  },
  {
    pattern: 'import <pkg>',
    matches: 'importing the package at all',
    note: 'The coarsest spec: answers "is it loaded?", never "is it exploitable?".',
  },
  {
    pattern: 'component <pkg>.X',
    matches: 'a JSX component of the package',
    note: 'Presence signal for UI components.',
  },
];

/** Optional taint refinements — only consulted when the data-flow pass runs. */
const TAINT_FIELDS: Array<{ name: string; sub: string; what: string }> = [
  {
    name: 'sources[]',
    sub: 'file? · line? · identifier? · label?',
    what:
      'Pin an extra user-input origin for THIS advisory, on top of the built-in taxonomy. Use when ' +
      'input enters through something the platform taxonomy cannot know about. All fields optional; ' +
      '`identifier` names the variable/parameter, `file`/`line` disambiguate it.',
  },
  {
    name: 'sinkAliases[]',
    sub: 'method (required) · arg? · receiver? · file?',
    what:
      'An app-local wrapper that FORWARDS its argument to the vulnerable API — `Api(base).GET(url)` ' +
      'where `GET` is a detached `axios.get`. Anchors an extra sink on the wrapper call, bridging an ' +
      'indirection the analysis cannot trace. `arg` defaults to 0; `receiver`/`file` narrow the match.',
  },
  {
    name: 'returnedSinks[]',
    sub: 'factory (required) · arg?',
    what:
      'For a hook/factory whose RETURN VALUE is the vulnerable callable — `const nav = useNavigate(); ' +
      'nav(userInput)`. The match lands on the factory call, which has no tainted argument, so the ' +
      'sink is anchored on calls of the returned binding instead. `arg` defaults to 0.',
  },
];

const EXAMPLE = `- advisoryId: GHSA-35jh-r3h4-6jhm
  aliases: [CVE-2021-23337]
  package: lodash
  versionRange: "<4.17.21"
  vulnerableSymbol: "_.template — code injection via an attacker-influenced template"
  description: |
    lodash before 4.17.21 allows code injection through \`_.template\`.

    The template string — or the options object — is compiled into a function, so
    untrusted input there executes with the privileges of the process.

    How to assess: confirm the template or options can carry user input. A call
    with only constant templates is not exploitable.

    Fixed in 4.17.21.
  apiPattern:
    - "call <lodash>.template"
    - "call <lodash>.default.template"
    - "call <lodash/template>"
  notes: >
    EXPLOITABLE when the template is attacker-influenced. Fix: lodash >= 4.17.21.`;

/**
 * A spec that needs all three taint refinements. Kept separate from `EXAMPLE`
 * because it answers a different question: the first shows the SHAPE of a spec,
 * this one shows what to do when the vulnerable call is real but the data flow
 * into it cannot be traced. Every refinement here exists for a stated reason —
 * a refinement without one is a guess, and only ever widens what gets confirmed.
 */
const TAINT_EXAMPLE = `- advisoryId: GHSA-fjxv-7rqg-78g4
  aliases: [CVE-2025-7783]
  package: form-data
  versionRange: "<2.5.4 || >=3.0.0 <3.0.4 || >=4.0.0 <4.0.4"
  vulnerableSymbol: "FormData#append — unescaped CR/LF in the field name (CWE-93)"
  apiPattern:
    - "call <form-data>().append"
    - "call <form-data>.default().append"

  # ---- Optional taint refinements -----------------------------------------
  # Each one below exists because SOMETHING in this app hides the flow. Without
  # them the finding still reports as reachable — it just never gets confirmed,
  # because no path from user input to the argument can be traced.

  # 1. The app never calls axios directly: it builds a client once and exposes
  #    POST/PUT off it. The analysis sees \`Api(base).POST(url, form)\` and cannot
  #    follow the detached method back to the vulnerable append.
  #    \`arg: 1\` because the form is the SECOND argument, not the first.
  sinkAliases:
    - method: POST
      arg: 1
      receiver: Api

  # 2. \`useUploader()\` RETURNS the function that submits. The pattern match lands
  #    on the hook call, which has no tainted argument — so anchor the sink on
  #    calls of what it returned instead.
  returnedSinks:
    - factory: useUploader
      arg: 0

  # 3. The filename comes from a native picker this platform taxonomy does not
  #    model, so nothing marks it as user input. Pin it by name; \`file\` keeps the
  #    pin from matching an unrelated variable of the same name elsewhere.
  sources:
    - identifier: pickedName
      file: src/upload/pickFile.ts
      label: "native file picker → filename"

  notes: >
    EXPLOITABLE when a user-controlled filename reaches the field name. The three
    refinements are what let the data-flow pass see it; without them this stays
    reachable-but-unconfirmed.`;

export function SpecFieldsHelp(): JSX.Element {
  const [open, setOpen] = useState(false);
  // Collapsed by default: most specs need none of these, and an unfolded 40-line
  // example between the tables would bury the fields somebody came here to read.
  const [taintOpen, setTaintOpen] = useState(false);
  return (
    <div className="card spec-help">
      <div className="row spread">
        <div>
          <p className="eyebrow" style={{ margin: 0 }}>Reference</p>
          <h3 style={{ margin: '2px 0 0' }}>How to write a spec</h3>
        </div>
        <button className="ghost" onClick={() => setOpen((v) => !v)}>
          {open ? 'Hide' : 'Show'} field reference
        </button>
      </div>

      <p className="muted small" style={{ marginBottom: open ? 12 : 0 }}>
        A spec answers one question: <strong>which API of this package is the vulnerable one?</strong>{' '}
        Everything else — the verdict, the data flow, the confirmed cut — is computed from that. A spec
        file is YAML or JSON containing a <em>list</em> of entries; one entry per advisory.
      </p>

      {open && (
        <>
          <h4 style={{ margin: '18px 0 6px' }}>Fields</h4>
          <table className="spec-help-table">
            <thead>
              <tr>
                <th>Field</th>
                <th>Type</th>
                <th>What it does</th>
                <th>Accepted values</th>
              </tr>
            </thead>
            <tbody>
              {FIELDS.map((f) => (
                <tr key={f.name}>
                  <td>
                    <span className="mono">{f.name}</span>
                    <br />
                    <span className={f.required ? 'req' : 'muted small'}>
                      {f.required ? 'required' : 'optional'}
                    </span>
                  </td>
                  <td className="mono small">{f.type}</td>
                  <td className="small">{f.what}</td>
                  <td className="small muted">{f.values}</td>
                </tr>
              ))}
            </tbody>
          </table>

          <h4 style={{ margin: '22px 0 6px' }}>
            <span className="mono">apiPattern</span> — the access-path DSL
          </h4>
          <p className="muted small" style={{ marginTop: 0 }}>
            <span className="mono">&lt;pkg&gt;</span> is the package as IMPORTED (a glob over the import
            access path), not a file path. Give a list when the API can be reached through more than one
            shape — extra patterns only add match sites.
          </p>
          <table className="spec-help-table">
            <thead>
              <tr>
                <th>Pattern</th>
                <th>Matches</th>
                <th>Note</th>
              </tr>
            </thead>
            <tbody>
              {PATTERNS.map((p) => (
                <tr key={p.pattern}>
                  <td className="mono small">{p.pattern}</td>
                  <td className="small">{p.matches}</td>
                  <td className="small muted">{p.note}</td>
                </tr>
              ))}
            </tbody>
          </table>

          <h4 style={{ margin: '22px 0 6px' }}>Optional taint refinements</h4>
          <p className="muted small" style={{ marginTop: 0 }}>
            Only consulted when the data-flow pass runs. Each one only ADDS a source or a sink, so it can
            widen what gets confirmed but never hide a flow.
          </p>
          <table className="spec-help-table">
            <thead>
              <tr>
                <th>Field</th>
                <th>Sub-fields</th>
                <th>When to use it</th>
              </tr>
            </thead>
            <tbody>
              {TAINT_FIELDS.map((t) => (
                <tr key={t.name}>
                  <td className="mono small">{t.name}</td>
                  <td className="mono small muted">{t.sub}</td>
                  <td className="small">{t.what}</td>
                </tr>
              ))}
            </tbody>
          </table>

          <div className="row spread" style={{ margin: '18px 0 6px', alignItems: 'baseline' }}>
            <h4 style={{ margin: 0 }}>Example — with taint refinements</h4>
            <button className="btn-sm secondary" onClick={() => setTaintOpen((v) => !v)} aria-expanded={taintOpen}>
              {taintOpen ? 'Hide' : 'Show'} example
            </button>
          </div>
          <p className="muted small" style={{ marginTop: 0 }}>
            When the vulnerable call is real but the data flow into it cannot be traced — an app-local
            wrapper, a hook that returns the callable, an input the taxonomy does not model. Each
            refinement below states WHY it is there; one without a reason is a guess.
          </p>
          {taintOpen && <pre className="spec-help-code">{TAINT_EXAMPLE}</pre>}

          <h4 style={{ margin: '22px 0 6px' }}>Complete example</h4>
          <pre className="spec-help-code">{EXAMPLE}</pre>

          <h4 style={{ margin: '22px 0 6px' }}>What separates a good spec from a weak one</h4>
          <ul className="small spec-help-list">
            <li>
              <strong>Prefer a <span className="mono">call</span> pattern.</strong> A presence pattern
              (<span className="mono">import</span>/<span className="mono">read</span>) classifies
              reachability but has no argument to trace, so it can never be confirmed exploitable — it is
              marked informational.
            </li>
            <li>
              <strong>Ground it in the advisory and in the installed code.</strong> Read the fix commit or
              the affected function, then check the package in <span className="mono">node_modules</span>{' '}
              to confirm the API is really shaped that way in the version you have.
            </li>
            <li>
              <strong>Say what makes a match NOT exploitable.</strong> Many advisories need a condition
              (a computed option, an extension enabled, a specific argument). Writing that in{' '}
              <span className="mono">description</span> turns a match into something an analyst can
              triage instead of assume.
            </li>
            <li>
              <strong>Exclude the neighbours.</strong> If a sibling method is safe, leave it out and say
              so — a pattern that matches more than the vulnerability produces findings you cannot defend.
            </li>
            <li>
              <strong>Copy the version range from the advisory.</strong> A range that does not match the
              installed version silently disables the spec: no error, no finding.
            </li>
          </ul>
        </>
      )}
    </div>
  );
}
