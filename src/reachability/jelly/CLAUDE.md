# Jelly facts (verified against v0.13) — `src/reachability/jelly/`

Loaded only when working under this directory.

- Binary `node_modules/@cs-au-dk/jelly/lib/main.js`; static analysis needs no GraalVM.
- `-j` call graph: `functions`/`calls` are `{index: "fileIdx:sl:sc:el:ec"}` over `files[]` (**relative**);
  edges `fun2fun`/`call2fun`.
- `-v <vulns.json> --matches-file <out>`: `{ vulnId: string[] }`, a FLAT list of `file:sl:sc:el:ec`
  (**absolute**, 1-indexed), enclosing-function and call-site matches mixed; every id present, `[]` when
  nothing matched. Entries need a valid `affected.ranges` or pattern matching is skipped — Marabou
  supplies `introduced: "0"` and gates versions itself.
- **The `-v` range gates the MODULE FILTER, not spec selection.** A per-package vuln file carries one
  package with identical permissive ranges, so every filter agrees. Keep it that way: real per-advisory
  ranges would move applicability from the lockfile gate to Jelly's OSV evaluation.
- `--reachable-file` gives loaded packages/modules with versions, including out-of-scope packages.
- **Three modeling switches are always ON** in `buildJellyArgs`, no Marabou flag: `--obj-spread`
  (`{...obj}` flow), `--proto` (`__proto__` as prototype operation — prototype-pollution specs need it),
  `--skip-tests` (skips `*.test.js`/`*.spec.js` FILES under `node_modules` even when passed explicitly;
  app files unaffected). Unconditional because pass 1, the `--dataflow-json` export and the in-process
  solves must be the SAME analysis; in-process counterparts in `jelly/in-process.ts` and
  `taint/analyze.ts` (`options.objSpread`/`options.proto`). `reachableUnresolvedCalls` is informational,
  not part of the ambiguity gate.
