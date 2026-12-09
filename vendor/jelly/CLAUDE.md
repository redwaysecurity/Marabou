# The vendored Jelly fork — `vendor/jelly/`

Loaded only when working under this directory. The cross-cutting rules stay in the root
`CLAUDE.md`: `.npmrc` `install-links=true` is load-bearing, never hand-edit
`node_modules/@cs-au-dk/jelly`, change `src/` here, `npm run build` inside the fork, re-run
`npm install` at the root.

Fork deltas Marabou depends on (full table in `SETUP.md`):

1. **Approx sandbox globals** (`approx/sandbox.ts`): `Blob`/`File`/`URL.createObjectURL`/`WebSocket`/
   `Request`/… stubbed with `theProxy`; otherwise `--approx` SIGABRTs on any app touching them.
2. **`--dataflow-json <file>`** (`output/dataflowfile.ts`, schema v2 with `basedir`+`name`): serializes
   the solved value flow so the taint pass can read it instead of solving again
   (`taint/backends/jelly-dataflow.ts` refuses anything below v2).
3. **Pattern-matcher cache scoped to the module filter** (`patternmatching/patternmatcher.ts`): the
   expression caches were keyed by pattern alone, so advisories sharing a pattern string inherited
   each other's package gate; one filter per vulnerability now.
4. **Approx scope containment** (`globalstate.ts#reachedFile`, `approx/processmanager.ts`): the scope
   filter is keyed on `entry`, so `--ignore-dependencies`/`--include-packages` also apply to modules the
   interpreter loaded. The interpreter CHILD is the memory bound; `JELLY_APPROX_MAX_OLD_SPACE_MB` caps it.
5. **Approx child death is handled**: `exit`/`error` settle the pending request and the analysis
   CONTINUES with the hints collected (sound — hints only add edges). Before, a dead child made Jelly
   exit 0 with no call graph. `ApproxDiagnostics.died` records it.
6. **`-v` file validation at load time** (`typings/vulnerabilities.ts#validateVulnerabilities`): a
   descriptor without `osv`/`npm` or a TAPIR pattern file handed to `-v` exits -1 immediately instead of
   dying in `saveMatches` after a full run. Missing `patterns`/`loc` is an aggregated WARNING.
