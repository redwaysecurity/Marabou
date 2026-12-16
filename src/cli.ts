#!/usr/bin/env node
import { promises as fs } from 'node:fs';
import os from 'node:os';
import { Command, InvalidArgumentError } from 'commander';
import { MarabouError } from './core/index.js';
import { runInventory, generateSpecScaffold } from './inventory/index.js';
import { formatInventorySummary } from './inventory/report.js';
import {
  runReachability,
  DEFAULT_APPROX_TIMEOUT_SEC,
  DEFAULT_APPROX_MODULE_TIMEOUT_SEC,
  DEFAULT_MAX_INDIRECTIONS,
  effectiveMaxIndirections,
  DEFAULT_MAX_SCOPE_PACKAGES,
  effectiveMaxScopePackages,
} from './reachability/index.js';
import { loadSpecsFromPath } from './reachability/spec/loader.js';
import { runPerPackageReachability } from './reachability/per-package/orchestrator.js';
import { confirmedView } from './reachability/confirmed.js';
import { formatReachabilitySummary } from './reachability/report.js';
import { attachExposure } from './reachability/analysis/next-exposure.js';
import { analyzeScriptContexts, attachScriptContexts, type ScriptExposure } from './reachability/scripts/contexts.js';
import { applyPhaseB, DEFAULT_SCRIPT_APPROX_TIMEOUT_SEC, runScriptPhaseB } from './reachability/scripts/phase-b.js';
import { forkRunner } from './reachability/per-package/fork-runner.js';
import { logger, setVerbose } from './util/logger.js';
import { closeScanLog, installScanLog, openScanLog, scanLog } from './util/scan-log.js';
import { createProgress } from './util/progress.js';
import { banner, examplesHelp } from './util/banner.js';
import { warnIfCapNotApplied } from './util/heap.js';
import { applyResourcePolicy } from './util/resource-policy.js';
import { resolveConcurrency } from './util/concurrency.js';
import { taintBackendScopeConflict } from './reachability/taint/types.js';

const program = new Command();

/**
 * Route report output.
 *  - `--output <file>`: write the JSON report to the file; print the summary.
 *  - `--summary` (no output file): print ONLY the human summary (no JSON dump).
 *  - neither: print the JSON report to stdout.
 * The summary goes to stdout (redirectable; colored only on a TTY); logs stay
 * on stderr.
 */
async function emitReport(
  json: string,
  summary: () => string,
  opts: { output?: string; summary?: boolean },
): Promise<void> {
  if (opts.output) {
    await fs.writeFile(opts.output, json, 'utf8');
    logger.info(`Report written to ${opts.output}`);
    process.stdout.write(`${summary()}\n`);
  } else if (opts.summary) {
    process.stdout.write(`${summary()}\n`);
  } else {
    process.stdout.write(`${json}\n`);
  }
}

program
  .name('marabou')
  .description(
    'Reachability-based SCA for React Native (Hermes) apps. ' +
      'Stage 1: inventory (lockfile + OSV). Stage 2: reachability (call graph via Jelly).',
  )
  .version('1.2.1')
  .option('-v, --verbose', 'verbose logging to stderr', false)
  .option('--no-progress', 'disable the progress indicator')
  .showHelpAfterError('(run `marabou --help` to see the usage options)')
  .hook('preAction', (thisCommand) => {
    setVerbose(Boolean(thisCommand.opts().verbose));
  });

// Show the banner above the help, and concrete examples below it.
program.addHelpText('beforeAll', () => `${banner()}\n`);
program.addHelpText('afterAll', () => examplesHelp());

/** Build a progress controller from the global flags. */
function makeProgress(): ReturnType<typeof createProgress> {
  const opts = program.opts<{ verbose?: boolean; progress?: boolean }>();
  return createProgress({ disabled: opts.progress === false, verbose: Boolean(opts.verbose) });
}

program
  .command('inventory')
  .description('Parse the lockfile and cross-reference dependencies against OSV.dev')
  .argument('<project-path>', 'path to the target project (must contain a lockfile)')
  .option('-o, --output <file>', 'write the JSON report to a file instead of stdout')
  .option('--no-osv', 'skip OSV cross-referencing (offline dependency listing only)')
  .option('--summary', 'print a human-readable colored summary instead of the JSON report', false)
  .option(
    '--specs <path>',
    'spec file or directory to check the OSV hits against — reports every advisory NO spec can answer',
  )
  .option('--prod-only', 'spec-gap check: ignore dev-only dependencies', false)
  .option('--direct-only', 'spec-gap check: ignore transitive dependencies', false)
  .option('--fail-on-spec-gap', 'exit 4 when an OSV advisory has no usable spec (CI gate)', false)
  .option('--log <file>', 'write a detailed debug log of the scan to <file> (NDJSON)')
  .action(
    async (
      projectPath: string,
      opts: {
        output?: string;
        osv: boolean;
        summary: boolean;
        specs?: string;
        prodOnly?: boolean;
        directOnly?: boolean;
        failOnSpecGap?: boolean;
        log?: string;
      },
    ) => {
      if (opts.log) {
        installScanLog(openScanLog(opts.log, { subcommand: 'inventory', project: projectPath }));
      }
      logger.debug(`Running inventory on ${projectPath} (osv=${opts.osv})`);
      const progress = makeProgress();
      progress.start();
      try {
        // The spec library is loaded HERE, not inside the stage: `inventory/` must
        // never import `reachability/`, so it takes the specs as plain data.
        const specs = opts.specs ? await loadSpecsFromPath(opts.specs) : undefined;
        const report = await runInventory({
          projectPath,
          skipOsv: !opts.osv,
          onProgress: progress,
          ...(specs ? { specs } : {}),
          ...(specs
            ? {
                specCoverageOptions: {
                  ...(opts.prodOnly ? { prodOnly: true } : {}),
                  ...(opts.directOnly ? { directOnly: true } : {}),
                },
              }
            : {}),
        });
        progress.stop();
        await emitReport(JSON.stringify(report, null, 2), () => formatInventorySummary(report), opts);
        // Opt-in gate: a spec gap is a hole in COVERAGE, not a vulnerability, so it
        // must not start failing existing pipelines by default.
        if (opts.failOnSpecGap && (report.specCoverage?.gaps.length ?? 0) > 0) process.exitCode = 4;
      } catch (err) {
        progress.abort();
        throw err;
      }
    },
  );

program
  .command('gen-specs')
  .description('Generate a vulnerable-function spec scaffold (YAML) from the lockfile + OSV.dev')
  .argument('<project-path>', 'path to the target project (must contain a lockfile)')
  .option('-o, --output <file>', 'write the YAML scaffold to a file instead of stdout')
  .option('--direct-only', 'only include direct dependencies', false)
  .option('--prod-only', 'exclude dev-only dependencies', false)
  .action(
    async (
      projectPath: string,
      opts: { output?: string; directOnly?: boolean; prodOnly?: boolean },
    ) => {
      const progress = makeProgress();
      progress.start();
      try {
        const report = await runInventory({ projectPath, onProgress: progress });
        progress.stop();
        const yaml = generateSpecScaffold(report, {
          directOnly: opts.directOnly,
          prodOnly: opts.prodOnly,
        });
        if (opts.output) {
          await fs.writeFile(opts.output, yaml, 'utf8');
          logger.info(
            `Spec scaffold written to ${opts.output} (${report.vulnerableCount} vulnerable ` +
              `dependencies) — refine each apiPattern before use.`,
          );
        } else {
          process.stdout.write(yaml);
        }
      } catch (err) {
        progress.abort();
        throw err;
      }
    },
  );

program
  .command('reachability')
  .description(
    'Determine whether vulnerable library functions are reachable from the app. ' +
      'Analyzes each vulnerable package in its own bounded, forked pass (per-package, ' +
      'the default — matches the web and bounds memory; requires node_modules). ' +
      '--analyze-packages runs a single whole-app pass instead.',
  )
  .argument('<project-path>', 'path to the target project (must contain a lockfile)')
  .requiredOption('--specs <path>', 'vulnerable-function spec FILE or DIRECTORY (YAML/JSON). A directory loads every spec in it.')
  .option(
    '--package-specs <name...>',
    'SPEC SELECTION: run only the spec(s) whose package matches these name(s). ' +
      'Point --specs at a spec directory/library and pick the package(s) by name. ' +
      '(Not to be confused with --analyze-packages, which sets Jelly analysis scope.)',
  )
  .option(
    '--platform <platform>',
    'app platform: "react-native" or "web" (default: auto-detect from dependencies)',
  )
  .option(
    '--entry <file...>',
    'entry point file(s) (default: auto-detect — RN AppRegistry.registerComponent / web createRoot)',
  )
  .option('--jelly-bin <path>', 'path to the Jelly binary (default: JELLY_BIN or node_modules/PATH)')
  .option('--timeout <seconds>', 'Jelly analysis timeout in seconds', (v) => parseInt(v, 10))
  .option(
    '--analyze-packages <pkg...>',
    'ANALYSIS SCOPE (not spec selection): make Jelly descend into these ' +
      'dependencies. Does NOT filter which specs run — use --package-specs to pick specs by name.',
  )
  .option(
    '--app-packages <pkg...>',
    'APP CODE: treat these packages as part of the application (a micro-frontend ' +
      'shipping its UI as private packages). The app closure descends into them, so ' +
      'their code is analyzed and their user-input sources/sinks are visible to --taint. ' +
      'Accepts an exact name (@acme/ui) or a scope wildcard (@acme/*).',
  )
  .option(
    '--scripts <mode>',
    'npm-script contexts: "contexts" (default) reports what each script loads; "analyze" also runs a Jelly pass ' +
      'rooted at each script that loads a vulnerable package (reachable / data flow from argv, env, file reads, stdin).',
    (v: string) => {
      if (v !== 'contexts' && v !== 'analyze') throw new InvalidArgumentError('expected "contexts" or "analyze"');
      return v;
    },
    'contexts',
  )
  .option('--script-approx-timeout <seconds>', 'approx budget per script pass under --scripts analyze (default 30)', (v: string) => {
    const n = Number(v);
    if (!Number.isInteger(n) || n < 5) throw new InvalidArgumentError('expected an integer >= 5');
    return n;
  })
  .option('--fail-on-script-exposure', 'exit 5 when script input reaches a vulnerable call in an npm script (needs --scripts analyze)')
  .option(
    '--deployment <kind>',
    'how the app is deployed: self-hosted (default, the conservative reading) or managed. ' +
      'Only "managed" turns advisories that affect self-hosted deployments only into not-exposed; ' +
      'it is never inferred from the code.',
    (v: string) => {
      if (v !== 'self-hosted' && v !== 'managed') throw new InvalidArgumentError('expected "self-hosted" or "managed"');
      return v;
    },
    'self-hosted',
  )
  .option('--host-os <os>', 'the production host OS (windows | linux | macos), for advisories that depend on it', (v: string) => {
    if (v !== 'windows' && v !== 'linux' && v !== 'macos') throw new InvalidArgumentError('expected windows, linux or macos');
    return v;
  })
  .option(
    '--runtime-scripts <name...>',
    'package.json scripts that run IN PRODUCTION (a custom server): their entry files are ' +
      'analysed as app-runtime entries. Every other script is reported separately as an ' +
      'npm-script context on each finding and never changes the app-runtime verdict.',
  )
  .option(
    '--served-dir <path...>',
    'directories a backend serves BEYOND the build output (a Go/Java/PHP server that also serves ' +
      'public/vendor): their files are followed like copied files, and a package they import or name ' +
      'by a node_modules path counts as loaded. Project-relative. Repeatable.',
  )
  .option(
    '--no-closure-alignment',
    'do NOT hand the call graph and the taint pass the files the load closure found loaded (aliased ' +
      'imports, extra exports/imports conditions, the source of an unbuilt workspace member, pattern ' +
      'import() targets, scripts started by URL, copied and served files). On by default; turning it ' +
      'off only removes files, edges and roots — the behaviour before 2026-12-14.',
  )
  .option(
    '--max-indirections <n>',
    `bound Jelly's points-to fixpoint (fewer = less memory, marks the run reduced). ` +
      `Default ${DEFAULT_MAX_INDIRECTIONS}, the same bound the web applies; 0 = unbounded.`,
    (v) => parseInt(v, 10),
    DEFAULT_MAX_INDIRECTIONS,
  )
  .option(
    '--max-scope-packages <n>',
    `cap on each package's analysis scope (its prod path plus the packages that depend on it, ` +
      `in packages). A hoisted utility's dependents can be a whole library family, and one such package ` +
      `can take more heap than the run has. Default ${DEFAULT_MAX_SCOPE_PACKAGES}, the same cap the web ` +
      `applies; 0 = no cap. A capped package is a REDUCED analysis ("no path" reads unknown, never not-reachable).`,
    (v) => parseInt(v, 10),
    DEFAULT_MAX_SCOPE_PACKAGES,
  )
  .option(
    '--concurrency <n>',
    'per-package mode: max concurrent package analyses (default: MARABOU_CONCURRENCY, else ' +
      'auto from cores & free RAM). Higher is faster but the RAM of concurrent Jelly processes adds up.',
    (v) => parseInt(v, 10),
  )
  .option(
    '--no-approx',
    'disable Jelly approximate interpretation. Approx runs by default (matching ' +
      'the web deep-analyze): it resolves the dynamic requires/dispatch that RN ' +
      'apps rely on, so more call sites become `reachable` — over-approximation-' +
      'safe (adds call-graph edges, never hides a path).',
  )
  .option(
    '--approx-timeout <seconds>',
    'wall-clock budget for the --approx pass. Approx force-executes library code ' +
      'and can run for a long time on a large app; past this it falls back to a ' +
      `fast, sound no-approx run. Default ${DEFAULT_APPROX_TIMEOUT_SEC}s.`,
    (v) => parseInt(v, 10),
    DEFAULT_APPROX_TIMEOUT_SEC,
  )
  .option(
    '--approx-module-timeout <seconds>',
    'per-MODULE watchdog inside the --approx pass: abandon the interpretation of a ' +
      'single file after this long and move on. The unit is a FILE, not a package. ' +
      'The phase budget above cannot cover this — it is only checked between files, ' +
      'so a module that spins forever is never reached by it. 0 disables the ' +
      `watchdog (a wedged file then hangs the pass until --approx-timeout). Default ${DEFAULT_APPROX_MODULE_TIMEOUT_SEC}s.`,
    (v) => {
      const n = parseInt(v, 10);
      // 0 is MEANINGFUL (disable), so the guard is `< 0`, never truthiness.
      if (!Number.isInteger(n) || n < 0)
        throw new InvalidArgumentError('expected a non-negative integer (0 disables the watchdog)');
      return n;
    },
  )
  .option(
    '--no-taint',
    'disable the user-input data-flow (taint) pass. Taint runs by default and is ' +
      'required to confirm exploitability; with it off, nothing is confirmed.',
  )
  .option(
    '--no-storage-sources',
    'do NOT treat localStorage / sessionStorage reads (getItem) as a taint source. They count by default (matching ' +
      'the web UI) as a "stored, lower trust" tier, consulted only for a sink no direct source reaches: such a ' +
      'finding is REVIEW level — reported, labelled, never confirmed, never an exit 3.',
  )
  .option(
    '--navigation-sinks',
    'also report user input reaching a NAVIGATION sink (location.href =, location.assign/replace, window.open) ' +
      'as MARABOU-DOM-NAVIGATION. Off by default: navigating to user input is often intended, and a reaching ' +
      'finding counts as confirmed.',
  )
  .option(
    '--no-network-sources',
    'do NOT treat network responses (fetch().json(), axios .data) as user-input ' +
      'sources for taint. They count by default (matching the web UI): the CVEs ' +
      'that consume downloaded data (parsers, tar, form-data) are exactly this ' +
      'shape. Disabling narrows the confirmed cut to locally-originated input.',
  )
  .option(
    '--taint-backend <name>',
    'value-flow engine for the taint pass: "inhouse" (Babel def-use, ~53x faster) ' +
      'or "jelly" (in-process Andersen). The engine FOLLOWS THE SCOPE rather than ' +
      'being a free choice: "inhouse" analyzes only your app source by construction, ' +
      'so it serves --taint-scope app-only and nothing else. Under the default scope ' +
      '(auto) this flag is therefore never consulted — the graph comes from the value ' +
      'flow the default placement exported (see --taint-strategy), and Jelly\'s solver ' +
      'runs only when no artifact was produced (a failed export, or a scope that ' +
      'cannot use one). ' +
      'Asking for "inhouse" under a deeper scope is a hard ERROR, never a silent ' +
      'override — pair it with --taint-scope app-only. Also via MARABOU_TAINT_BACKEND. ' +
      'The call graph is always Jelly.',
  )
  .option(
    '--taint-scope <scope>',
    'how far the taint value-flow descends: "auto" (DEFAULT) descends into ' +
      'dependency code — the only depth that can confirm user input flowing THROUGH ' +
      'a dependency into a vulnerable call INSIDE it; its package list is DERIVED ' +
      'from the run (the vulnerable packages and the packages holding the matched call ' +
      'sites; a single whole-app pass with --analyze-packages also adds their prod ' +
      'dependency paths), so there is nothing to configure. ' +
      '"app-only" opts DOWN to your own source: much cheaper and the only scope the ' +
      'fast in-house backend can serve, but blind to dependency-internal sinks. ' +
      '"full" descends into every dependency (unbounded cost). "include-packages" is ' +
      'a deprecated alias for "auto". Deep scopes force the Jelly backend and need ' +
      'node_modules.',
  )
  .option(
    '--taint-strategy <how>',
    'WHERE the deep taint pass runs: "per-package" (DEFAULT — one bounded pass ' +
      'inside each package\'s own fork, the SAME arrangement the web uses, so the two ' +
      'surfaces agree by construction; heap reclaimed on exit, a failure cannot poison ' +
      'the run; implies a deep --taint-scope) or "shared" (EXPERIMENTAL — one pass ' +
      'after all packages over the UNION of their scopes; faster and lower-peak, but ' +
      'with two known gaps measured on the corpus: a source the union artifact fails ' +
      'to anchor reads `unknown` instead of `no-path`, and dependency-internal sinks ' +
      'can be missing from its sink list). Verdicts are identical either way.',
  )
  .option(
    '--all',
    'show every finding. By default only CONFIRMED-exploitable findings ' +
      '(reachable or used-in-app, and user input reaches the sink) are reported; the rest are hidden.',
    false,
  )
  .option('--context <n>', 'lines of source context shown around each call site (each side)', (v) => parseInt(v, 10))
  .option('-o, --output <file>', 'write the JSON report to a file instead of stdout')
  .option(
    '--log <file>',
    'write a detailed debug log of the scan to <file> (NDJSON): every step with who ran ' +
      'it and how, the exact Jelly command lines, and all of Jelly\'s output, errors and ' +
      'warnings. Appended as the scan runs, so it survives a crash or a kill.',
  )
  .option('--summary', 'print a human-readable colored summary instead of the JSON report', false)
  .action(
    async (
      projectPath: string,
      opts: {
        specs: string;
        packageSpecs?: string[];
        platform?: string;
        entry?: string[];
        jellyBin?: string;
        timeout?: number;
        analyzePackages?: string[];
        appPackages?: string[];
        runtimeScripts?: string[];
        servedDir?: string[];
        closureAlignment?: boolean;
        navigationSinks?: boolean;
        storageSources?: boolean;
        scripts?: 'contexts' | 'analyze';
        scriptApproxTimeout?: number;
        failOnScriptExposure?: boolean;
        deployment?: 'self-hosted' | 'managed';
        hostOs?: 'windows' | 'linux' | 'macos';
        maxIndirections?: number;
        maxScopePackages?: number;
        concurrency?: number;
        approx: boolean;
        approxTimeout: number;
        approxModuleTimeout?: number;
        taint: boolean;
        networkSources: boolean;
        taintBackend?: string;
        taintScope?: string;
        taintStrategy?: string;
        all: boolean;
        context?: number;
        output?: string;
        log?: string;
        summary: boolean;
      },
    ) => {
      // Open the debug log FIRST, so even a flag-validation failure below is on
      // the record. `logger` mirrors into it, so every warning the run emits is
      // captured without instrumenting a single call site.
      if (opts.log) {
        installScanLog(
          openScanLog(opts.log, { subcommand: 'reachability', project: projectPath }),
        );
      }
      // A configured heap cap reaches forked workers via execArgv, but the shared
      // taint pass runs HERE (deferTaint) and this process's cap is already fixed.
      warnIfCapNotApplied();

      // Accept `rn` as a shorthand for `react-native` (the `<rn|web>` metavar).
      const platformRaw = opts.platform === 'rn' ? 'react-native' : opts.platform;
      if (platformRaw && platformRaw !== 'react-native' && platformRaw !== 'web') {
        throw new Error(`--platform must be "rn"/"react-native" or "web" (got "${opts.platform}").`);
      }
      const platform = platformRaw as 'react-native' | 'web' | undefined;

      // Taint value-flow backend. Setting the env var (not threading an option)
      // propagates to the per-package forks for free (they inherit process.env).
      if (opts.taintBackend) {
        if (opts.taintBackend !== 'jelly' && opts.taintBackend !== 'inhouse') {
          throw new Error(`--taint-backend must be "inhouse" or "jelly" (got "${opts.taintBackend}").`);
        }
        process.env.MARABOU_TAINT_BACKEND = opts.taintBackend;
      }
      const TAINT_SCOPES = ['auto', 'app-only', 'include-packages', 'full'];
      if (opts.taintScope && !TAINT_SCOPES.includes(opts.taintScope)) {
        throw new Error(`--taint-scope must be one of ${TAINT_SCOPES.join(' | ')} (got "${opts.taintScope}").`);
      }
      const taintScope = opts.taintScope as 'auto' | 'app-only' | 'include-packages' | 'full' | undefined;
      // An impossible combination FAILS rather than silently resolving one way:
      // the user must never be left unsure which engine actually ran. Checked here,
      // before any analysis, so nothing is wasted on a config we cannot satisfy.
      // Read the EFFECTIVE backend: the flag was written to the env just above, so
      // this also catches a MARABOU_TAINT_BACKEND set in the environment.
      const conflict = taintBackendScopeConflict(process.env.MARABOU_TAINT_BACKEND, opts.taintScope);
      if (conflict) throw new MarabouError(conflict);
      // Warned at flag-validation time, NOT when the taint pass starts: on a real
      // app that is minutes in, and the failure this warns about (the OS OOM
      // killer) leaves no message of its own. Measured — `--taint-scope full` on a
      // 895-package web app reached 7.9 GB RSS on a 15 GB host and was SIGKILLed
      // mid-analysis, producing no report, no error, just exit 137.
      if (taintScope === 'full') {
        const totalGb = os.totalmem() / 1024 ** 3;
        logger.warn(
          `--taint-scope full descends into EVERY installed dependency. Jelly's memory ` +
            `grows super-linearly with the code it analyzes and this host has ` +
            `${totalGb.toFixed(1)} GB RAM, so on a large dependency tree the OS can kill ` +
            'the run outright — exit 137, no report, no error message. ' +
            'The default --taint-scope auto descends only into the packages holding the ' +
            'matched call sites and is the bounded alternative.',
        );
      }
      // Two placements, not three. `shared-dataflow` was never a third PLACEMENT —
      // it was `shared` plus "use the serialized value flow", and that is no longer
      // a choice: the artifact is used whenever pass 1 can produce one, and a failed
      // export degrades to a solve by itself. Kept as a deprecated alias so existing
      // scripts keep working and are told what happened.
      const TAINT_STRATEGIES = ['shared', 'per-package'];
      let requested = opts.taintStrategy;
      if (requested === 'shared-dataflow') {
        logger.warn(
          '--taint-strategy shared-dataflow is deprecated and now means "shared": the ' +
            'value-flow artifact is no longer a separate strategy, it is used whenever ' +
            'the scope allows. Behaviour is unchanged; drop the flag or pass "shared".',
        );
        requested = 'shared';
      }
      if (requested && !TAINT_STRATEGIES.includes(requested)) {
        throw new Error(
          `--taint-strategy must be one of ${TAINT_STRATEGIES.join(' | ')} (got "${opts.taintStrategy}").`,
        );
      }
      const taintStrategy = requested as 'shared' | 'per-package' | undefined;

      // Default = per-package (each vulnerable package in its own bounded, forked
      // analysis — matches the web's precision and bounds memory). `--analyze-packages`
      // is the explicit whole-app single-pass override.
      const singlePass = Boolean(opts.analyzePackages?.length);

      // A bare `*` is never honoured (`packageMatcher` skips it — "all of node_modules
      // is app code" would be whole-tree analysis in disguise). The web API rejects it
      // with a 400; here it used to vanish silently, so say so.
      if (opts.appPackages?.some((p) => p.trim() === '*')) {
        logger.warn(
          '--app-packages "*" is ignored: it would treat every dependency as app code. ' +
            'Name the packages, or use a scope wildcard such as "@acme/*".',
        );
      }

      const progress = makeProgress();
      progress.start();
      let report;
      try {
        report = singlePass
          ? await runReachability({
              projectPath,
              specsPath: opts.specs,
              packages: opts.packageSpecs,
              ...(platform ? { platform } : {}),
              entryPoints: opts.entry,
              jellyBin: opts.jellyBin,
              timeoutSec: opts.timeout,
              includePackages: opts.analyzePackages,
              appPackages: opts.appPackages,
              ...(opts.runtimeScripts?.length ? { runtimeScripts: opts.runtimeScripts } : {}),
              ...(opts.servedDir?.length ? { servedDirs: opts.servedDir } : {}),
              ...(opts.closureAlignment === false ? { alignToLoadClosure: false } : {}),
              maxIndirections: effectiveMaxIndirections(opts.maxIndirections),
              approx: opts.approx,
              approxTimeoutSec: opts.approxTimeout,
              // Absent ⇒ the option is never passed and Jelly's own default
              // governs. Spread, not `?? DEFAULT`, so "unset" and "explicitly 0"
              // stay distinguishable all the way down to buildJellyArgs.
              ...(opts.approxModuleTimeout !== undefined
                ? { approxModuleTimeoutSec: opts.approxModuleTimeout }
                : {}),
              taint: opts.taint,
              // One rule at every call site: the taint pass reads the value flow
              // pass 1 already serialized, rather than solving a second fixpoint.
              dataflowTaint: true,
              networkSources: opts.networkSources,
              ...(opts.navigationSinks ? { navigationSinks: true } : {}),
              ...(opts.storageSources !== false ? { storageSources: true } : {}),
              ...(taintScope ? { taintScope } : {}),
              contextLines: opts.context,
              onProgress: progress,
            })
          : await runPerPackageReachability({
              projectPath,
              specsPath: opts.specs,
              packages: opts.packageSpecs,
              ...(platform ? { platform } : {}),
              entryPoints: opts.entry,
              jellyBin: opts.jellyBin,
              timeoutSec: opts.timeout,
              appPackages: opts.appPackages,
              ...(opts.runtimeScripts?.length ? { runtimeScripts: opts.runtimeScripts } : {}),
              ...(opts.servedDir?.length ? { servedDirs: opts.servedDir } : {}),
              ...(opts.closureAlignment === false ? { alignToLoadClosure: false } : {}),
              maxScopePackages: effectiveMaxScopePackages(opts.maxScopePackages),
              maxIndirections: effectiveMaxIndirections(opts.maxIndirections),
              contextLines: opts.context,
              approx: opts.approx,
              approxTimeoutSec: opts.approxTimeout,
              // Absent ⇒ the option is never passed and Jelly's own default
              // governs. Spread, not `?? DEFAULT`, so "unset" and "explicitly 0"
              // stay distinguishable all the way down to buildJellyArgs.
              ...(opts.approxModuleTimeout !== undefined
                ? { approxModuleTimeoutSec: opts.approxModuleTimeout }
                : {}),
              taint: opts.taint,
              networkSources: opts.networkSources,
              ...(opts.navigationSinks ? { navigationSinks: true } : {}),
              ...(opts.storageSources !== false ? { storageSources: true } : {}),
              ...(taintScope ? { taintScope } : {}),
              ...(taintStrategy ? { taintStrategy } : {}),
              concurrency: opts.concurrency,
              onProgress: progress,
            });
        progress.stop();
      } catch (err) {
        progress.abort();
        throw err;
      }

      // Framework exposure (Next.js): is the feature each advisory needs enabled
      // in this project? Additive — attached to the full report, verdicts untouched.
      try {
        await attachExposure(report, await loadSpecsFromPath(opts.specs), projectPath, {
          deployment: opts.deployment ?? 'self-hosted',
          ...(opts.hostOs ? { hostOs: opts.hostOs } : {}),
          ...(opts.runtimeScripts?.length ? { runtimeScripts: opts.runtimeScripts } : {}),
              ...(opts.servedDir?.length ? { servedDirs: opts.servedDir } : {}),
              ...(opts.closureAlignment === false ? { alignToLoadClosure: false } : {}),
        });
      } catch (err) {
        logger.warn(`exposure checks skipped: ${(err as Error).message}`);
      }

      let scriptReaches = false;
      // npm-script contexts: every package.json script analysed with its own
      // static load closure, reported beside the app-runtime verdict and never
      // in it. Computed on the FULL report, before the confirmed cut, because the
      // findings a script exposes (dev-only, never loaded by the app) are exactly
      // the ones the cut hides.
      try {
        const allSpecs = await loadSpecsFromPath(opts.specs);
        const scripts = await analyzeScriptContexts(projectPath, allSpecs, {
          ...(opts.runtimeScripts?.length ? { runtimeScripts: opts.runtimeScripts } : {}),
              ...(opts.servedDir?.length ? { servedDirs: opts.servedDir } : {}),
              ...(opts.closureAlignment === false ? { alignToLoadClosure: false } : {}),
          installed: new Set(report.findings.map((f) => f.package)),
        });
        let exposure = attachScriptContexts(report, scripts, allSpecs);
        if (opts.scripts === 'analyze') {
          // Phase B: a Jelly pass rooted at each script that loads a vulnerable package.
          const passes = await runScriptPhaseB(scripts, allSpecs, {
            forkRunner,
            approxTimeoutSec: opts.scriptApproxTimeout ?? DEFAULT_SCRIPT_APPROX_TIMEOUT_SEC,
            approx: opts.approx,
            ...(opts.concurrency ? { concurrency: opts.concurrency } : {}),
            onPass: (p) => (p.failed ? logger.warn(`script analysis ${p.context} × ${p.package} failed: ${p.failed} — reported unknown`) : undefined),
          });
          applyPhaseB(report, passes, scripts.projectRoot);
          exposure = report.findings
            .filter((f) => f.contexts?.some((c) => c.verdict !== 'not-reachable'))
            .map((f) => ({ package: f.package, advisoryId: f.advisoryId, appVerdict: f.verdict, contexts: f.contexts! }));
          scriptReaches = report.findings.some((f) => f.contexts?.some((c) => c.verdict === 'reachable' && c.taint?.status === 'reaches'));
        }
        if (exposure.length) (report as { scriptExposure?: ScriptExposure[] }).scriptExposure = exposure;
        for (const w of scripts.warnings) logger.warn(w);
      } catch (err) {
        logger.warn(`npm-script contexts skipped: ${(err as Error).message}`);
      }

      // Default cut: only confirmed-exploitable findings (reachable + user input
      // reaches the sink). `--all` reveals every finding. The view filters the
      // findings list; the report's per-verdict `summary` stays complete.
      const view = confirmedView(report, opts.all);
      await emitReport(
        JSON.stringify(view, null, 2),
        () => formatReachabilitySummary(view),
        opts,
      );

      if (opts.log) {
        // stderr, never stdout: stdout is the report and must stay pipeable.
        logger.info(
          `Debug log written to ${opts.log} (NDJSON — one record per line; ` +
            `read it with: jq -r '"\\(.ts) [\\(.actor)] \\(.msg)"' ${opts.log}).`,
        );
      }

      // CI gate: non-zero exit when there is a confirmed-exploitable finding.
      if (report.confirmedCount > 0) process.exitCode = 3;
      // A separate, opt-in gate: script input reaches a vulnerable call in an npm
      // script. Exit 3 (app runtime) takes precedence when both hold.
      else if (opts.failOnScriptExposure && scriptReaches) process.exitCode = 5;
    },
  );

program
  .command('serve')
  .description('Start the HTTP server + web UI backend (inventory, candidates, per-package analysis)')
  .option('--port <n>', 'port to listen on (default: PORT env, else 4000)', (v) => parseInt(v, 10))
  .option('--host <host>', 'host to bind (default: HOST env, else 127.0.0.1)')
  .option('--database-url <url>', 'Postgres connection string; defaults to DATABASE_URL')
  .option(
    '--concurrency <n>',
    'max concurrent per-package analyses (default: MARABOU_CONCURRENCY, else auto-sized from cores/RAM)',
    (v) => parseInt(v, 10),
  )
  .action(
    async (opts: { port?: number; host?: string; databaseUrl?: string; concurrency?: number }) => {
      // Specs live in the database (global library + per-project), so there is no
      // specs-directory option: the former --specs-dir / MARABOU_SPECS_DIR was
      // accepted and threaded into startServer, but nothing ever read it.
      const databaseUrl = opts.databaseUrl ?? process.env.DATABASE_URL;
      // Env fallbacks (flag > env > default), matching --database-url.
      const port = opts.port ?? (process.env.PORT ? parseInt(process.env.PORT, 10) : 4000);
      const host = opts.host ?? process.env.HOST ?? '127.0.0.1';
      if (!databaseUrl) {
        throw new MarabouError(
          'A database URL is required.',
          'Pass --database-url or set DATABASE_URL (see docker-compose.yml — run `npm run db:up`).',
        );
      }
      // Imported lazily so `inventory`/`reachability`/`gen-specs` don't pull in
      // Fastify (keeps the common CLI paths light).
      // flag > MARABOU_CONCURRENCY > auto — the SAME rule `src/server/main.ts`
      // uses. This subcommand used to carry a hard-coded default of 1, so the very
      // same server ran sequentially when started through the CLI and auto-sized
      // when started through `npm run serve`.
      const concurrency = resolveConcurrency(opts.concurrency);
      const { startServer } = await import('./server/index.js');
      await startServer({
        databaseUrl,
        port,
        host,
        concurrency,
      });
      logger.info(`Analysis concurrency: ${concurrency}.`);
      logger.info(`Marabou server listening on http://${host}:${port}`);
    },
  );

async function main(): Promise<void> {
  // Honor MARABOU_MAX_OLD_SPACE_MB / JELLY_APPROX_MAX_OLD_SPACE_MB (environment,
  // else the project's .env) BEFORE any work. ONE policy, shared with the server
  // (`applyResourcePolicy`), so the two surfaces cannot drift apart.
  //
  // The MODE is what differs, and it follows from where the analysis actually runs.
  // `reachability` runs the shared taint pass in THIS process, and a process cannot
  // raise its own heap cap after start — hence `orchestrator`, which re-execs.
  // `serve` only FORKS analyses (its own heap never holds one), so it takes the
  // server's `supervisor` policy: adopt the cap for the workers, no re-exec — a
  // listening process should not be doubled to set a flag it will never use.
  // The subcommand is the first NON-option argument: the global flags (`-v`,
  // `--no-progress`) take no value, so `marabou -v serve` must still be `serve` —
  // reading argv[2] made it an orchestrator and re-exec'd a whole server.
  const subcommand = process.argv.slice(2).find((a) => !a.startsWith('-'));
  applyResourcePolicy(subcommand === 'serve' ? 'supervisor' : 'orchestrator');

  // No subcommand: greet with the banner and the full usage options.
  if (process.argv.length <= 2) {
    program.outputHelp();
    return;
  }
  try {
    await program.parseAsync(process.argv);
  } catch (err) {
    if (err instanceof MarabouError) {
      logger.error(err.message);
      if (err.hint) logger.info(`hint: ${err.hint}`);
      process.exitCode = 1;
      return;
    }
    logger.error((err as Error).stack ?? String(err));
    process.exitCode = 1;
  } finally {
    // Ends any step still open and closes the file. A step left open in a
    // finished log therefore means exactly one thing — the process was killed
    // before it got here — so nothing ever synthesizes a missing end.
    if (scanLog.enabled()) closeScanLog();
  }
}

void main();
