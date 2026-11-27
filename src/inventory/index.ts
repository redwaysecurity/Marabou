import path from 'node:path';
import type { InventoryReport, Vulnerability, VulnerableDependency } from '../core/index.js';
import { loggedProgress, noopProgress, type ProgressReporter } from '../util/progress.js';
import { logger } from '../util/logger.js';
import { ACTOR, HOW } from '../util/scan-log.js';
import { parseLockfile } from './lockfile/index.js';
import { OsvClient, coordKey, type PackageCoordinate } from './osv/client.js';
import {
  computeSpecCoverage,
  type SpecCoverageOptions,
  type SpecRef,
} from './spec-coverage.js';

export * from './lockfile/index.js';
export * from './osv/client.js';
export * from './osv/cache.js';
export { generateSpecScaffold, versionRangeFromVuln, type GenSpecsOptions } from './gen-specs.js';
export { inventoryToCsv } from './csv.js';
export {
  computeSpecCoverage,
  type SpecCoverageOptions,
  type SpecRef,
} from './spec-coverage.js';

export interface InventoryOptions {
  /** Path to the target project (must contain a lockfile). */
  projectPath: string;
  /** Skip OSV cross-referencing (offline dependency listing only). */
  skipOsv?: boolean;
  /** Injected OSV client (for tests); defaults to a real network client. */
  osvClient?: OsvClient;
  /** Optional progress reporter (CLI supplies an animated one). */
  onProgress?: ProgressReporter;
  /**
   * Spec library to check the OSV hits against. When given, the report carries a
   * `specCoverage` telling you which advisories NO spec can answer — the ones
   * that would otherwise be absent from every reachability report, which reads
   * identically to "not a problem". Omit to skip the check entirely.
   */
  specs?: SpecRef[];
  /** Scope filter for that check (see `SpecCoverageOptions`). */
  specCoverageOptions?: SpecCoverageOptions;
}

/**
 * Stage 1 orchestration: parse the lockfile, cross-reference every
 * {name, version} against OSV, and assemble an InventoryReport.
 *
 * Transitive dependencies are included on purpose — they are the bulk of the
 * tree and where most CVEs hide.
 */
export async function runInventory(options: InventoryOptions): Promise<InventoryReport> {
  const progress = loggedProgress(options.onProgress ?? noopProgress, {
    actor: ACTOR.inventory,
    how: HOW.inProcess,
  });
  const projectPath = path.resolve(options.projectPath);

  progress.phase('Parsing lockfile');
  const { type, dependencies, unresolved } = await parseLockfile(projectPath);
  if (unresolved.length > 0) {
    // ONE aggregated warning, not one line per descriptor: a badly stale lockfile
    // produces dozens, and a wall of individually-quiet lines is how this stayed
    // invisible at debug level in the first place. The consequence is stated
    // because the count alone does not convey it.
    const shown = unresolved.slice(0, 5).map((u) => `${u.name}@${u.range}`);
    logger.warn(
      `${unresolved.length} declared dependenc${unresolved.length === 1 ? 'y' : 'ies'} could not be ` +
        `resolved in the ${type} lockfile and ${unresolved.length === 1 ? 'is' : 'are'} ABSENT from ` +
        `this inventory: ${shown.join(', ')}${unresolved.length > shown.length ? `, +${unresolved.length - shown.length} more` : ''}. ` +
        `A vulnerability in ${unresolved.length === 1 ? 'it' : 'one of them'} — or in a subtree only ` +
        'reachable through it — will not be reported, and that absence looks exactly like a clean ' +
        'result. The usual cause is a lockfile out of step with package.json (a version bumped ' +
        'without an install).',
    );
  }

  const coords: PackageCoordinate[] = dependencies.map((d) => ({
    name: d.name,
    version: d.version,
  }));

  let resolved = new Map<string, Vulnerability[]>();
  if (!options.skipOsv) {
    progress.phase(`Querying OSV.dev for ${coords.length} dependencies`);
    const client = options.osvClient ?? new OsvClient();
    resolved = await client.findVulnerabilities(coords, (cur, tot) => progress.progress(cur, tot));
  }

  const annotated: VulnerableDependency[] = dependencies.map((dep) => ({
    ...dep,
    vulnerabilities: resolved.get(coordKey(dep)) ?? [],
  }));

  const vulnerableCount = annotated.filter((d) => d.vulnerabilities.length > 0).length;

  const report: InventoryReport = {
    project: projectPath,
    generatedAt: new Date().toISOString(),
    lockfileType: type,
    dependencyCount: annotated.length,
    vulnerableCount,
    dependencies: annotated,
    ...(unresolved.length > 0 ? { unresolvedDescriptors: unresolved } : {}),
  };
  if (options.specs) {
    progress.phase('Checking spec coverage');
    report.specCoverage = computeSpecCoverage(report, options.specs, options.specCoverageOptions);
  }
  progress.finish({ dependencies: report.dependencies.length });
  return report;
}
