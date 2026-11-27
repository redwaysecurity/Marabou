import type { FastifyInstance } from 'fastify';
import { computeSpecCoverage } from '../../inventory/index.js';
import { collectInstalledVersions } from '../../reachability/index.js';
import { builtinCandidates, deriveCandidates } from '../candidates.js';
import type { ServerContext } from '../index.js';
import { sendError } from './util.js';

/**
 * GET /api/projects/:id/overview — READ-ONLY project state for the project page.
 * Reads the latest persisted scan (no OSV call, no re-analysis) and derives the
 * per-package candidate list from it. Returns `scan: null` when the project has
 * never been scanned, so the UI can offer a "Scan dependencies" action instead
 * of silently re-running anything.
 */
export function registerCandidatesRoutes(app: FastifyInstance, ctx: ServerContext): void {
  app.get<{ Params: { id: string }; Querystring: { scanId?: string } }>(
    '/api/projects/:id/overview',
    async (req, reply) => {
      const project = await ctx.repo.getProject(req.params.id);
      if (!project) return reply.code(404).send({ error: `Unknown project: ${req.params.id}` });
      try {
        // A specific scan (historical "as of" view) or the latest one by default.
        const scanId = req.query.scanId;
        const scanRow = scanId
          ? await ctx.repo.getScan(scanId)
          : await ctx.repo.getLatestScanMeta(req.params.id).then((meta) =>
              meta ? { meta, inventory: undefined } : undefined,
            );
        if (scanId && !scanRow) {
          return reply.code(404).send({ error: `Unknown scan: ${scanId}` });
        }
        if (!scanRow) {
          return { scan: null, candidates: [], analyzedPackages: [], specCoverage: null, unresolvedDescriptors: [] };
        }
        const inventory = scanRow.inventory ?? (await ctx.repo.getLatestScan(req.params.id));
        if (!inventory) {
          return { scan: null, candidates: [], analyzedPackages: [], specCoverage: null, unresolvedDescriptors: [] };
        }
        const meta = scanRow.meta;
        const [installedVersions, specs, vulns] = await Promise.all([
          collectInstalledVersions(project.rootPath),
          ctx.repo.getEffectiveSpecs(req.params.id),
          ctx.repo.listVulnerabilities(req.params.id, scanId ? { scanId } : undefined),
        ]);
        const analyzedPackages = [...new Set(vulns.map((v) => v.package))];
        // Per-package counts for the candidate table: confirmed-exploitable
        // (reachable + taint reaches), reachable, and undetermined (unknown).
        const confirmedByPackage = new Map<string, number>();
        const reachableByPackage = new Map<string, number>();
        const unknownByPackage = new Map<string, number>();
        for (const v of vulns) {
          if (v.confirmed) confirmedByPackage.set(v.package, (confirmedByPackage.get(v.package) ?? 0) + 1);
          if (v.verdict === 'reachable' || v.verdict === 'used-in-app') {
            reachableByPackage.set(v.package, (reachableByPackage.get(v.package) ?? 0) + 1);
          }
          if (v.verdict === 'unknown') unknownByPackage.set(v.package, (unknownByPackage.get(v.package) ?? 0) + 1);
        }
        return {
          scan: {
            id: meta.id,
            createdAt: meta.createdAt,
            lockfileType: inventory.lockfileType,
            dependencyCount: inventory.dependencyCount,
            vulnerableCount: inventory.vulnerableCount,
            scannedAt: inventory.generatedAt,
            gitCommit: meta.gitCommit,
            gitBranch: meta.gitBranch,
            gitDirty: meta.gitDirty,
            lockfileHash: meta.lockfileHash,
          },
          // Package candidates (inventory-driven) PLUS the spec-less built-in
          // checks (DOM-XSS / RN sinks) that produced findings — the latter have no
          // npm package, so without this the table under-counts vs the card/triage.
          candidates: [
            ...deriveCandidates(inventory, specs, installedVersions, confirmedByPackage, reachableByPackage, unknownByPackage),
            ...builtinCandidates(vulns),
          ],
          analyzedPackages,
          // Computed HERE, from the effective specs as they are right now — never
          // read back from the stored scan. Authoring a spec must close the gap
          // without re-running OSV, exactly like a finding's `description`.
          specCoverage: computeSpecCoverage(inventory, specs),
          // Read back from the STORED scan, unlike specCoverage: this is a fact
          // about the lockfile at scan time, not about the spec library now.
          // Editing specs cannot change it; only a re-scan can.
          unresolvedDescriptors: inventory.unresolvedDescriptors ?? [],
        };
      } catch (err) {
        return sendError(reply, err);
      }
    },
  );
}
