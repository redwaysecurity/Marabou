import type { FastifyInstance } from 'fastify';
import { inventoryToCsv, runInventory } from '../../inventory/index.js';
import { captureCodeVersion } from '../code-version.js';
import type { ServerContext } from '../index.js';
import { deleteScanLogs } from '../scan-logs.js';
import { requireProjectRoot, sendError } from './util.js';

/** Filesystem-safe slug for the CSV filename. */
function slug(s: string): string {
  return s.replace(/[^a-z0-9._-]+/gi, '-').replace(/^-+|-+$/g, '').toLowerCase() || 'project';
}

/**
 * POST /api/inventory { projectId } → runs Stage-1 inventory for the project's
 * saved root, caches the snapshot (scan), and returns the typed InventoryReport.
 * GET /api/projects/:id/scan.csv → exports the latest scan's CVEs as CSV.
 */
export function registerInventoryRoutes(app: FastifyInstance, ctx: ServerContext): void {
  app.post<{ Body: { projectId?: string } }>('/api/inventory', async (req, reply) => {
    const root = await requireProjectRoot(ctx.repo, req.body?.projectId, reply);
    if (root === undefined) return;
    try {
      const [report, codeVersion] = await Promise.all([
        runInventory({
          projectPath: root,
          ...(ctx.osvClient ? { osvClient: ctx.osvClient } : {}),
        }),
        captureCodeVersion(root),
      ]);
      const scanId = await ctx.repo.saveScan(req.body!.projectId!, report, codeVersion);
      return { ...report, scanId };
    } catch (err) {
      return sendError(reply, err);
    }
  });

  // GET /api/projects/:id/scans — the project's scan history (newest first).
  app.get<{ Params: { id: string } }>('/api/projects/:id/scans', async (req, reply) => {
    const project = await ctx.repo.getProject(req.params.id);
    if (!project) return reply.code(404).send({ error: `Unknown project: ${req.params.id}` });
    try {
      return await ctx.repo.listScans(req.params.id);
    } catch (err) {
      return sendError(reply, err);
    }
  });

  // GET /api/projects/:id/scan-trend — the scan history with each scan's finding
  // counts joined on, OLDEST FIRST (plot order). Separate from /scans because it
  // reads every finding of the project: the selector on the project page must not
  // pay for a chart it does not draw.
  app.get<{ Params: { id: string } }>('/api/projects/:id/scan-trend', async (req, reply) => {
    const project = await ctx.repo.getProject(req.params.id);
    if (!project) return reply.code(404).send({ error: `Unknown project: ${req.params.id}` });
    try {
      return await ctx.repo.scanTrend(req.params.id);
    } catch (err) {
      return sendError(reply, err);
    }
  });

  // GET /api/projects/:id/scans/:scanId/deletion — what deleting it would remove.
  // Read-only, so the UI can name the cost in its confirmation instead of asking
  // the user to approve a deletion whose blast radius is unstated.
  app.get<{ Params: { id: string; scanId: string } }>(
    '/api/projects/:id/scans/:scanId/deletion',
    async (req, reply) => {
      const project = await ctx.repo.getProject(req.params.id);
      if (!project) return reply.code(404).send({ error: `Unknown project: ${req.params.id}` });
      try {
        const preview = await ctx.repo.previewScanDeletion(req.params.id, req.params.scanId);
        if (!preview) {
          return reply.code(404).send({ error: `Unknown scan: ${req.params.scanId}` });
        }
        return preview;
      } catch (err) {
        return sendError(reply, err);
      }
    },
  );

  // DELETE /api/projects/:id/scans/:scanId — remove one scan from the history,
  // together with the analyses and findings recorded against it. Human triage
  // survives: it is keyed on (project, package, advisory), not on a scan.
  app.delete<{ Params: { id: string; scanId: string } }>(
    '/api/projects/:id/scans/:scanId',
    async (req, reply) => {
      const project = await ctx.repo.getProject(req.params.id);
      if (!project) return reply.code(404).send({ error: `Unknown project: ${req.params.id}` });
      try {
        const removed = await ctx.repo.deleteScan(req.params.id, req.params.scanId);
        if (!removed) {
          return reply.code(404).send({ error: `Unknown scan: ${req.params.scanId}` });
        }
        // The debug logs are files, so the row deletion above cannot take them
        // with it. Dropping them here keeps the two lifecycles in step — a log
        // whose analysis is gone is unreachable from every view and would just
        // accumulate on disk.
        const logsDeleted = await deleteScanLogs(removed.logNames);
        return { deleted: true, analyses: removed.analyses, findings: removed.findings, logsDeleted };
      } catch (err) {
        return sendError(reply, err);
      }
    },
  );

  // GET /api/projects/:id/scan-diff?base=<id>&head=<id> — compare two scans.
  app.get<{ Params: { id: string }; Querystring: { base?: string; head?: string } }>(
    '/api/projects/:id/scan-diff',
    async (req, reply) => {
      const project = await ctx.repo.getProject(req.params.id);
      if (!project) return reply.code(404).send({ error: `Unknown project: ${req.params.id}` });
      const { base, head } = req.query;
      if (!base || !head) {
        return reply.code(400).send({ error: 'Provide both `base` and `head` scan ids.' });
      }
      try {
        const diff = await ctx.repo.diffScans(req.params.id, base, head);
        if (!diff) return reply.code(404).send({ error: 'One or both scans were not found.' });
        return diff;
      } catch (err) {
        return sendError(reply, err);
      }
    },
  );

  app.get<{ Params: { id: string } }>('/api/projects/:id/scan.csv', async (req, reply) => {
    const project = await ctx.repo.getProject(req.params.id);
    if (!project) return reply.code(404).send({ error: `Unknown project: ${req.params.id}` });
    try {
      const inventory = await ctx.repo.getLatestScan(req.params.id);
      if (!inventory) {
        return reply.code(404).send({
          error: 'This project has not been scanned yet.',
          hint: 'Run a dependency scan first, then export.',
        });
      }
      const csv = inventoryToCsv(inventory);
      return reply
        .header('Content-Type', 'text/csv; charset=utf-8')
        .header('Content-Disposition', `attachment; filename="marabou-cves-${slug(project.name)}.csv"`)
        .send(csv);
    } catch (err) {
      return sendError(reply, err);
    }
  });
}
