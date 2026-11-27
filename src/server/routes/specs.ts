import type { FastifyInstance } from 'fastify';
import { runInventory } from '../../inventory/index.js';
import { captureCodeVersion } from '../code-version.js';
import type { ServerContext } from '../index.js';
import { generateCoarseSpecs, parseSingleSpec, parseSpecsContent } from '../project-specs.js';
import { sendError } from './util.js';

/**
 * Per-project vulnerable-function specs — the analysis inputs.
 *  - GET    /api/projects/:id/specs            → list.
 *  - POST   /api/projects/:id/specs/generate   → generate package-level specs from the scan.
 *  - POST   /api/projects/:id/specs/upload     → import a YAML/JSON spec file.
 *  - PUT    /api/projects/:id/specs/:specId    → replace one spec (refine to a function).
 *  - DELETE /api/projects/:id/specs/:specId    → remove one spec.
 */
export function registerSpecsRoutes(app: FastifyInstance, ctx: ServerContext): void {
  app.get<{ Params: { id: string } }>('/api/projects/:id/specs', async (req, reply) => {
    if (!(await ctx.repo.getProject(req.params.id))) {
      return reply.code(404).send({ error: `Unknown project: ${req.params.id}` });
    }
    try {
      return await ctx.repo.listSpecs(req.params.id);
    } catch (err) {
      return sendError(reply, err);
    }
  });

  app.post<{ Params: { id: string } }>('/api/projects/:id/specs/generate', async (req, reply) => {
    const project = await ctx.repo.getProject(req.params.id);
    if (!project) return reply.code(404).send({ error: `Unknown project: ${req.params.id}` });
    try {
      let inventory = await ctx.repo.getLatestScan(req.params.id);
      if (!inventory) {
        const codeVersion = await captureCodeVersion(project.rootPath);
        inventory = await runInventory({
          projectPath: project.rootPath,
          ...(ctx.osvClient ? { osvClient: ctx.osvClient } : {}),
        });
        await ctx.repo.saveScan(req.params.id, inventory, codeVersion);
      }
      const specs = generateCoarseSpecs(inventory);
      const count = await ctx.repo.upsertSpecs(req.params.id, specs, 'generated');
      return { generated: count };
    } catch (err) {
      return sendError(reply, err);
    }
  });

  app.post<{ Params: { id: string }; Body: { content?: string } }>(
    '/api/projects/:id/specs/upload',
    async (req, reply) => {
      if (!(await ctx.repo.getProject(req.params.id))) {
        return reply.code(404).send({ error: `Unknown project: ${req.params.id}` });
      }
      const content = req.body?.content;
      if (typeof content !== 'string' || content.trim() === '') {
        return reply.code(400).send({ error: 'Request body must include the spec file "content".' });
      }
      try {
        const specs = parseSpecsContent(content);
        const count = await ctx.repo.upsertSpecs(req.params.id, specs, 'uploaded');
        return reply.code(201).send({ imported: count });
      } catch (err) {
        return sendError(reply, err);
      }
    },
  );

  app.put<{ Params: { id: string; specId: string }; Body: { spec?: unknown } }>(
    '/api/projects/:id/specs/:specId',
    async (req, reply) => {
      if (!(await ctx.repo.getProject(req.params.id))) {
        return reply.code(404).send({ error: `Unknown project: ${req.params.id}` });
      }
      try {
        const spec = parseSingleSpec(req.body?.spec);
        await ctx.repo.updateSpec(req.params.id, req.params.specId, spec);
        return reply.code(204).send();
      } catch (err) {
        return sendError(reply, err);
      }
    },
  );

  app.delete<{ Params: { id: string } }>('/api/projects/:id/specs', async (req, reply) => {
    if (!(await ctx.repo.getProject(req.params.id))) {
      return reply.code(404).send({ error: `Unknown project: ${req.params.id}` });
    }
    try {
      const deleted = await ctx.repo.deleteAllSpecs(req.params.id);
      return { deleted };
    } catch (err) {
      return sendError(reply, err);
    }
  });

  app.delete<{ Params: { id: string; specId: string } }>(
    '/api/projects/:id/specs/:specId',
    async (req, reply) => {
      try {
        await ctx.repo.deleteSpec(req.params.id, req.params.specId);
        return reply.code(204).send();
      } catch (err) {
        return sendError(reply, err);
      }
    },
  );
}
