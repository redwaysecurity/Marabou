import type { FastifyInstance } from 'fastify';
import type { ServerContext } from '../index.js';
import { parseSingleSpec, parseSpecsContent } from '../project-specs.js';
import { syncGlobalSpecs } from '../seed-global-specs.js';
import { sendError } from './util.js';

/**
 * The GLOBAL vulnerable-function specs — a tool-wide "internal repository"
 * available to every project (a project spec of the same package+advisory
 * overrides the global one at analysis time; see repo.getEffectiveSpecs).
 *  - GET    /api/specs            → list.
 *  - POST   /api/specs/upload     → import a YAML/JSON spec file.
 *  - POST   /api/specs/sync       → upsert the bundled `examples/` specs that are
 *    missing or whose content differs from the library row (`SpecSyncResult`);
 *    the seed only ever fills an EMPTY library.
 *  - PUT    /api/specs/:specId    → replace one spec.
 *  - PATCH  /api/specs/:specId    → { enabled } — a disabled spec stays in the
 *    library but is not used by deep analysis nor offered in its spec picker.
 *  - DELETE /api/specs            → remove all.
 *  - DELETE /api/specs/:specId    → remove one.
 * (No "generate from lockfile" — the global library has no single project scan.)
 */
export function registerGlobalSpecsRoutes(app: FastifyInstance, ctx: ServerContext): void {
  app.get('/api/specs', async (_req, reply) => {
    try {
      return await ctx.repo.listGlobalSpecs();
    } catch (err) {
      return sendError(reply, err);
    }
  });

  app.post<{ Body: { content?: string } }>('/api/specs/upload', async (req, reply) => {
    const content = req.body?.content;
    if (typeof content !== 'string' || content.trim() === '') {
      return reply.code(400).send({ error: 'Request body must include the spec file "content".' });
    }
    try {
      const specs = parseSpecsContent(content);
      const count = await ctx.repo.upsertGlobalSpecs(specs, 'uploaded');
      return reply.code(201).send({ imported: count });
    } catch (err) {
      return sendError(reply, err);
    }
  });

  app.post('/api/specs/sync', async (_req, reply) => {
    try {
      return await syncGlobalSpecs(ctx.repo, (msg) => app.log.info(msg));
    } catch (err) {
      return sendError(reply, err);
    }
  });

  app.put<{ Params: { specId: string }; Body: { spec?: unknown } }>(
    '/api/specs/:specId',
    async (req, reply) => {
      try {
        const spec = parseSingleSpec(req.body?.spec);
        await ctx.repo.updateGlobalSpec(req.params.specId, spec);
        return reply.code(204).send();
      } catch (err) {
        return sendError(reply, err);
      }
    },
  );

  app.patch<{ Params: { specId: string }; Body: { enabled?: unknown } }>(
    '/api/specs/:specId',
    async (req, reply) => {
      const enabled = req.body?.enabled;
      if (typeof enabled !== 'boolean') {
        return reply.code(400).send({ error: 'Request body must include "enabled" (boolean).' });
      }
      try {
        const found = await ctx.repo.setGlobalSpecEnabled(req.params.specId, enabled);
        if (!found) return reply.code(404).send({ error: 'Spec not found.' });
        return reply.code(204).send();
      } catch (err) {
        return sendError(reply, err);
      }
    },
  );

  app.delete('/api/specs', async (_req, reply) => {
    try {
      const deleted = await ctx.repo.deleteAllGlobalSpecs();
      return { deleted };
    } catch (err) {
      return sendError(reply, err);
    }
  });

  app.delete<{ Params: { specId: string } }>('/api/specs/:specId', async (req, reply) => {
    try {
      await ctx.repo.deleteGlobalSpec(req.params.specId);
      return reply.code(204).send();
    } catch (err) {
      return sendError(reply, err);
    }
  });
}
