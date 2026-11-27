import type { FastifyInstance } from 'fastify';
import type { ServerContext } from '../index.js';
import { listDir, readFileWithin, searchSource } from '../source-access.js';
import { sendError } from './util.js';
import { beautifySource, isMinifiedSource } from '../../reachability/util/beautify.js';

/**
 * Serve the analyzed project's source for the code viewer, sandboxed to the
 * project root (see `resolveWithin`). Lets the user navigate the whole tree and
 * confirm a vulnerability against real code.
 *  - GET /api/projects/:id/tree?dir=<rel> → one directory level (lazy).
 *  - GET /api/projects/:id/file?path=<rel> → file content + language.
 */
export function registerSourceRoutes(app: FastifyInstance, ctx: ServerContext): void {
  app.get<{ Params: { id: string }; Querystring: { dir?: string } }>(
    '/api/projects/:id/tree',
    async (req, reply) => {
      const project = await ctx.repo.getProject(req.params.id);
      if (!project) return reply.code(404).send({ error: `Unknown project: ${req.params.id}` });
      try {
        const dir = req.query.dir ?? '';
        return { dir, entries: await listDir(project.rootPath, dir) };
      } catch (err) {
        return sendError(reply, err);
      }
    },
  );

  app.get<{ Params: { id: string }; Querystring: { q?: string } }>(
    '/api/projects/:id/search',
    async (req, reply) => {
      const project = await ctx.repo.getProject(req.params.id);
      if (!project) return reply.code(404).send({ error: `Unknown project: ${req.params.id}` });
      const q = req.query.q;
      if (typeof q !== 'string' || q.trim().length < 2) {
        return reply.code(400).send({ error: 'Search query must be at least 2 characters.' });
      }
      try {
        return await searchSource(project.rootPath, q);
      } catch (err) {
        return sendError(reply, err);
      }
    },
  );

  app.get<{ Params: { id: string }; Querystring: { path?: string; beautify?: string } }>(
    '/api/projects/:id/file',
    async (req, reply) => {
      const project = await ctx.repo.getProject(req.params.id);
      if (!project) return reply.code(404).send({ error: `Unknown project: ${req.params.id}` });
      const rel = req.query.path;
      if (typeof rel !== 'string' || rel === '') {
        return reply.code(400).send({ error: 'Query must include a "path".' });
      }
      try {
        const f = await readFileWithin(project.rootPath, rel);
        // `?beautify=1` de-minifies the WHOLE file for the viewer.
        //
        // The finding's own beautified snippet is a keyhole: a ~2800-char window
        // of the bundle, then trimmed to focusLine ± contextLines. On a real
        // bundle that is ~15 lines out of ~1100 readable ones — not enough to
        // see the function around the call. The snippet stays the ANCHOR; this
        // is what the reader scrolls. Done here rather than in the browser so
        // js-beautify does not ship in the web bundle, and so it reuses the
        // module the analysis already uses.
        if (req.query.beautify === '1' && isMinifiedSource(f.content, f.path)) {
          return { ...f, content: beautifySource(f.content), beautified: true };
        }
        return f;
      } catch (err) {
        return sendError(reply, err);
      }
    },
  );
}
