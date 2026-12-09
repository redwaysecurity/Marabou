import { applyNotExposedView, notExposedLast, parseNotExposedView } from '../exposure-view.js';
import type { FastifyInstance } from 'fastify';
import type { ServerContext } from '../index.js';
import { isScriptOnlyExposure } from '../script-contexts.js';
import { sendError } from './util.js';

/**
 * Read persisted findings.
 *  - GET /api/projects/:id/vulnerabilities → latest finding × triage status.
 *  - GET /api/findings/:id → full detail (report + evidence + code + call graph).
 *  - GET /api/findings/:id/flow → the enriched flow graph for its analysis.
 *
 * The flow graph gets its OWN route rather than riding on the detail response:
 * it is the heaviest document the schema stores, and only the flow page wants
 * it, while `/api/findings/:id` loads on every visit to a finding.
 */
export function registerFindingsRoutes(app: FastifyInstance, ctx: ServerContext): void {
  app.get<{ Params: { id: string }; Querystring: { scanId?: string; scriptOnly?: string; review?: string; notExposed?: string; sort?: string } }>(
    '/api/projects/:id/vulnerabilities',
    async (req, reply) => {
      try {
        const rows = await ctx.repo.listVulnerabilities(
          req.params.id,
          req.query.scanId ? { scanId: req.query.scanId } : undefined,
        );
        // `?scriptOnly=1`: only what the deployed app cannot reach but an npm
        // script loads. A view; the default list stays app-runtime.
        const scriptOnly = req.query.scriptOnly === '1' || req.query.scriptOnly === 'true';
        // `?review=1`: only the review level — reached solely from stored data.
        const review = req.query.review === '1' || req.query.review === 'true';
        const out = scriptOnly ? rows.filter(isScriptOnlyExposure) : rows;
        // `?notExposed=only|hide` and `?sort=exposure`: a view over the same rows.
        const view = parseNotExposedView(req.query.notExposed);
        if (!view) return reply.code(400).send({ error: '"notExposed" must be "only", "hide" or "all".' });
        if (req.query.sort !== undefined && req.query.sort !== 'exposure') {
          return reply.code(400).send({ error: '"sort" must be "exposure" (not-exposed findings last).' });
        }
        const viewed = applyNotExposedView(review ? out.filter((r) => r.review || r.reviewSinks > 0) : out, view);
        return req.query.sort === 'exposure' ? notExposedLast(viewed) : viewed;
      } catch (err) {
        return sendError(reply, err);
      }
    },
  );

  app.get<{ Params: { id: string } }>('/api/analyses/:id/contexts', async (req, reply) => {
    try {
      const out = await ctx.repo.getAnalysisContexts(req.params.id);
      if (!out) return reply.code(404).send({ error: `Unknown analysis: ${req.params.id}` });
      return out;
    } catch (err) {
      return sendError(reply, err);
    }
  });

  app.get<{ Params: { id: string } }>('/api/findings/:id', async (req, reply) => {
    try {
      const finding = await ctx.repo.getFinding(req.params.id);
      if (!finding) return reply.code(404).send({ error: `Unknown finding: ${req.params.id}` });
      return finding;
    } catch (err) {
      return sendError(reply, err);
    }
  });

  app.get<{ Params: { id: string } }>('/api/findings/:id/flow', async (req, reply) => {
    try {
      const flow = await ctx.repo.getFindingFlowGraph(req.params.id);
      // A missing FINDING is a 404. A finding whose analysis produced no graph is
      // NOT: the run may have short-circuited on a dev-only package or on the
      // static load-closure proof, or predate the column. That is a legitimate
      // state with an explanation, so it answers 200 with `graph: null` and lets
      // the page say why instead of showing an error it cannot act on.
      if (!flow) return reply.code(404).send({ error: `Unknown finding: ${req.params.id}` });
      return flow;
    } catch (err) {
      return sendError(reply, err);
    }
  });
}
