import type { FastifyInstance } from 'fastify';
import type { ServerContext } from '../index.js';
import type { VexStatus } from '../repo.js';
import { SINK_STATUSES, type SinkStatus } from '../sink-triage.js';
import { sendError } from './util.js';

const VEX_STATUSES: VexStatus[] = ['under_investigation', 'affected', 'not_affected', 'fixed'];

/**
 * Triage of a vulnerability (the manual-confirmation outcome).
 *  - PUT /api/vulnerabilities/:id/status { vexStatus, note } → set + record event.
 *  - GET /api/vulnerabilities/:id/history → the append-only status history.
 * `:id` is the stable triage row id from the vulnerabilities list.
 */
export function registerTriageRoutes(app: FastifyInstance, ctx: ServerContext): void {
  app.put<{ Params: { id: string }; Body: { vexStatus?: string; note?: string } }>(
    '/api/vulnerabilities/:id/status',
    async (req, reply) => {
      const status = req.body?.vexStatus;
      if (!status || !VEX_STATUSES.includes(status as VexStatus)) {
        return reply.code(400).send({ error: `vexStatus must be one of: ${VEX_STATUSES.join(', ')}` });
      }
      try {
        await ctx.repo.setTriage(req.params.id, status as VexStatus, req.body?.note ?? null);
        return reply.code(204).send();
      } catch (err) {
        return sendError(reply, err);
      }
    },
  );

  app.get<{ Params: { id: string } }>('/api/vulnerabilities/:id/history', async (req, reply) => {
    try {
      return await ctx.repo.getTriageHistory(req.params.id);
    } catch (err) {
      return sendError(reply, err);
    }
  });

  // Free-form comment thread (many per vulnerability), separate from status.
  app.post<{ Params: { id: string }; Body: { body?: string } }>(
    '/api/vulnerabilities/:id/comments',
    async (req, reply) => {
      const body = req.body?.body?.trim();
      if (!body) return reply.code(400).send({ error: 'A non-empty "body" is required.' });
      try {
        await ctx.repo.addComment(req.params.id, body);
        return reply.code(201).send({ ok: true });
      } catch (err) {
        return sendError(reply, err);
      }
    },
  );

  // Merged activity feed: status changes + comments, newest first.
  app.get<{ Params: { id: string } }>('/api/vulnerabilities/:id/activity', async (req, reply) => {
    try {
      return await ctx.repo.getActivity(req.params.id);
    } catch (err) {
      return sendError(reply, err);
    }
  });

  // Per-sink marks (which data-flow sink is really vulnerable). Setting a mark
  // re-derives the advisory VEX status (see repo.setSinkTriage).
  app.get<{ Params: { id: string } }>('/api/vulnerabilities/:id/sinks', async (req, reply) => {
    try {
      return await ctx.repo.getSinkTriage(req.params.id);
    } catch (err) {
      return sendError(reply, err);
    }
  });

  app.put<{ Params: { id: string }; Body: { sinkKey?: string; status?: string } }>(
    '/api/vulnerabilities/:id/sinks',
    async (req, reply) => {
      const sinkKey = req.body?.sinkKey?.trim();
      const status = req.body?.status;
      if (!sinkKey) return reply.code(400).send({ error: 'A non-empty "sinkKey" is required.' });
      if (!status || !SINK_STATUSES.includes(status as SinkStatus)) {
        return reply.code(400).send({ error: `status must be one of: ${SINK_STATUSES.join(', ')}` });
      }
      try {
        await ctx.repo.setSinkTriage(req.params.id, sinkKey, status as SinkStatus);
        return reply.code(204).send();
      } catch (err) {
        return sendError(reply, err);
      }
    },
  );

  // Incremental comment thread per sink.
  app.get<{ Params: { id: string } }>('/api/vulnerabilities/:id/sink-comments', async (req, reply) => {
    try {
      return await ctx.repo.getSinkComments(req.params.id);
    } catch (err) {
      return sendError(reply, err);
    }
  });

  app.post<{ Params: { id: string }; Body: { sinkKey?: string; body?: string } }>(
    '/api/vulnerabilities/:id/sink-comments',
    async (req, reply) => {
      const sinkKey = req.body?.sinkKey?.trim();
      const body = req.body?.body?.trim();
      if (!sinkKey) return reply.code(400).send({ error: 'A non-empty "sinkKey" is required.' });
      if (!body) return reply.code(400).send({ error: 'A non-empty "body" is required.' });
      try {
        const comment = await ctx.repo.addSinkComment(req.params.id, sinkKey, body);
        return reply.code(201).send(comment);
      } catch (err) {
        return sendError(reply, err);
      }
    },
  );

  app.delete<{ Params: { id: string; commentId: string } }>(
    '/api/vulnerabilities/:id/sink-comments/:commentId',
    async (req, reply) => {
      try {
        await ctx.repo.deleteSinkComment(req.params.commentId);
        return reply.code(204).send();
      } catch (err) {
        return sendError(reply, err);
      }
    },
  );
}
