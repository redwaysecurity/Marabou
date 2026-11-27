/**
 * Per-analysis debug log. One log per package analysis: the grain at which the
 * work actually happens, and the grain a forked worker owns exclusively.
 *
 * Read from the FILESYSTEM rather than the database — see `server/scan-logs.ts`
 * for why. The consequence to keep in mind here is that the row and the file can
 * disagree: a row may name a log that retention has since pruned. That is a
 * legitimate state, reported as `available: false` with the reason, never as an
 * error and never as an empty log.
 */
import type { FastifyInstance } from 'fastify';
import { digestScanLog, parseScanLog, renderScanLogText } from '../../util/scan-log-read.js';
import type { ServerContext } from '../index.js';
import { readScanLog } from '../scan-logs.js';
import { sendError } from './util.js';

export function registerLogsRoutes(app: FastifyInstance, ctx: ServerContext): void {
  /**
   * GET /api/analyses/:id/log
   *
   * Default: the DEDUPLICATED view. The raw file is the truth, but it is mostly
   * repetition — measured 1906 Jelly lines collapsing to 146 distinct messages —
   * so grouping is what makes it readable. Nothing is lost: each entry keeps its
   * occurrence count and the raw text of its first occurrence.
   *
   * `?format=raw` serves the full rendered text as a download instead.
   */
  app.get<{ Params: { id: string }; Querystring: { format?: string } }>(
    '/api/analyses/:id/log',
    async (req, reply) => {
      try {
        const ref = await ctx.repo.getAnalysisLogRef(req.params.id);
        if (!ref) return reply.code(404).send({ error: `Unknown analysis: ${req.params.id}` });

        const unavailable = (reason: string) => ({
          available: false as const,
          analysisId: ref.analysisId,
          projectId: ref.projectId,
          package: ref.package,
          status: ref.status,
          reason,
        });

        if (!ref.logPath) {
          return unavailable(
            'This analysis ran before debug logging existed, or short-circuited without ' +
              'starting a worker.',
          );
        }
        const text = await readScanLog(ref.logPath);
        if (text === undefined) {
          return unavailable(
            'The log file is no longer on disk — retention pruned it, or MARABOU_LOG_DIR ' +
              'changed since the analysis ran.',
          );
        }

        const parsed = parseScanLog(text);
        if (req.query.format === 'raw') {
          void reply.header('Content-Type', 'text/plain; charset=utf-8');
          void reply.header(
            'Content-Disposition',
            `attachment; filename="marabou-${ref.package.replace(/[^\w.@-]+/g, '_')}-${ref.analysisId}.log"`,
          );
          return reply.send(renderScanLogText(parsed.records));
        }

        return {
          available: true as const,
          analysisId: ref.analysisId,
          projectId: ref.projectId,
          package: ref.package,
          status: ref.status,
          digest: digestScanLog(parsed),
        };
      } catch (err) {
        return sendError(reply, err);
      }
    },
  );
}
