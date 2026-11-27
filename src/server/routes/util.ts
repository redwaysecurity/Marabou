import type { FastifyReply } from 'fastify';
import { MarabouError } from '../../core/index.js';
import type { Repo } from '../repo.js';

/**
 * Resolve a `{ projectId }` body to the project's root path, replying 400/404
 * when missing/unknown. Returns the resolved root, or `undefined` when a
 * response has already been sent.
 */
export async function requireProjectRoot(
  repo: Repo,
  projectId: string | undefined,
  reply: FastifyReply,
): Promise<string | undefined> {
  if (typeof projectId !== 'string' || projectId.trim() === '') {
    void reply.code(400).send({ error: 'Request body must include a "projectId".' });
    return undefined;
  }
  const project = await repo.getProject(projectId);
  if (!project) {
    void reply.code(404).send({ error: `Unknown project: ${projectId}` });
    return undefined;
  }
  return project.rootPath;
}

/** Map an error to an HTTP response. `MarabouError` carries a user-facing hint. */
export function sendError(reply: FastifyReply, err: unknown): FastifyReply {
  if (err instanceof MarabouError) {
    return reply.code(422).send({ error: err.message, ...(err.hint ? { hint: err.hint } : {}) });
  }
  const message = err instanceof Error ? err.message : String(err);
  return reply.code(500).send({ error: message });
}
