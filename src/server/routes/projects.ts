import path from 'node:path';
import type { FastifyInstance } from 'fastify';
import type { ServerContext } from '../index.js';
import {
  DEFAULT_APPROX_MODULE_TIMEOUT_SEC,
  DEFAULT_APPROX_TIMEOUT_SEC,
  DEFAULT_MAX_INDIRECTIONS,
  DEFAULT_MAX_SCOPE_PACKAGES,
} from '../../reachability/index.js';
import { sendError } from './util.js';

/** Floor for a per-project approx budget: below this the pass cannot finish even
 *  on a small app, so accepting it would only produce confusing fallbacks. */
export const MIN_APPROX_TIMEOUT_SEC = 5;

/** Projects CRUD — the platform's top-level entity (root path + triage state). */
export function registerProjectsRoutes(app: FastifyInstance, ctx: ServerContext): void {
  app.post<{ Body: { path?: string; name?: string } }>('/api/projects', async (req, reply) => {
    const root = req.body?.path;
    if (typeof root !== 'string' || root.trim() === '') {
      return reply.code(400).send({ error: 'Request body must include a non-empty "path".' });
    }
    try {
      const resolved = path.resolve(root.trim());
      const name = req.body?.name?.trim() || path.basename(resolved);
      const project = await ctx.repo.upsertProject(name, resolved);
      return reply.code(201).send(project);
    } catch (err) {
      return sendError(reply, err);
    }
  });

  app.get('/api/projects', async (_req, reply) => {
    try {
      return await ctx.repo.listProjects();
    } catch (err) {
      return sendError(reply, err);
    }
  });

  // GET /api/workspace/trend — the vulnerability history of ALL projects: every
  // project's latest scan summed at each scan event, oldest first (the chart on
  // the projects page). Reads every finding of every scan, so it is its own route
  // rather than a field of /api/projects.
  app.get('/api/workspace/trend', async (_req, reply) => {
    try {
      return await ctx.repo.workspaceTrend();
    } catch (err) {
      return sendError(reply, err);
    }
  });

  app.get<{ Params: { id: string } }>('/api/projects/:id', async (req, reply) => {
    try {
      const project = await ctx.repo.getProject(req.params.id);
      if (!project) return reply.code(404).send({ error: `Unknown project: ${req.params.id}` });
      return project;
    } catch (err) {
      return sendError(reply, err);
    }
  });

  /**
   * Set the packages that are part of the app itself — a micro-frontend shipping its
   * UI as private packages. The app closure descends into them, so the analysis sees
   * the real code (and taint the real sources); without it such an app is a shell and
   * every finding falls back to `unknown`. Takes effect on the NEXT analysis.
   */
  app.patch<{
    Params: { id: string };
    Body: {
      appPackages?: unknown;
      runtimeScripts?: unknown;
      deployment?: unknown;
      hostOs?: unknown;
      scriptAnalysis?: unknown;
      storageSources?: unknown;
      approxTimeoutSec?: unknown;
      approxModuleTimeoutSec?: unknown;
      maxIndirections?: unknown;
      maxScopePackages?: unknown;
    };
  }>(
    '/api/projects/:id',
    async (req, reply) => {
      try {
        const project = await ctx.repo.getProject(req.params.id);
        if (!project) return reply.code(404).send({ error: `Unknown project: ${req.params.id}` });

        // Reject unrecognized keys BEFORE any of the per-setting blocks.
        //
        // The blocks below are a chain of early-returns ending in `appPackages` as
        // the fall-through, so a body carrying only an unknown key used to land in
        // the appPackages validator and come back as
        //     400 "appPackages" must be an array of strings.
        // for a request that never mentioned appPackages. That is not a cosmetic
        // problem: it is exactly what a NEWER web bundle talking to an OLDER server
        // produces — the UI sends `{maxIndirections: 3}` alone, the old server does
        // not know the key, and the user is shown an error about a different field
        // and told nothing about the one they were editing. (Observed: a project's
        // fixpoint bound silently never saved.) Naming the key turns a mystery into
        // "this server does not support that setting — update it".
        const body = (req.body ?? {}) as Record<string, unknown>;
        const settable = ['appPackages', 'approxTimeoutSec', 'approxModuleTimeoutSec', 'maxIndirections', 'maxScopePackages', 'runtimeScripts', 'deployment', 'hostOs', 'scriptAnalysis', 'storageSources'];
        const unknownKeys = Object.keys(body).filter((k) => !settable.includes(k));
        if (unknownKeys.length > 0) {
          return reply.code(400).send({
            error:
              `Unknown setting${unknownKeys.length > 1 ? 's' : ''} ${unknownKeys
                .map((k) => `"${k}"`)
                .join(', ')}. This server accepts ${settable.map((k) => `"${k}"`).join(', ')} — ` +
              'a key it does not know usually means the web UI is newer than the server; ' +
              'restart it (scripts/marabou.sh restart) so pending migrations apply too.',
          });
        }
        if (Object.keys(body).length === 0) {
          return reply.code(400).send({
            error: `Nothing to update. Send at least one of ${settable.map((k) => `"${k}"`).join(', ')}.`,
          });
        }

        // EVERY setting is independently settable: a caller that only wants to
        // change one must not have to resend the others (and risk clearing them).
        // So each block applies its own key and none of them decides where the
        // request ends — the single `appPackages` check below does that, once. The
        // per-block early-returns this replaced had to name every OTHER key, which
        // is a condition that silently goes stale each time a setting is added.
        if ('approxTimeoutSec' in body) {
          const secs = req.body!.approxTimeoutSec;
          const cleared = secs === null;
          if (!cleared && (typeof secs !== 'number' || !Number.isFinite(secs) || secs < MIN_APPROX_TIMEOUT_SEC)) {
            return reply.code(400).send({
              error:
                `"approxTimeoutSec" must be a number >= ${MIN_APPROX_TIMEOUT_SEC}, or null to ` +
                `restore the default (${DEFAULT_APPROX_TIMEOUT_SEC}s).`,
            });
          }
          await ctx.repo.setApproxTimeoutSec(req.params.id, cleared ? null : Math.round(secs as number));
        }

        if ('approxModuleTimeoutSec' in body) {
          const raw = req.body!.approxModuleTimeoutSec;
          const cleared = raw === null;
          // 0 is VALID and means "watchdog off" — the guard is `< 0`, never falsy.
          // No floor, deliberately, unlike the PHASE budget above: that one has a
          // minimum because below it the pass cannot finish at all, whereas a small
          // per-module value is a legitimate setting ("abandon slow files fast").
          // Abandoning a module only loses hints, and hints only ADD edges.
          if (
            !cleared &&
            (typeof raw !== 'number' || !Number.isFinite(raw) || !Number.isInteger(raw) || raw < 0)
          ) {
            return reply.code(400).send({
              error:
                '"approxModuleTimeoutSec" must be a non-negative integer (0 = watchdog off), ' +
                `or null to restore Jelly's default (${DEFAULT_APPROX_MODULE_TIMEOUT_SEC}s).`,
            });
          }
          await ctx.repo.setApproxModuleTimeoutSec(req.params.id, cleared ? null : (raw as number));
        }

        if ('maxIndirections' in body) {
          const raw = req.body!.maxIndirections;
          const cleared = raw === null;
          // 0 is VALID and means unbounded — so the guard is `< 0`, never falsy.
          if (
            !cleared &&
            (typeof raw !== 'number' || !Number.isFinite(raw) || !Number.isInteger(raw) || raw < 0)
          ) {
            return reply.code(400).send({
              error:
                '"maxIndirections" must be a non-negative integer (0 = unbounded), or null to ' +
                `restore the default (${DEFAULT_MAX_INDIRECTIONS}).`,
            });
          }
          await ctx.repo.setMaxIndirections(req.params.id, cleared ? null : (raw as number));
        }

        if ('maxScopePackages' in body) {
          const raw = req.body!.maxScopePackages;
          const cleared = raw === null;
          // 0 is VALID and means no cap — `< 0` is the guard, never falsy.
          if (
            !cleared &&
            (typeof raw !== 'number' || !Number.isFinite(raw) || !Number.isInteger(raw) || raw < 0)
          ) {
            return reply.code(400).send({
              error:
                '"maxScopePackages" must be a non-negative integer (0 = no cap), or null to ' +
                `restore the default (${DEFAULT_MAX_SCOPE_PACKAGES}).`,
            });
          }
          await ctx.repo.setMaxScopePackages(req.params.id, cleared ? null : (raw as number));
        }

        if ('deployment' in body) {
          const d = body.deployment;
          if (d !== null && d !== 'self-hosted' && d !== 'managed') {
            return reply.code(400).send({ error: '"deployment" must be "self-hosted", "managed", or null (= self-hosted, the default).' });
          }
          await ctx.repo.setDeployment(req.params.id, d as 'self-hosted' | 'managed' | null);
        }
        if ('scriptAnalysis' in body) {
          const m = body.scriptAnalysis;
          if (m !== null && m !== 'analyze') {
            return reply.code(400).send({ error: '"scriptAnalysis" must be "analyze" or null (script contexts only, the default).' });
          }
          await ctx.repo.setScriptAnalysis(req.params.id, m as 'analyze' | null);
        }
        if ('storageSources' in body) {
          if (typeof body.storageSources !== 'boolean') {
            return reply.code(400).send({ error: '"storageSources" must be true (the default) or false.' });
          }
          await ctx.repo.setStorageSources(req.params.id, body.storageSources);
        }
        if ('hostOs' in body) {
          const o = body.hostOs;
          if (o !== null && o !== 'windows' && o !== 'linux' && o !== 'macos') {
            return reply.code(400).send({ error: '"hostOs" must be "windows", "linux", "macos", or null (not declared).' });
          }
          await ctx.repo.setHostOs(req.params.id, o as 'windows' | 'linux' | 'macos' | null);
        }
        if ('runtimeScripts' in body) {
          const rs = body.runtimeScripts;
          if (!Array.isArray(rs) || rs.some((x) => typeof x !== 'string')) {
            return reply.code(400).send({ error: '"runtimeScripts" must be an array of package.json script names.' });
          }
          await ctx.repo.setRuntimeScripts(req.params.id, [...new Set((rs as string[]).map((x) => x.trim()).filter(Boolean))]);
        }

        // Everything else has been applied, so a body that never mentioned
        // appPackages is finished. An empty body and an unknown-key body are both
        // already rejected above, so reaching past here means it really was sent.
        if (!('appPackages' in body)) return await ctx.repo.getProject(req.params.id);

        const raw = body.appPackages;
        if (!Array.isArray(raw) || raw.some((p) => typeof p !== 'string')) {
          return reply.code(400).send({ error: '"appPackages" must be an array of strings.' });
        }
        const appPackages = [...new Set((raw as string[]).map((p) => p.trim()).filter(Boolean))];
        // A bare `*` is "all of node_modules is my app" — that is full-mode in
        // disguise (and would OOM). Reject it rather than silently ignoring it.
        if (appPackages.includes('*')) {
          return reply.code(400).send({
            error:
              'A bare "*" is not allowed: it would treat every dependency as app code. ' +
              'Use an exact name ("@acme/ui") or a scope wildcard ("@acme/*").',
          });
        }
        await ctx.repo.setAppPackages(req.params.id, appPackages);
        return await ctx.repo.getProject(req.params.id);
      } catch (err) {
        return sendError(reply, err);
      }
    },
  );

  app.delete<{ Params: { id: string } }>('/api/projects/:id', async (req, reply) => {
    try {
      const project = await ctx.repo.getProject(req.params.id);
      if (!project) return reply.code(404).send({ error: `Unknown project: ${req.params.id}` });
      await ctx.repo.deleteProject(req.params.id);
      return reply.code(204).send();
    } catch (err) {
      return sendError(reply, err);
    }
  });
}
