import path from 'node:path';
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import Fastify, { type FastifyInstance } from 'fastify';
import cors from '@fastify/cors';
import fastifyStatic from '@fastify/static';
import { MarabouError } from '../core/index.js';
import { OsvClient } from '../inventory/index.js';
import { DrizzleOsvCache } from './osv-cache.js';
import { forkRunner as defaultForkRunner, type ForkRunner } from '../reachability/per-package/fork-runner.js';
import { JobQueue } from './job-queue.js';
import { createDb } from './db/index.js';
import { DrizzleRepo, type Repo } from './repo.js';
import { registerInventoryRoutes } from './routes/inventory.js';
import { registerCandidatesRoutes } from './routes/candidates.js';
import { registerAnalyzeRoutes } from './routes/analyze.js';
import { registerProjectsRoutes } from './routes/projects.js';
import { registerFindingsRoutes } from './routes/findings.js';
import { registerTriageRoutes } from './routes/triage.js';
import { registerSourceRoutes } from './routes/source.js';
import { registerSpecsRoutes } from './routes/specs.js';
import { registerGlobalSpecsRoutes } from './routes/global-specs.js';
import { registerLogsRoutes } from './routes/logs.js';
import { seedGlobalSpecs } from './seed-global-specs.js';

export interface ServerConfig {
  /** Postgres connection string. Required unless a `repo` is injected (tests). */
  databaseUrl?: string;
  /** Max concurrent per-package analyses (default 1 — memory isolation). */
  concurrency?: number;
  host?: string;
  port?: number;
  /** Enable Fastify request logging (default true; tests pass false to quiet it). */
  logger?: boolean;
  /**
   * Serve the built web UI (single-port mode). `true`/undefined → auto-detect
   * `web/dist`; a string → serve that dir; `false` → API only (use Vite in dev).
   */
  serveWeb?: boolean | string;
}

/** Resolve the default built-web directory relative to this module (src or dist). */
function defaultWebDist(): string {
  const here = path.dirname(fileURLToPath(import.meta.url)); // src/server or dist/server
  return path.resolve(here, '../../web/dist');
}

/** Lazy-TTL for the OSV cache, from `MARABOU_OSV_CACHE_TTL_HOURS` (default 24h). */
function osvCacheTtlMs(): number {
  const hours = Number(process.env.MARABOU_OSV_CACHE_TTL_HOURS);
  return (Number.isFinite(hours) && hours > 0 ? hours : 24) * 60 * 60 * 1000;
}

/** Injectable collaborators (tests substitute fakes to avoid real Jelly/OSV/DB). */
export interface ServerDeps {
  forkRunner?: ForkRunner;
  osvClient?: OsvClient;
  repo?: Repo;
}

/**
 * Context shared with route registrars. The server is a THIN wrapper: routes
 * call the typed orchestrators (`runInventory`, `runReachability` via the fork
 * runner) directly — never shelling out to the CLI or parsing its stdout — and
 * persist results through the `repo` boundary.
 */
export interface ServerContext {
  config: ServerConfig;
  queue: JobQueue;
  /** The fork runner the queue uses — also runs the opt-in script passes (phase B), outside the queue. */
  forkRunner: ForkRunner;
  repo: Repo;
  osvClient?: OsvClient;
}

export function createServer(config: ServerConfig, deps: ServerDeps = {}): FastifyInstance {
  const app = Fastify({ logger: config.logger === false ? false : { level: 'info' } });

  let repo = deps.repo;
  // A test may inject its own osvClient; otherwise, when the server owns the DB,
  // it builds one backed by the Postgres OSV cache (lazy TTL) so repeated scans
  // don't re-query api.osv.dev.
  let osvClient = deps.osvClient;
  if (!repo) {
    if (!config.databaseUrl) {
      throw new MarabouError(
        'databaseUrl is required to start the server.',
        'Set DATABASE_URL (see docker-compose.yml) or inject a repo in tests.',
      );
    }
    const { db, close } = createDb(config.databaseUrl);
    repo = new DrizzleRepo(db);
    if (!osvClient) osvClient = new OsvClient(undefined, new DrizzleOsvCache(db), osvCacheTtlMs());
    app.addHook('onClose', () => close());
    // Seed the global spec library from the bundled curated specs on first start
    // (idempotent — only when empty). Best-effort, non-blocking.
    void seedGlobalSpecs(repo, (msg) => app.log.info(msg)).catch((err) =>
      app.log.warn(`global spec seed failed: ${(err as Error).message}`),
    );
    // Guardrail: an empty `projects` table on startup can mean the DB was WIPED
    // (e.g. Postgres started on the wrong/anonymous volume) — which previously
    // masqueraded as a fresh, working install. Make it LOUD so silent data loss
    // is caught. A genuinely new install hits this too (harmless), but the pointer
    // to backups is exactly what a wiped install needs.
    const activeRepo = repo;
    void activeRepo
      .listProjects()
      .then((projects) => {
        if (projects.length === 0) {
          app.log.warn(
            'Database has NO projects. If this is not a fresh install, your data may ' +
              'have been lost — check the backups/ directory and restore with ' +
              '`npm run db:restore <file>` before creating new projects.',
          );
        }
      })
      .catch(() => {});
  }

  const forkRunner = deps.forkRunner ?? defaultForkRunner;
  const queue = new JobQueue(forkRunner, config.concurrency ?? 1);
  // Closing the server must take the analyses down WITH it. Each fork holds a
  // Jelly process group that is detached on purpose — so it survives a signal sent
  // to the server's own group, and would keep running (and burning CPU) long after
  // the server is gone. Cancelling asks each fork to reap its group and exit.
  app.addHook('onClose', () => {
    const n = queue.cancelAll();
    if (n > 0) app.log.info(`Cancelled ${n} in-flight analysis job(s) on shutdown.`);
  });
  const ctx: ServerContext = {
    config,
    queue,
    forkRunner,
    repo,
    ...(osvClient ? { osvClient } : {}),
  };

  // Dev convenience: the Vite frontend runs on another origin. In production the
  // built assets can be served same-origin, but permissive CORS is harmless for
  // a local analysis tool.
  void app.register(cors, { origin: true });

  registerProjectsRoutes(app, ctx);
  registerInventoryRoutes(app, ctx);
  registerCandidatesRoutes(app, ctx);
  registerAnalyzeRoutes(app, ctx);
  registerFindingsRoutes(app, ctx);
  registerTriageRoutes(app, ctx);
  registerSourceRoutes(app, ctx);
  registerSpecsRoutes(app, ctx);
  registerGlobalSpecsRoutes(app, ctx);
  registerLogsRoutes(app, ctx);

  // Single-port mode: serve the built web UI + SPA fallback (client-side router).
  if (config.serveWeb !== false) {
    const webDist = typeof config.serveWeb === 'string' ? config.serveWeb : defaultWebDist();
    if (existsSync(path.join(webDist, 'index.html'))) {
      // wildcard (default true) resolves files from disk at REQUEST time, so a
      // rebuild while the server runs is picked up (hashed asset names change).
      void app.register(fastifyStatic, { root: webDist });
      app.setNotFoundHandler((req, reply) => {
        const urlPath = req.url.split('?')[0]!;
        // Only extensionless GETs are client-side routes → serve the SPA shell.
        // A missing asset (has an extension) must 404, never fall back to
        // index.html — otherwise the browser gets HTML for a .js/.css request.
        if (req.method === 'GET' && !urlPath.startsWith('/api') && path.extname(urlPath) === '') {
          return reply.sendFile('index.html');
        }
        return reply.code(404).send({ error: `Not found: ${req.method} ${req.url}` });
      });
    } else if (typeof config.serveWeb === 'string') {
      app.log.warn(`serveWeb: no index.html in ${webDist} — run \`npm --prefix web run build\`.`);
    }
  }

  return app;
}

/** Build and start the server, listening on the configured host/port. */
export async function startServer(config: ServerConfig, deps: ServerDeps = {}): Promise<FastifyInstance> {
  const app = createServer(config, deps);
  await app.listen({ host: config.host ?? '127.0.0.1', port: config.port ?? 4000 });
  return app;
}
