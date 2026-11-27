/**
 * Standalone server entry (for `npm run serve`). Reads configuration from the
 * environment; the `marabou serve` CLI subcommand is the richer, flag-driven
 * front door. Logs go to stderr via Fastify's logger — the CLI's
 * stdout=report contract is untouched (this process emits no report to stdout).
 */
import { startServer } from './index.js';
import { logger } from '../util/logger.js';
import { resolveConcurrency } from '../util/concurrency.js';
import { pruneScanLogs } from './scan-logs.js';
import { applyResourcePolicy } from '../util/resource-policy.js';

// FIRST: the memory policy. `scripts/marabou.sh` exports the caps, but `npm run
// serve` (and any other launcher) does not — and without them every forked worker
// runs under Node's host-derived default (~4 GB on a 16 GB machine) with nothing
// said about it, until a large app aborts with "Reached heap limit" and the UI can
// only report a failed analysis. Shared with the CLI (`applyResourcePolicy`) so the
// two surfaces cannot drift apart again; `supervisor` because this process only
// FORKS analyses — its own heap never holds one, so it needs no re-exec.
//
// Must precede `resolveConcurrency()`, which sizes the worker pool from these very
// values (the interpreter's budget is ADDED to the Jelly tree's).
const policy = applyResourcePolicy('supervisor');
if (policy.heapMb !== undefined) logger.info(`Analysis heap cap: ${policy.heapMb} MB per worker.`);
if (policy.approxHeapMb !== undefined)
  logger.info(`Approx interpreter heap cap: ${policy.approxHeapMb} MB.`);

const databaseUrl = process.env.DATABASE_URL;
if (!databaseUrl) {
  logger.error('DATABASE_URL is required (see docker-compose.yml — run `npm run db:up`).');
  process.exit(1);
}

const port = process.env.PORT ? parseInt(process.env.PORT, 10) : 4000;
const host = process.env.HOST ?? '127.0.0.1';
const concurrency = resolveConcurrency();

// Retention backstop. Deleting a SCAN removes its logs explicitly, but deleting
// a PROJECT cascades its analyses away in SQL, where nothing can hook the files.
void pruneScanLogs().catch(() => {});

void startServer({ databaseUrl, port, host, concurrency })
  .then((app) => {
    // A signal must close the server rather than kill it outright: `onClose`
    // cancels the in-flight analyses, and each fork then reaps its Jelly process
    // group. Skipping that is what left `approx` processes reparented to init,
    // still running an hour after the server was stopped.
    let closing = false;
    for (const sig of ['SIGINT', 'SIGTERM'] as const)
      process.on(sig, () => {
        if (closing) return; // a second Ctrl-C should not race the first shutdown
        closing = true;
        logger.info(`Received ${sig} — stopping analyses and shutting down.`);
        void app
          .close()
          .catch((err: unknown) => logger.warn(`Shutdown error: ${(err as Error).message}`))
          .finally(() => process.exit(0));
      });
  })
  .catch((err: unknown) => {
    logger.error((err as Error).message ?? String(err));
    process.exit(1);
  });
