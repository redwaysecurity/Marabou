import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { PGlite } from '@electric-sql/pglite';
import { drizzle } from 'drizzle-orm/pglite';
import { migrate } from 'drizzle-orm/pglite/migrator';
import { DrizzleRepo } from '../../src/server/repo.js';
import type { Database } from '../../src/server/db/index.js';
import * as schema from '../../src/server/db/schema.js';

/**
 * In-process Postgres (pglite) test harness for the REAL `DrizzleRepo` SQL. The
 * unit tests use `FakeRepo` (in-memory JS) which re-implements the aggregation in
 * TypeScript — so it can NOT catch a bug in the actual SQL (a wrong `->>` cast, a
 * broken GROUP BY, a projection dropping a needed column). This runs the same
 * migrations prod uses against a throwaway in-memory Postgres and drives the real
 * DrizzleRepo, so every SQL change is verifiable.
 *
 * pglite is a WASM build of real Postgres (18.x in pglite 0.5) — JSONB, `->>`, enums, transactions,
 * and `gen_random_uuid()` all behave as in production.
 */
const MIGRATIONS = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../drizzle');

export interface TestDb {
  repo: DrizzleRepo;
  db: Database;
  close: () => Promise<void>;
}

/** Fresh migrated in-memory Postgres + a DrizzleRepo over it. Call `close()` after. */
export async function createTestRepo(): Promise<TestDb> {
  const client = new PGlite(); // in-memory, isolated per call
  const db = drizzle(client, { schema });
  await migrate(db, { migrationsFolder: MIGRATIONS });
  // pglite's drizzle DB and postgres-js's differ only in the driver result-type
  // HKT; the query-builder API and SQL are identical, so the repo runs unchanged.
  const repo = new DrizzleRepo(db as unknown as Database);
  return { repo, db: db as unknown as Database, close: () => client.close() };
}
