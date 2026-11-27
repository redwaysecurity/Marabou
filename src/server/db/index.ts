import { drizzle, type PostgresJsDatabase } from 'drizzle-orm/postgres-js';
import postgres from 'postgres';
import * as schema from './schema.js';

export type Database = PostgresJsDatabase<typeof schema>;

/** Open a Drizzle client over postgres.js. Caller owns the lifecycle. */
export function createDb(databaseUrl: string): { db: Database; close: () => Promise<void> } {
  // Abort a runaway query so it can't pin a pool slot forever. Generous by
  // default (some list queries are still unoptimized); tune via env.
  const statementTimeoutMs = Number(process.env.MARABOU_DB_STATEMENT_TIMEOUT_MS ?? 60_000);
  const client = postgres(databaseUrl, {
    max: 10,
    idle_timeout: 30, // release idle connections after 30s
    max_lifetime: 60 * 30, // recycle a connection after 30 min
    connect_timeout: 10, // fail fast if the DB is unreachable
    connection: { statement_timeout: statementTimeoutMs },
  });
  const db = drizzle(client, { schema });
  return { db, close: () => client.end() };
}

export { schema };
