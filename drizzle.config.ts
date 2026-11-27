import { defineConfig } from 'drizzle-kit';

/** Drizzle Kit config: generates + applies migrations for the platform DB.
 * DATABASE_URL points at the Postgres from docker-compose by default. */
export default defineConfig({
  schema: './src/server/db/schema.ts',
  out: './drizzle',
  dialect: 'postgresql',
  dbCredentials: {
    url: process.env.DATABASE_URL ?? 'postgres://marabou:marabou@localhost:5432/marabou',
  },
});
