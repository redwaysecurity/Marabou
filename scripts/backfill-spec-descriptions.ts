/**
 * Backfill the `description` field on stored specs (global + per-project) from
 * the OSV advisory `details` — the full CVE/advisory prose the "inspect" card
 * shows. Fetches OSV fresh (network, NO cache) so it works even when the local
 * OSV cache holds older detail-less entries.
 *
 * Idempotent and non-destructive: only fills specs that have NO description yet
 * (a hand-curated `description` is never overwritten), and only when OSV
 * actually returns details for that advisory.
 *
 * Run:  npx tsx scripts/backfill-spec-descriptions.ts
 *       DATABASE_URL=… npx tsx scripts/backfill-spec-descriptions.ts
 *       npx tsx scripts/backfill-spec-descriptions.ts --dry-run
 */
import { eq } from 'drizzle-orm';
import { createDb } from '../src/server/db/index.js';
import { globalSpecs, projectSpecs } from '../src/server/db/schema.js';
import { OsvClient } from '../src/inventory/osv/client.js';
import type { VulnerableFunctionSpec } from '../src/reachability/spec/schema.js';

const DEFAULT_URL = 'postgres://marabou:marabou@localhost:5432/marabou';

async function main(): Promise<void> {
  const dryRun = process.argv.includes('--dry-run');
  const url = process.env.DATABASE_URL ?? DEFAULT_URL;
  const { db, close } = createDb(url);
  const osv = new OsvClient(); // network-only (no cache) — always fetches details
  // Memoize OSV lookups so an advisory shared across specs is fetched once.
  const detailsById = new Map<string, string | null>();

  async function detailsFor(advisoryId: string): Promise<string | null> {
    if (detailsById.has(advisoryId)) return detailsById.get(advisoryId)!;
    let details: string | null = null;
    try {
      const v = await osv.getVuln(advisoryId);
      details = v.details ?? null;
    } catch (err) {
      console.error(`  ! OSV lookup failed for ${advisoryId}: ${(err as Error).message}`);
    }
    detailsById.set(advisoryId, details);
    return details;
  }

  let scanned = 0;
  let updated = 0;
  let skippedHasDesc = 0;
  let skippedNoDetails = 0;

  // Both stores share the same row shape (id, advisoryId, spec jsonb).
  for (const [label, table] of [
    ['global', globalSpecs],
    ['project', projectSpecs],
  ] as const) {
    const rows = await db.select().from(table);
    console.error(`\n${label} specs: ${rows.length}`);
    for (const row of rows) {
      scanned++;
      const spec = row.spec as VulnerableFunctionSpec;
      if (spec.description && spec.description.trim().length > 0) {
        skippedHasDesc++;
        continue;
      }
      const details = await detailsFor(row.advisoryId);
      if (!details) {
        skippedNoDetails++;
        continue;
      }
      const next: VulnerableFunctionSpec = { ...spec, description: details };
      if (dryRun) {
        console.error(`  ~ would set description on ${label} ${spec.package} ${row.advisoryId} (${details.length} chars)`);
      } else {
        await db.update(table).set({ spec: next, updatedAt: new Date() }).where(eq(table.id, row.id));
        console.error(`  + ${label} ${spec.package} ${row.advisoryId} (${details.length} chars)`);
      }
      updated++;
    }
  }

  console.error(
    `\nDone. scanned=${scanned} ${dryRun ? 'would-update' : 'updated'}=${updated} ` +
      `kept(has-description)=${skippedHasDesc} skipped(no-osv-details)=${skippedNoDetails}`,
  );
  await close();
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
