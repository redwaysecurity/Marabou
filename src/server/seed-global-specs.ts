import { createHash } from 'node:crypto';
import { readFile, readdir } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { VulnerableFunctionSpec } from '../reachability/index.js';
import type { ProjectSpecRow, Repo } from './repo.js';
import { parseSpecsContent } from './project-specs.js';

/** Resolve the bundled `examples/` dir relative to this module (src or dist). */
function examplesDir(): string {
  const here = path.dirname(fileURLToPath(import.meta.url)); // src/server or dist/server
  return path.resolve(here, '../../examples');
}

/**
 * The curated specs that ship WITH the tool — every `.yaml`/`.yml` under
 * `examples/`, seeded into the global library ("internal repository") on first
 * start. Glob-based so it stays correct as specs are added/renamed.
 *
 * It used to match `CVE-*.yaml` only, which silently left out every advisory
 * without a CVE id (the `GHSA-*.yaml` specs) — so the web's global library was a
 * strict subset of what `marabou reachability --specs examples` loads. Matching
 * the extension, like `loadSpecsFromPath` does, keeps the two surfaces equal.
 */
async function seedFiles(dir: string): Promise<string[]> {
  const entries = await readdir(dir);
  return entries.filter((f) => /\.ya?ml$/i.test(f)).sort();
}

/** Every spec the bundled files parse to, plus the files that did not parse. */
async function loadBundledSpecs(
  log: (msg: string) => void,
  what: string,
): Promise<{ specs: VulnerableFunctionSpec[]; skippedFiles: string[] }> {
  const dir = examplesDir();
  const specs: VulnerableFunctionSpec[] = [];
  const skippedFiles: string[] = [];
  for (const file of await seedFiles(dir)) {
    try {
      specs.push(...parseSpecsContent(await readFile(path.join(dir, file), 'utf8')));
    } catch (err) {
      skippedFiles.push(file);
      log(`${what}: skipped ${file} — ${(err as Error).message}`);
    }
  }
  return { specs, skippedFiles };
}

/**
 * Seed the global specs library from the bundled curated specs — but ONLY when
 * it is empty, so it never clobbers the user's edits/uploads. Idempotent and
 * best-effort: a parse/read failure for one file is logged and skipped, never
 * fatal to server startup. Bringing a POPULATED library up to date with the
 * bundled files is `syncGlobalSpecs`, an explicit action.
 */
export async function seedGlobalSpecs(
  repo: Repo,
  log: (msg: string) => void = () => {},
): Promise<number> {
  // listGlobalSpecs, not getGlobalSpecs: a library whose specs are all DISABLED is
  // not empty, and re-seeding it would overwrite the user's edits.
  const existing = await repo.listGlobalSpecs();
  if (existing.length > 0) return 0;

  const { specs } = await loadBundledSpecs(log, 'seed');
  const imported = specs.length > 0 ? await repo.upsertGlobalSpecs(specs, 'uploaded') : 0;
  if (imported > 0) log(`seeded ${imported} curated spec(s) into the global library`);
  return imported;
}

const canonical = (v: unknown): unknown =>
  Array.isArray(v)
    ? v.map(canonical)
    : v && typeof v === 'object'
      ? Object.fromEntries(
          Object.keys(v as object)
            .sort()
            .map((k) => [k, canonical((v as Record<string, unknown>)[k])]),
        )
      : v;

/**
 * Content hash of a spec — keys sorted at every depth, `undefined` dropped as
 * JSON does — so a bundled spec and the jsonb row it was stored as hash the
 * same, and two specs differ only when something that reaches analysis or the
 * UI differs.
 */
export function specDigest(spec: VulnerableFunctionSpec): string {
  return createHash('sha256').update(JSON.stringify(canonical(spec))).digest('hex');
}

/** What `syncGlobalSpecs` did, keyed `package::advisoryId`. */
export interface SpecSyncResult {
  /** Bundled specs the library did not have. */
  added: string[];
  /** Library rows whose content differed from the bundled spec; the bundled text now stands. */
  updated: string[];
  unchanged: number;
  /** The subset of `updated` whose row the user had edited in the library (`source: 'edited'`) — that edit is gone. */
  overwroteEdited: string[];
  /** Bundled files that did not parse and were left out. */
  skippedFiles: string[];
}

/**
 * Bring the global library up to date with the bundled `examples/`: the seed
 * runs only on an EMPTY library, so a spec added or corrected in the repo is
 * otherwise never picked up by a running install — the corpus runs of
 * 2026-12-02 analysed with a stale postcss/nanoid spec for that reason. Upserts
 * every bundled spec that is missing or whose content hash differs from the
 * library row; a row that matches is not touched (its `updatedAt` stays), and
 * `enabled` is never changed (the upsert leaves it alone). Library-only rows —
 * the user's own uploads — are kept. Explicit, never run at startup.
 */
export async function syncGlobalSpecs(
  repo: Repo,
  log: (msg: string) => void = () => {},
): Promise<SpecSyncResult> {
  const { specs, skippedFiles } = await loadBundledSpecs(log, 'specs-sync');
  const rows = new Map<string, ProjectSpecRow>(
    (await repo.listGlobalSpecs()).map((r) => [`${r.package}::${r.advisoryId}`, r]),
  );
  const result: SpecSyncResult = { added: [], updated: [], unchanged: 0, overwroteEdited: [], skippedFiles };
  const toUpsert: VulnerableFunctionSpec[] = [];
  for (const spec of specs) {
    const key = `${spec.package}::${spec.advisoryId}`;
    const row = rows.get(key);
    if (!row) {
      result.added.push(key);
      toUpsert.push(spec);
    } else if (specDigest(row.spec) !== specDigest(spec)) {
      result.updated.push(key);
      if (row.source === 'edited') result.overwroteEdited.push(key);
      toUpsert.push(spec);
    } else {
      result.unchanged += 1;
    }
  }
  if (toUpsert.length > 0) await repo.upsertGlobalSpecs(toUpsert, 'uploaded');
  log(
    `specs-sync: ${result.added.length} added, ${result.updated.length} updated` +
      (result.overwroteEdited.length ? ` (${result.overwroteEdited.length} edited row(s) overwritten)` : '') +
      `, ${result.unchanged} unchanged`,
  );
  return result;
}
