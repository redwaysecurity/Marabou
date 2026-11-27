import { readFile, readdir } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Repo } from './repo.js';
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

/**
 * Seed the global specs library from the bundled curated specs — but ONLY when
 * it is empty, so it never clobbers the user's edits/uploads. Idempotent and
 * best-effort: a parse/read failure for one file is logged and skipped, never
 * fatal to server startup.
 */
export async function seedGlobalSpecs(
  repo: Repo,
  log: (msg: string) => void = () => {},
): Promise<number> {
  // listGlobalSpecs, not getGlobalSpecs: a library whose specs are all DISABLED is
  // not empty, and re-seeding it would overwrite the user's edits.
  const existing = await repo.listGlobalSpecs();
  if (existing.length > 0) return 0;

  const dir = examplesDir();
  let imported = 0;
  for (const file of await seedFiles(dir)) {
    try {
      const content = await readFile(path.join(dir, file), 'utf8');
      const specs = parseSpecsContent(content);
      imported += await repo.upsertGlobalSpecs(specs, 'uploaded');
    } catch (err) {
      log(`seed: skipped ${file} — ${(err as Error).message}`);
    }
  }
  if (imported > 0) log(`seeded ${imported} curated spec(s) into the global library`);
  return imported;
}
