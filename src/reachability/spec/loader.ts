import { promises as fs } from 'node:fs';
import path from 'node:path';
import { parse as parseYaml } from 'yaml';
import { MarabouError } from '../../core/index.js';
import { logger } from '../../util/logger.js';
import { specFileSchema, type VulnerableFunctionSpec } from './schema.js';

/** Raised when a spec file is missing or invalid. */
export class SpecError extends MarabouError {}

/**
 * Load specs from a FILE or a DIRECTORY. A directory loads every `.yaml`/`.yml`/
 * `.json` spec in it (tolerant per-file: a file that fails to parse is skipped
 * with a warning, never fatal — so a curated spec folder with a stray file still
 * works). Throws only when the path is unreadable or yields zero valid specs.
 */
export async function loadSpecsFromPath(specPath: string): Promise<VulnerableFunctionSpec[]> {
  let stat;
  try {
    stat = await fs.stat(specPath);
  } catch (err) {
    throw new SpecError(
      `Cannot read specs path: ${specPath}`,
      'Pass an existing spec file or directory via --specs.',
      { cause: err },
    );
  }
  if (!stat.isDirectory()) return loadSpecs(specPath);

  const files = (await fs.readdir(specPath)).filter((f) => /\.(ya?ml|json)$/i.test(f)).sort();
  const all: VulnerableFunctionSpec[] = [];
  const errors: string[] = [];
  for (const f of files) {
    try {
      all.push(...(await loadSpecs(path.join(specPath, f))));
    } catch (err) {
      errors.push(`${f}: ${(err as Error).message.split('\n')[0]}`);
    }
  }
  if (errors.length > 0) {
    logger.warn(`specs: skipped ${errors.length} unparseable file(s) in ${specPath}`);
  }
  if (all.length === 0) {
    throw new SpecError(
      `No valid specs found in directory: ${specPath}`,
      files.length === 0
        ? 'The directory has no .yaml/.yml/.json spec files.'
        : `All spec files failed to parse:\n${errors.join('\n')}`,
    );
  }
  return all;
}

/**
 * Load and validate a vulnerable-function spec file. Accepts YAML or JSON
 * (detected by extension; `.yaml`/`.yml` → YAML, otherwise parsed as YAML which
 * is a JSON superset, so `.json` works too).
 */
export async function loadSpecs(specPath: string): Promise<VulnerableFunctionSpec[]> {
  let raw: string;
  try {
    raw = await fs.readFile(specPath, 'utf8');
  } catch (err) {
    throw new SpecError(
      `Cannot read spec file: ${specPath}`,
      'Pass an existing YAML or JSON spec file via --specs.',
      { cause: err },
    );
  }

  let data: unknown;
  try {
    // `yaml` parses both YAML and JSON.
    data = parseYaml(raw);
  } catch (err) {
    throw new SpecError(
      `Spec file ${path.basename(specPath)} is not valid YAML/JSON: ${(err as Error).message}`,
      undefined,
      { cause: err },
    );
  }

  const result = specFileSchema.safeParse(data);
  if (!result.success) {
    const issues = result.error.issues
      .map((i) => `  - ${i.path.join('.') || '(root)'}: ${i.message}`)
      .join('\n');
    throw new SpecError(
      `Spec file ${path.basename(specPath)} failed validation:\n${issues}`,
      'Each entry needs: advisoryId, package, versionRange, apiPattern.',
    );
  }
  return result.data;
}
