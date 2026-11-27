import YAML from 'yaml';
import { MarabouError, type InventoryReport } from '../core/index.js';
import {
  specFileSchema,
  vulnerableFunctionSpecSchema,
  type VulnerableFunctionSpec,
} from '../reachability/index.js';
import { coarseSpecsForDep } from './candidates.js';

/**
 * Parse an uploaded specs document (YAML or JSON — JSON is valid YAML) and
 * validate it against the spec schema. Throws a MarabouError listing the
 * problems so the UI can show them.
 */
export function parseSpecsContent(text: string): VulnerableFunctionSpec[] {
  let data: unknown;
  try {
    data = YAML.parse(text);
  } catch (e) {
    throw new MarabouError(`Could not parse the spec file: ${(e as Error).message}`, 'Provide valid YAML or JSON.');
  }
  const result = specFileSchema.safeParse(data);
  if (!result.success) {
    const issues = result.error.issues.map((i) => `${i.path.join('.') || '(root)'}: ${i.message}`).join('; ');
    throw new MarabouError(`Invalid spec file: ${issues}`);
  }
  return result.data;
}

/** Validate a single edited spec object. */
export function parseSingleSpec(value: unknown): VulnerableFunctionSpec {
  const result = vulnerableFunctionSpecSchema.safeParse(value);
  if (!result.success) {
    const issues = result.error.issues.map((i) => `${i.path.join('.') || '(root)'}: ${i.message}`).join('; ');
    throw new MarabouError(`Invalid spec: ${issues}`);
  }
  return result.data;
}

/**
 * Generate coarse (package-level) specs for every OSV-flagged dependency in a
 * scan — one per advisory, matching any import of the package. These are a
 * starting point the user can refine to the vulnerable function.
 */
export function generateCoarseSpecs(inventory: InventoryReport): VulnerableFunctionSpec[] {
  const out: VulnerableFunctionSpec[] = [];
  for (const dep of inventory.dependencies) {
    if (dep.vulnerabilities.length === 0) continue;
    out.push(...coarseSpecsForDep(dep));
  }
  return out;
}
