import { createRequire } from 'node:module';
import { existsSync } from 'node:fs';
import { JellyError } from '../../core/index.js';

/** How to spawn Jelly: an executable plus fixed leading args. */
export interface JellyInvocation {
  command: string;
  prefixArgs: string[];
  /** Human description of how Jelly was located (for logs). */
  source: string;
}

const require = createRequire(import.meta.url);

/**
 * Locate the Jelly CLI. Resolution order:
 *   1. explicit `jellyBin` (flag) — a path to jelly's main.js or a launcher.
 *   2. `JELLY_BIN` environment variable.
 *   3. the `@cs-au-dk/jelly` package resolved from node_modules (run via node).
 *   4. `jelly` on PATH.
 *
 * Throws JellyError with install guidance if none resolve.
 */
export function locateJelly(jellyBin?: string): JellyInvocation {
  const explicit = jellyBin ?? process.env.JELLY_BIN;
  if (explicit) {
    if (!existsSync(explicit)) {
      throw new JellyError(
        `Jelly binary not found at "${explicit}".`,
        'Check --jelly-bin / JELLY_BIN points to jelly\'s lib/main.js or launcher.',
      );
    }
    // A .js script is run through node; anything else is treated as an executable.
    return explicit.endsWith('.js')
      ? { command: process.execPath, prefixArgs: [explicit], source: `explicit:${explicit}` }
      : { command: explicit, prefixArgs: [], source: `explicit:${explicit}` };
  }

  // Resolve the installed package's bin entry and run it with the current node.
  try {
    const pkgJsonPath = require.resolve('@cs-au-dk/jelly/package.json');
    const pkg = require('@cs-au-dk/jelly/package.json') as { bin?: Record<string, string> };
    const binRel = pkg.bin?.jelly;
    if (binRel) {
      const binPath = new URL(binRel, `file://${pkgJsonPath}`).pathname;
      if (existsSync(binPath)) {
        return { command: process.execPath, prefixArgs: [binPath], source: 'node_modules' };
      }
    }
  } catch {
    /* not installed locally; fall through to PATH */
  }

  // Fall back to a `jelly` on PATH. We can't easily verify existence portably;
  // a spawn failure later is converted to a JellyError with guidance.
  return { command: 'jelly', prefixArgs: [], source: 'PATH' };
}
