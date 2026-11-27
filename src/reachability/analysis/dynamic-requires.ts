import { promises as fs } from 'node:fs';
import { parse } from '@babel/parser';
import type { Node } from '@babel/types';
import type { LocationJSON } from '../jelly/types.js';
import { isRelativeDynamicSpecifier, traverse } from './import-extract.js';

const BABEL_PLUGINS = ['jsx', 'typescript'] as const;

export interface DynamicLoadClassification {
  /** Sites whose specifier could resolve an EXTERNAL (node_modules) package. */
  externalCapable: number;
  /** Sites whose specifier is relative (`./`, `../`) → local files only. */
  local: number;
}

/** Split a `"<path>:<line>:<col>"` location into path + 1-based line. */
function parseLoc(loc: LocationJSON): { file: string; line: number } | undefined {
  const m = /^(.*):(\d+):(\d+)$/.exec(loc);
  return m && m[1] ? { file: m[1], line: Number(m[2]) } : undefined;
}

/**
 * Classify dynamic module-load sites (Jelly `Unhandled 'require'`/`'import'`) by
 * REACH. A dynamic `require('./' + x)` / `` require(`./${x}`) `` can only resolve
 * to a LOCAL file — it can never load an external node_modules package, so it
 * must NOT block a package's `not-reachable`. Any other dynamic specifier
 * (bare/computed) COULD load an external package and counts as external-capable.
 * Anything we cannot read/parse/match is counted external-capable (conservative,
 * preserving the over-approximation contract).
 */
export async function classifyDynamicLoadSites(
  sites: LocationJSON[],
): Promise<DynamicLoadClassification> {
  if (sites.length === 0) return { externalCapable: 0, local: 0 };

  const linesByFile = new Map<string, Set<number>>();
  let externalCapableUnparsed = 0;
  for (const site of sites) {
    const p = parseLoc(site);
    // An unparseable location cannot be classified, so it counts as able to load an
    // external package — the conservative side of the ambiguity gate (it can only
    // withhold `not-reachable`, never manufacture it).
    if (!p) {
      externalCapableUnparsed++;
      continue;
    }
    let set = linesByFile.get(p.file);
    if (!set) linesByFile.set(p.file, (set = new Set()));
    set.add(p.line);
  }

  let externalCapable = externalCapableUnparsed;
  let local = 0;
  for (const [file, lines] of linesByFile) {
    let code: string;
    try {
      code = await fs.readFile(file, 'utf8');
    } catch {
      externalCapable += lines.size; // unreadable → conservative
      continue;
    }
    let ast: unknown;
    try {
      ast = parse(code, { sourceType: 'unambiguous', errorRecovery: true, plugins: [...BABEL_PLUGINS] });
    } catch {
      externalCapable += lines.size;
      continue;
    }
    const matched = new Set<number>();
    traverse(ast, {
      CallExpression(path: { node: Node }) {
        const node = path.node as Extract<Node, { type: 'CallExpression' }>;
        const line = node.loc?.start.line;
        if (line == null || !lines.has(line)) return;
        const callee = node.callee;
        const isRequire = callee.type === 'Identifier' && callee.name === 'require';
        const isImport = callee.type === 'Import';
        if (!isRequire && !isImport) return;
        const arg = node.arguments[0];
        // A string-literal specifier is static (Jelly would have resolved it);
        // only non-literal args are the dynamic ones we're classifying.
        if (!arg || arg.type === 'StringLiteral' || arg.type === 'SpreadElement') return;
        matched.add(line);
        if (isRelativeDynamicSpecifier(arg as Node)) local++;
        else externalCapable++;
      },
    });
    // Flagged lines we couldn't tie to a parsed dynamic call → conservative.
    for (const ln of lines) if (!matched.has(ln)) externalCapable++;
  }
  return { externalCapable, local };
}
