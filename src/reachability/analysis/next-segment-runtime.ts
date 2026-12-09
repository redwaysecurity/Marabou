import { parse } from '@babel/parser';

/**
 * The RUNTIME a Next.js file selects, read from the AST.
 *
 * A route segment (or a Pages API route) picks its runtime with an EXPORT:
 *
 *   export const runtime = 'edge';                 // App Router segment config
 *   export const config = { runtime: 'edge' };     // Pages Router API route
 *
 * It used to be a text match (`runtime = 'edge'`), which a COMMENT satisfies —
 * "No `runtime = 'edge'`: this handler runs on Node" read as an Edge route and
 * turned a Node `ImageResponse` advisory not-exposed (second corpus,
 * GHSA-vcvr-r3jv-pc5j). Only a top-level export counts; a comment, a string, a
 * local variable or a property of some other object never does.
 */
export type SegmentRuntime =
  | { kind: 'absent' }
  /** `'edge'` / `'experimental-edge'`. */
  | { kind: 'edge'; line: number }
  /** Any other literal (`'nodejs'`). */
  | { kind: 'node'; line: number }
  /** Exported, but not a string literal (`process.env.RT`, a variable, a ternary). */
  | { kind: 'non-literal'; line: number }
  /** The file mentions `runtime` and could not be parsed: nothing can be said. */
  | { kind: 'unparsed' };

const cache = new Map<string, SegmentRuntime>();

function unwrap(n: any): any {
  let x = n;
  while (x && (x.type === 'TSAsExpression' || x.type === 'TSSatisfiesExpression' || x.type === 'TSNonNullExpression' || x.type === 'ParenthesizedExpression')) x = x.expression;
  return x;
}

function classify(init: any, line: number): SegmentRuntime {
  const v = unwrap(init);
  const text = v?.type === 'StringLiteral' ? v.value : v?.type === 'TemplateLiteral' && v.expressions.length === 0 ? v.quasis[0]?.value.cooked : undefined;
  if (typeof text !== 'string') return { kind: 'non-literal', line };
  return text === 'edge' || text === 'experimental-edge' ? { kind: 'edge', line } : { kind: 'node', line };
}

export function segmentRuntime(text: string): SegmentRuntime {
  if (!/\bruntime\b/.test(text)) return { kind: 'absent' }; // cheap pre-filter: nothing to parse for
  const hit = cache.get(text);
  if (hit) return hit;
  let out: SegmentRuntime = { kind: 'absent' };
  try {
    const ast = parse(text, { sourceType: 'unambiguous', errorRecovery: true, plugins: ['typescript', 'jsx'] });
    const body: any[] = ast.program.body;
    // Top-level `const x = …` bindings, for `export { runtime }` and `export const runtime = x`.
    const locals = new Map<string, any>();
    for (const st of body) {
      const decl = st.type === 'ExportNamedDeclaration' ? st.declaration : st;
      if (decl?.type === 'VariableDeclaration') for (const d of decl.declarations) if (d.id?.type === 'Identifier') locals.set(d.id.name, d);
    }
    const fromDeclarator = (d: any): SegmentRuntime | undefined => {
      const line = d.loc?.start.line ?? 0;
      if (d.id?.type !== 'Identifier') return undefined;
      if (d.id.name === 'runtime') return classify(d.init, line);
      if (d.id.name === 'config') {
        const obj = unwrap(d.init);
        if (obj?.type !== 'ObjectExpression') return undefined;
        for (const p of obj.properties) {
          if (p.type === 'SpreadElement') return { kind: 'non-literal', line };
          const key = p.key?.type === 'Identifier' ? p.key.name : p.key?.type === 'StringLiteral' ? p.key.value : undefined;
          if (key === 'runtime' && !p.computed) return p.type === 'ObjectProperty' ? classify(p.value, p.loc?.start.line ?? line) : { kind: 'non-literal', line };
        }
      }
      return undefined;
    };
    for (const st of body) {
      if (st.type !== 'ExportNamedDeclaration') continue;
      if (st.declaration?.type === 'VariableDeclaration') {
        for (const d of st.declaration.declarations) {
          const r = fromDeclarator(d);
          if (r) out = out.kind === 'edge' ? out : r;
        }
      }
      // `const runtime = 'edge'; export { runtime };` / `export { rt as runtime }`
      for (const sp of st.specifiers ?? []) {
        const exported = sp.exported?.type === 'Identifier' ? sp.exported.name : sp.exported?.value;
        if (exported !== 'runtime' && exported !== 'config') continue;
        if (st.source) out = { kind: 'non-literal', line: st.loc?.start.line ?? 0 }; // re-exported from another module
        else {
          const d = sp.local?.type === 'Identifier' ? locals.get(sp.local.name) : undefined;
          const r = d ? fromDeclarator({ ...d, id: { type: 'Identifier', name: exported } }) : ({ kind: 'non-literal', line: st.loc?.start.line ?? 0 } as SegmentRuntime);
          if (r) out = out.kind === 'edge' ? out : r;
        }
      }
    }
  } catch {
    out = { kind: 'unparsed' };
  }
  cache.set(text, out);
  if (cache.size > 5000) cache.clear();
  return out;
}

export const isEdge = (text: string): boolean => segmentRuntime(text).kind === 'edge';
/** The runtime could be Edge but is not readable: a computed export, or a file that does not parse. */
export const runtimeUndecided = (text: string): boolean => ['non-literal', 'unparsed'].includes(segmentRuntime(text).kind);
