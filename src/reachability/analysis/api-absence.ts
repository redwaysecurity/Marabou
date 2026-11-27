import { specPatterns, type VulnerableFunctionSpec } from '../spec/schema.js';
import { APP_FILES, type ApiUsageIndex } from './api-usage-probe.js';

/**
 * The API-ABSENCE proof: the second — and only other — sound source of
 * `not-reachable`, one level below the load-closure proof.
 *
 * The load-closure proof answers "can this PACKAGE load at all?". When it can,
 * and Jelly saw no call of the vulnerable API, the verdict used to stop at
 * `unknown` (`loaded-no-match`), because Jelly's call graph is unsound and a
 * missing match proves nothing. But the question "can this METHOD be called?"
 * has a static answer of its own: a method is invoked by NAME, and the name
 * has to be spelled somewhere in code that can run — as a property access, an
 * object or destructuring key, an import specifier, or a string that becomes
 * a key. The load closure is a superset of the code that can run. So if the
 * closure is bounded and the name is spelled in none of its files outside the
 * package itself, nothing can call it. The package's own files are excluded
 * because they DEFINE the method (and call it internally); an internal call is
 * only ever a consequence of an app-level call, which would have been spelled.
 *
 * What defeats it, and is therefore a blocker: dynamic dispatch (`obj[k]()`),
 * `eval`/`new Function` in a file that imports the package, an unbounded
 * closure, and a pattern that does not end in a member name (`call <pkg>`,
 * `**`, a call result) — those are simply not applicable.
 *
 * Presentation of the evidence matters as much as the verdict: the reason
 * names the members and the file count, and a BLOCKED proof names the file
 * that spelled the name, so the reader can check either claim in seconds.
 */
export type ApiAbsenceResult =
  | { kind: 'proven'; names: string[]; filesScanned: number }
  | { kind: 'blocked'; names: string[]; blocker: string }
  | { kind: 'not-applicable'; why: string };

const IDENT = /^[A-Za-z_$][\w$]*$/;

/**
 * The last member name of an access-path pattern, or `undefined` when the
 * pattern does not end in one. `call <joi>**.rename` → `rename`;
 * `call <joi>.default.object().rename` → `rename`; `read <x>.y [1,]` → `y`;
 * `call <pkg>` / `call <pkg>.f()` / `call <pkg>**` / `import <pkg>` → none.
 */
export function terminalMember(pattern: string): string | undefined {
  let p = pattern.trim();
  // The detection kind (`call`, `callR`, `read`, `write`, `import`, `component`).
  const kind = /^(\w+)\s+/.exec(p);
  if (!kind) return undefined;
  if (kind[1]!.toLowerCase() === 'import' || kind[1]!.toLowerCase() === 'component') return undefined;
  p = p.slice(kind[0].length).trim();
  // Trailing filters: ` [2,]`, ` 0: string`, …  — anything after the path.
  const closeGlob = p.indexOf('>');
  if (closeGlob < 0) return undefined;
  const pathEnd = p.slice(closeGlob + 1).search(/\s/);
  const accessPath = pathEnd < 0 ? p : p.slice(0, closeGlob + 1 + pathEnd);
  const dot = accessPath.lastIndexOf('.');
  if (dot < 0) return undefined;
  const last = accessPath.slice(dot + 1);
  return IDENT.test(last) ? last : undefined;
}

/** The terminal members of ALL patterns, or `undefined` if any pattern has none. */
export function terminalMembers(patterns: string[]): string[] | undefined {
  const out = new Set<string>();
  for (const p of patterns) {
    const m = terminalMember(p);
    if (!m) return undefined;
    out.add(m);
  }
  return [...out];
}

/** Run the proof for one spec against the closure's probe. */
export function proveApiAbsent(spec: VulnerableFunctionSpec, usage: ApiUsageIndex | undefined, bounded: boolean): ApiAbsenceResult {
  const names = terminalMembers(specPatterns(spec));
  if (!names) return { kind: 'not-applicable', why: 'a pattern does not end in a member name' };
  if (!usage) return { kind: 'not-applicable', why: 'no API-usage probe was collected' };
  if (!bounded) return { kind: 'not-applicable', why: 'the load closure is unbounded' };
  for (const name of names) {
    const byPkg = usage.names[name];
    if (!byPkg) continue;
    for (const [owner, occ] of Object.entries(byPkg)) {
      if (owner === spec.package) continue; // the package defines (and may call) its own API
      const where = owner === APP_FILES ? 'the app' : owner;
      const file = occ.files[0];
      return {
        kind: 'blocked',
        names,
        blocker: `\`${name}\` is spelled in ${where}${file ? ` (${file}${occ.count > 1 ? `, +${occ.count - 1} more` : ''})` : ''}`,
      };
    }
  }
  const dyn = usage.dynamicDispatch[spec.package];
  if (dyn && dyn.count > 0) {
    return {
      kind: 'blocked',
      names,
      blocker: `a file that imports "${spec.package}" calls a method by a computed name or uses eval (${dyn.files[0] ?? '?'}${dyn.count > 1 ? `, +${dyn.count - 1} more` : ''})`,
    };
  }
  return { kind: 'proven', names, filesScanned: usage.filesScanned };
}

/** The probe to request from the load closure for a run's specs. */
export function apiProbeFor(specs: Iterable<VulnerableFunctionSpec>): { packages: Set<string>; names: Set<string> } {
  const packages = new Set<string>();
  const names = new Set<string>();
  for (const spec of specs) {
    const members = terminalMembers(specPatterns(spec));
    if (!members) continue;
    packages.add(spec.package);
    for (const m of members) names.add(m);
  }
  return { packages, names };
}
