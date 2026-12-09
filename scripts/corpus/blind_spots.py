#!/usr/bin/env python3
"""Where Marabou is blind on the corpus: inventory (Part 0) and taxonomies of verdict unknowns
(Part 1) and taint unknown/none (Part 2), from one collected web run.

    CORPUS=<corpus dir> python3 -I scripts/corpus/blind_spots.py --out OUTDIR --state STATE.json \
        --report REPORT.json [--reduced web-reduced.json] --dest DIR

OUTDIR/STATE/REPORT are the corpus driver's collected findings, state and checker report
(`out-phaseN`, `state-phaseN.json`, `report-phaseN.json`); `--reduced` maps analysisId to the
DB's analysis_reduced. Writes part0.md, inventory.csv, part1.md, part2.md under DIR.
"""
import argparse, collections, csv, json, os, re, sys

CORPUS = os.environ.get('CORPUS') or sys.exit('set CORPUS=<path to the vulnerability corpus checkout>')

def case_type(c, vj):
    if c['scenario'] == 'version-only': return 'version-only'
    if c['scenario'] == 'build': return 'build'
    if c['build_profile'] == 'next': return 'next'
    if vj.get('expected_taint') == 'no-path': return 'runtime (seeded no-path)'
    return 'runtime'

def template(text):
    if not text: return ''
    t = re.sub(r'`[^`]*`', '`…`', text)
    t = re.sub(r'"[^"]*"', '"…"', t)
    t = re.sub(r'\([^()]*\)', '(…)', t)
    t = re.sub(r'\b\d+\b', 'N', t)
    t = re.sub(r'\s+', ' ', t).strip()
    return t[:150]

def import_level(patterns):
    pats = patterns if isinstance(patterns, list) else [patterns] if patterns else []
    return bool(pats) and not any(str(p).strip().startswith('call ') for p in pats)

def unknown_subcluster(f):
    cause = (f.get('unknownReason') or {}).get('cause') or '-'
    r = f.get('reason') or ''
    if cause == 'loaded-no-match':
        if 'loaded by the framework or build toolchain' in r: return 'loaded-no-match / injected package (force-added, exempt from the API-absence proof)'
        m = re.search(r'could not rule the call out: (.*?)\.\s', r)
        if m:
            b = m.group(1)
            if 'is spelled in' in b: return 'loaded-no-match / blocked: the member name is spelled elsewhere'
            if 'export *' in b or 'wholesale' in b: return 'loaded-no-match / blocked: `export *` re-export'
            if 'computed' in b or 'dynamic' in b or 'eval' in b or 'namespace' in b or 'value' in b: return 'loaded-no-match / blocked: dynamic dispatch or opaque use in an importing file'
            return 'loaded-no-match / blocked: other'
        if import_level(f.get('apiPatterns')): return 'loaded-no-match / import-level spec (no terminal member — proof not applicable)'
        return 'loaded-no-match / proof not applicable (unbounded closure or no probe)'
    if cause in ('reduced-scope', 'framework-internal'):
        if 'only in code not reachable' in r: return f'{cause} / API used only in unreachable dependency code, run reduced'
        if 'never loaded' in r: return f'{cause} / package never loaded, run reduced'
        return f'{cause} / other'
    if cause == 'dynamic-load-possible':
        m = re.search(r'because (.*?) could load anything', r)
        return f'dynamic-load-possible / {template(m.group(1)) if m else "?"}'
    return cause

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', required=True); ap.add_argument('--state', required=True); ap.add_argument('--report', required=True)
    ap.add_argument('--reduced'); ap.add_argument('--dest', required=True)
    a = ap.parse_args()
    os.makedirs(a.dest, exist_ok=True)
    cases = {c['id']: c for c in json.load(open(os.path.join(CORPUS, 'corpus.json')))['cases']}
    st = json.load(open(a.state)); rep = {e['id']: e for e in json.load(open(a.report))}
    reduced = json.load(open(a.reduced)) if a.reduced else {}
    rows = []
    for cid, s in st.items():
        d = os.path.join(a.out, cid)
        if not os.path.isdir(d): continue
        c = cases[cid]; vj = json.load(open(os.path.join(CORPUS, c['path'], 'vulnerability.json')))
        ctype = case_type(c, vj)
        targets = {f['advisoryId'] for f in rep.get(cid, {}).get('findings', []) if f.get('target')}
        for fn in os.listdir(d):
            if not fn.endswith('.finding.json'): continue
            f = json.load(open(os.path.join(d, fn))); t = f.get('taint') or {}; js = f.get('jellyStats') or {}
            ur = f.get('unknownReason') or {}
            rows.append({
                'case': cid, 'type': ctype, 'package': f['package'], 'advisory': f['advisoryId'], 'target': f['advisoryId'] in targets,
                'verdict': f['verdict'], 'cause': ur.get('cause') or '', 'subcluster': unknown_subcluster(f) if f['verdict'] == 'unknown' else '',
                'taint': t.get('status') or 'none', 'taintReason': template(t.get('reason')), 'sources': len(t.get('sources') or []), 'sinks': len(t.get('sinks') or []),
                'reduced': reduced.get(f.get('analysisId')), 'truncated': bool(js.get('truncated')), 'approxDropped': bool(js.get('approxDropped')),
                'informational': bool(f.get('informational')), 'importLevel': import_level(f.get('apiPatterns')), 'reasonTemplate': template(f.get('reason')),
                'reason': f.get('reason') or '', 'nextStep': ur.get('nextStep') or '',
            })
    with open(os.path.join(a.dest, 'inventory.csv'), 'w', newline='') as fh:
        w = csv.DictWriter(fh, fieldnames=[k for k in rows[0] if k not in ('reason', 'nextStep')]); w.writeheader()
        for r in rows: w.writerow({k: r[k] for k in w.fieldnames})
    def count(sel, key): return collections.Counter(key(r) for r in rows if sel(r))
    T = lambda r: r['target']; A = lambda r: True
    md = ['# Part 0 — inventory\n', f'Findings: {len(rows)} total, {sum(1 for r in rows if r["target"])} targets, {len(st)} cases.\n']
    for name, sel in (('targets', T), ('all advisories', A)):
        md.append(f'\n## {name}\n')
        md.append('| verdict | n |\n|---|---|\n' + ''.join(f'| {k} | {v} |\n' for k, v in sorted(count(sel, lambda r: r['verdict']).items())))
        md.append('\n| taint | n |\n|---|---|\n' + ''.join(f'| {k} | {v} |\n' for k, v in sorted(count(sel, lambda r: r['taint']).items())))
        md.append('\n| unknown cause | n |\n|---|---|\n' + ''.join(f'| {k} | {v} |\n' for k, v in sorted(count(lambda r: sel(r) and r['verdict'] == 'unknown', lambda r: r['cause']).items())))
        md.append('\n| flag | n |\n|---|---|\n' + f'| analysisReduced | {sum(1 for r in rows if sel(r) and r["reduced"])} |\n| jellyTruncated | {sum(1 for r in rows if sel(r) and r["truncated"])} |\n| approxDropped | {sum(1 for r in rows if sel(r) and r["approxDropped"])} |\n| caller-closure-capped | not persisted by the web (report.scope/reducedReason are not stored); every corpus scope is ≤ 3 packages, below the cap of 6 |\n')
        md.append('\n| case type | findings | reachable | used-in-app | unknown | not-reachable | taint reaches | no-path | unknown | none |\n|---|---|---|---|---|---|---|---|---|---|\n')
        for ct in sorted({r['type'] for r in rows}):
            rs = [r for r in rows if sel(r) and r['type'] == ct]
            v = collections.Counter(r['verdict'] for r in rs); tt = collections.Counter(r['taint'] for r in rs)
            md.append(f'| {ct} | {len(rs)} | {v["reachable"]} | {v["used-in-app"]} | {v["unknown"]} | {v["not-reachable"]} | {tt["reaches"]} | {tt["no-path"]} | {tt["unknown"]} | {tt["none"]} |\n')
    open(os.path.join(a.dest, 'part0.md'), 'w').write(''.join(md))
    # Part 1 — verdict unknown taxonomy
    md = ['# Part 1 — verdict unknowns by cluster\n']
    unk = [r for r in rows if r['verdict'] == 'unknown']
    by = collections.defaultdict(list)
    for r in unk: by[r['subcluster']].append(r)
    for sub, rs in sorted(by.items(), key=lambda kv: -len(kv[1])):
        tg = [r for r in rs if r['target']]
        md.append(f'\n## {sub}\n\n{len(rs)} findings ({len(tg)} targets), {len({r["case"] for r in rs})} cases, types {dict(collections.Counter(r["type"] for r in rs))}, import-level specs {sum(1 for r in rs if r["importLevel"])}, reduced {sum(1 for r in rs if r["reduced"])}\n')
        seen = set()
        for r in sorted(rs, key=lambda r: (not r['target'], r['case'])):
            if r['case'] in seen or len(seen) >= 3: continue
            seen.add(r['case']); md.append(f'- {r["case"]} {r["package"]} {r["advisory"]}{" (target)" if r["target"] else ""}: {r["reason"][:300]}\n')
        md.append('\nreason templates: ' + '; '.join(f'{v}× `{k[:120]}`' for k, v in collections.Counter(r['reasonTemplate'] for r in rs).most_common(3)) + '\n')
    open(os.path.join(a.dest, 'part1.md'), 'w').write(''.join(md))
    # Part 2 — taint unknown / none
    md = ['# Part 2 — taint unknown and none\n']
    for status in ('unknown', 'none'):
        rs = [r for r in rows if r['taint'] == status]
        md.append(f'\n## taint {status}: {len(rs)} findings ({sum(1 for r in rs if r["target"])} targets)\n\n| verdict | import-level spec | n |\n|---|---|---|\n')
        for (v, il), n in sorted(collections.Counter((r['verdict'], r['importLevel']) for r in rs).items()): md.append(f'| {v} | {il} | {n} |\n')
        md.append('\n| taint reason template | n |\n|---|---|\n' + ''.join(f'| `{k[:140]}` | {v} |\n' for k, v in collections.Counter(r['taintReason'] for r in rs).most_common(8)))
        md.append('\nby package (top): ' + ', '.join(f'{k} {v}' for k, v in collections.Counter(r['package'] for r in rs).most_common(12)) + '\n')
        samp = {}
        for r in rs:
            key = (r['verdict'], r['importLevel'], r['taintReason'])
            if key not in samp: samp[key] = r
        for key, r in list(samp.items())[:10]: md.append(f'- {r["case"]} {r["package"]} {r["advisory"]} verdict={r["verdict"]} import-level={r["importLevel"]}: {r["taintReason"] or "(no taint reason)"}\n')
    open(os.path.join(a.dest, 'part2.md'), 'w').write(''.join(md))
    print('rows', len(rows), 'unknown verdicts', len(unk), 'written to', a.dest)

if __name__ == '__main__':
    main()
