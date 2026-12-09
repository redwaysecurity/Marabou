#!/usr/bin/env python3
"""Compare two result sets per (case, package, advisory): CLI JSON reports vs the web's findings
(GET /api/findings/:id as collected by the corpus driver), or two runs of the same side (determinism).

    python3 -I scripts/corpus/compare_cli_web.py --a cli:DIR --b web:OUTDIR:STATE.json --out REPORT_PREFIX
        [--all-packages] [--web-reduced FILE]

A side is `cli:DIR` (one `<case>.json` report per case, from run_cli_corpus.py) or `web:OUTDIR:STATE`
(the driver's `out-phaseN/<case>/<id>.finding.json` + its state file naming each case's analysis).
By default a CLI report is restricted to the case's TARGET package, which is what the web job analysed.
Writes `<out>.md` (match-rate table + divergences) and `<out>.json`.
"""
import argparse, collections, json, os, re, sys

CORPUS = os.environ.get('CORPUS') or sys.exit('set CORPUS=<path to the vulnerability corpus checkout> (its corpus.json lists the cases)')
FIELDS = ['verdict', 'reasonCode', 'reasonText', 'taintStatus', 'unknownReason', 'sources', 'sinks',
          'evidenceLen', 'evidenceHops', 'taintHops', 'confirmed', 'informational', 'notApplicable',
          'requiresFeature', 'jellyTruncated', 'approxDropped', 'reducedAnalysis']

def norm_text(s, root):
    if not s: return ''
    s = s.replace(root, '<root>') if root else s
    s = re.sub(r'/home/[^\s"\')]+', '<path>', s)
    return re.sub(r'\s+', ' ', s).strip()

def rel(f, root):
    if not f: return f
    if root and f.startswith(root): f = f[len(root):].lstrip('/')
    return f[2:] if f.startswith('./') else f

def record(f, root, report_level):
    t = f.get('taint') or {}
    ur = f.get('unknownReason') or {}
    sinks = sorted({f"{rel(s.get('file'), root)}:{s.get('line')}" for s in (t.get('sinks') or [])})
    taint_hops = sorted(
        tuple((rel(h.get('file'), root), h.get('line'), h.get('technique') or h.get('bridge') or '') for h in (s.get('path') or []))
        for s in (t.get('sinks') or []))
    ev = f.get('evidencePath') or []
    return {
        'verdict': f.get('verdict'),
        'reasonCode': ur.get('cause') or '-',
        'reasonText': norm_text(f.get('reason'), root),
        'taintStatus': t.get('status') if t else None,
        'unknownReason': norm_text(json.dumps(ur, sort_keys=True), root) if ur else '-',
        'sources': sorted(set(t.get('sources') or [])),
        'sinks': sinks,
        'evidenceLen': len(ev),
        'evidenceHops': [(rel(h.get('file'), root), h.get('line'), h.get('functionName'), h.get('callLine')) for h in ev],
        'taintHops': taint_hops,
        'confirmed': bool(f.get('confirmed')) if 'confirmed' in f else (t.get('status') == 'reaches' and f.get('verdict') in ('reachable', 'used-in-app')),
        'informational': bool(f.get('informational')),
        'notApplicable': bool(f.get('notApplicable')),
        'requiresFeature': f.get('requiresFeature'),
        **report_level,
    }

def load_cli(d, all_packages, targets):
    out, meta = {}, {}
    for fn in sorted(os.listdir(d)):
        if not fn.endswith('.json') or fn.endswith('.meta.json') or fn == 'flags.json': continue
        case = fn[:-5]
        try: r = json.load(open(os.path.join(d, fn)))
        except Exception as e: meta[case] = {'error': f'unreadable report: {e}'}; continue
        root = (r.get('project') or '').rstrip('/') + '/'
        j = r.get('jelly') or {}
        rl = {'jellyTruncated': bool(j.get('truncated')), 'approxDropped': bool(j.get('approxDropped')), 'reducedAnalysis': r.get('analysisReduced')}
        meta[case] = {'findings': len(r.get('findings') or []), 'analysisReduced': r.get('analysisReduced'), 'scopeMode': r.get('scopeMode')}
        for f in r.get('findings') or []:
            if not all_packages and targets.get(case) and f.get('package') != targets[case]: continue
            out[(case, f['package'], f['advisoryId'])] = record(f, root, rl)
    for p in (os.path.join(d, x) for x in os.listdir(d) if x.endswith('.meta.json')):
        m = json.load(open(p)); meta.setdefault(m['case'], {}).update({'exit': m['exit'], 'seconds': m['seconds']})
    return out, meta

def load_web(outdir, state_file, reduced_file):
    st = json.load(open(state_file))
    reduced = json.load(open(reduced_file)) if reduced_file else {}
    out, meta = {}, {}
    for case, s in st.items():
        d = os.path.join(outdir, case)
        if not os.path.isdir(d): meta[case] = {'error': s.get('error') or s.get('nospec') or s.get('failed') or 'no output'}; continue
        n = 0
        for fn in os.listdir(d):
            if not fn.endswith('.finding.json'): continue
            f = json.load(open(os.path.join(d, fn))); n += 1
            js = f.get('jellyStats') or {}
            rl = {'jellyTruncated': bool(js.get('truncated')), 'approxDropped': bool(js.get('approxDropped')),
                  'reducedAnalysis': reduced.get(f.get('analysisId'))}
            out[(case, f['package'], f['advisoryId'])] = record(f, '', rl)
        meta[case] = {'findings': n, 'analysisId': s.get('analysisId')}
    return out, meta

def load_side(spec, all_packages, targets, reduced_file):
    kind, _, rest = spec.partition(':')
    if kind == 'cli': return load_cli(rest, all_packages, targets)
    if kind == 'web':
        outdir, _, state = rest.partition(':')
        return load_web(outdir, state, reduced_file)
    sys.exit(f'bad side {spec}')

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--a', required=True); ap.add_argument('--b', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--all-packages', action='store_true')
    ap.add_argument('--web-reduced', help='JSON {analysisId: analysis_reduced} dumped from the DB')
    ap.add_argument('--skip-fields', default='', help='comma list of fields to leave out (e.g. known noise)')
    a = ap.parse_args()
    corpus = json.load(open(os.path.join(CORPUS, 'corpus.json')))['cases']
    targets = {c['id']: c['package'] for c in corpus}
    A, ma = load_side(a.a, a.all_packages, targets, a.web_reduced)
    B, mb = load_side(a.b, a.all_packages, targets, a.web_reduced)
    skip = {x for x in a.skip_fields.split(',') if x}
    fields = [f for f in FIELDS if f not in skip]
    both = sorted(set(A) & set(B)); only_a = sorted(set(A) - set(B)); only_b = sorted(set(B) - set(A))
    rates = collections.OrderedDict(); div = []
    for fld in fields:
        same = sum(1 for k in both if A[k][fld] == B[k][fld])
        rates[fld] = (same, len(both))
        for k in both:
            if A[k][fld] != B[k][fld]:
                div.append({'case': k[0], 'package': k[1], 'advisory': k[2], 'field': fld, 'a': A[k][fld], 'b': B[k][fld]})
    cases_a = {k[0] for k in A}; cases_b = {k[0] for k in B}
    summary = {'sideA': a.a, 'sideB': a.b, 'keysA': len(A), 'keysB': len(B), 'both': len(both), 'onlyA': len(only_a), 'onlyB': len(only_b),
               'casesA': len(cases_a), 'casesB': len(cases_b), 'casesOnlyA': sorted(cases_a - cases_b), 'casesOnlyB': sorted(cases_b - cases_a),
               'errorsA': {c: m['error'] for c, m in ma.items() if 'error' in m}, 'errorsB': {c: m['error'] for c, m in mb.items() if 'error' in m},
               'rates': {f: {'same': s, 'of': n} for f, (s, n) in rates.items()}}
    json.dump({'summary': summary, 'onlyA': only_a, 'onlyB': only_b, 'divergences': div}, open(a.out + '.json', 'w'), indent=1, default=str)
    with open(a.out + '.md', 'w') as md:
        md.write(f"# {a.a}  vs  {a.b}\n\nkeys A {len(A)} | keys B {len(B)} | in both {len(both)} | only A {len(only_a)} | only B {len(only_b)}\n")
        md.write(f"cases A {len(cases_a)} | cases B {len(cases_b)} | errors A {len(summary['errorsA'])} | errors B {len(summary['errorsB'])}\n\n")
        md.write('| field | same | of | match |\n|---|---|---|---|\n')
        for f, (s, n) in rates.items(): md.write(f"| {f} | {s} | {n} | {100*s/n:.1f}% |\n" if n else f"| {f} | 0 | 0 | - |\n")
        md.write(f"\n## Presence\n- only in A ({len(only_a)}): " + ', '.join(f'{c}/{p}/{adv}' for c, p, adv in only_a[:60]) + '\n')
        md.write(f"- only in B ({len(only_b)}): " + ', '.join(f'{c}/{p}/{adv}' for c, p, adv in only_b[:60]) + '\n')
        md.write(f"\n## Divergences ({len(div)})\n")
        by = collections.defaultdict(list)
        for d in div: by[d['field']].append(d)
        for f in fields:
            if not by[f]: continue
            md.write(f"\n### {f} ({len(by[f])})\n")
            for d in by[f][:400]:
                md.write(f"- {d['case']} {d['package']} {d['advisory']}: A=`{json.dumps(d['a'], default=str)[:220]}` B=`{json.dumps(d['b'], default=str)[:220]}`\n")
    print(json.dumps({k: v for k, v in summary.items() if k not in ('errorsA', 'errorsB')}, default=str)[:1500])
    print('errorsA', len(summary['errorsA']), 'errorsB', len(summary['errorsB']))

if __name__ == '__main__':
    main()
