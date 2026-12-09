#!/usr/bin/env python3
"""Compare EVERY finding (targets and siblings) of two corpus runs by (case, package, advisory).

diff_runs.py compares the target findings in report.json; this reads the per-finding dumps
under OUT/<case>/<id>.finding.json so sibling advisories of the same app are compared too —
a taint change usually lands on siblings first (the target is the advisory the case was
built for, its siblings every other advisory of the same package).

  python3 -I scripts/corpus/diff_all_findings.py BEFORE/out AFTER/out [--show N]

Besides (verdict, taint status, confirmed) it reports changes in the reached sink sets, the
review-level sinks, the stored-tier trust mark and the exposure outcome, and counts the built-in
findings (MARABOU-*) on each side.
"""
import argparse, collections, glob, json, os, sys


def load(out_dir):
    """(case, package, advisory) -> the compared fields. Built-in findings (MARABOU-*) are in the
    dumps of runs collected by run_web_corpus.py from 2026-12-08; for older runs see
    builtin_findings_db.py."""
    rows = {}
    for f in glob.glob(os.path.join(out_dir, '*', '*.finding.json')):
        case = os.path.basename(os.path.dirname(f))
        with open(f, encoding='utf8') as fh:
            x = json.load(fh)
        x = x.get('finding') or x
        taint = x.get('taint') if isinstance(x.get('taint'), dict) else {}
        exposure = x.get('exposure') if isinstance(x.get('exposure'), dict) else {}
        sinks = lambda key: tuple(sorted((s.get('file'), s.get('line')) for s in taint.get(key) or []))
        rows[(case, x.get('package'), x.get('advisoryId'))] = {
            # The web's finding detail carries no `confirmed` field (the list row does): derive it by the
            # product's rule — reachable/used-in-app, taint reaches, not the stored tier — so the column
            # means the same for CLI reports and web dumps. It read False for every web finding before.
            'core': (
                x.get('verdict'),
                taint.get('status') or x.get('taintStatus'),
                x['confirmed'] if isinstance(x.get('confirmed'), bool)
                else (x.get('verdict') in ('reachable', 'used-in-app') and (taint.get('status') or x.get('taintStatus')) == 'reaches' and taint.get('trust') != 'stored'),
            ),
            'trust': taint.get('trust'),
            'sinks': sinks('sinks'),
            'reviewSinks': sinks('reviewSinks'),
            'exposure': exposure.get('outcome'),
        }
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('before'); ap.add_argument('after'); ap.add_argument('--show', type=int, default=60)
    a = ap.parse_args()
    b, af = load(a.before), load(a.after)
    builtin = lambda rows: sum(1 for k in rows if str(k[2]).startswith('MARABOU-'))
    print(f'findings before {len(b)} after {len(af)}  (built-in: {builtin(b)} -> {builtin(af)})')
    if builtin(b) == 0 or builtin(af) == 0:
        print('  NOTE: a run with no built-in finding in its dumps was probably collected before they were gathered;')
        print('        compare those with scripts/corpus/builtin_findings_db.py STATE_BEFORE STATE_AFTER.')
    core = lambda r: r['core'] if r else None
    kinds = collections.Counter(); ex = []
    for k in sorted(set(b) | set(af)):
        if core(b.get(k)) != core(af.get(k)):
            kinds[(core(b.get(k)), core(af.get(k)))] += 1; ex.append((k, core(b.get(k)), core(af.get(k))))
    print(f'changed findings (verdict, taint, confirmed): {len(ex)}')
    for k, n in kinds.most_common(): print(f'  {n:4d}  {k[0]} -> {k[1]}')
    print('by case:', dict(collections.Counter(e[0][0] for e in ex)))
    for e in ex[:a.show]: print('  ', e[0], e[1], '->', e[2])
    # The same findings on the dimensions the core tuple does not carry.
    both = [k for k in sorted(set(b) & set(af))]
    for field, label in (('sinks', 'reached sink sets'), ('reviewSinks', 'review-level (stored-only) sinks'), ('trust', 'trust (stored tier)'), ('exposure', 'exposure outcomes')):
        diff = [k for k in both if b[k][field] != af[k][field]]
        print(f'changed {label}: {len(diff)}')
        for k in diff[:a.show]: print('  ', k, b[k][field], '->', af[k][field])


if __name__ == '__main__':
    main()
