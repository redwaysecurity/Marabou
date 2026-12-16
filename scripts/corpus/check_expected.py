#!/usr/bin/env python3
"""Compare corpus results with each case's expected values (vulnerability.json).

  python3 -I scripts/corpus/check_expected.py --corpus DIR (--cli DIR | --web OUTDIR) [--prefix COV-lc-] [--cases FILE]

A case states the GROUND TRUTH (`expected_verdict`, optionally `expected_taint`, `expected_proved_by`).
A case the tool is known not to match yet carries `known_gap: "<reason>"`: its mismatch is reported
under KNOWN GAPS, never as a failure. A case that carries the mark and matches is reported as
GAP CLOSED (remove the mark). Exit 1 when a case without the mark mismatches, or a result is missing.
"""
import argparse, glob, json, os, sys

ap = argparse.ArgumentParser()
ap.add_argument('--corpus', required=True)
g = ap.add_mutually_exclusive_group(required=True)
g.add_argument('--cli', help='directory of run_cli_corpus.py reports (<id>.json)')
g.add_argument('--web', help='out/ directory of run_web_corpus.py collect (<id>/*.finding.json)')
ap.add_argument('--prefix', default='', help='only cases whose id starts with this')
ap.add_argument('--cases', help='file with one case id per line')
a = ap.parse_args()

only = {l.strip() for l in open(a.cases) if l.strip()} if a.cases else None
cases = [c for c in json.load(open(os.path.join(a.corpus, 'corpus.json')))['cases']
         if c['id'].startswith(a.prefix) and (only is None or c['id'] in only)]

def findings(cid):
    if a.cli:
        p = os.path.join(a.cli, cid + '.json')
        return json.load(open(p)).get('findings', []) if os.path.exists(p) and os.path.getsize(p) else None
    files = glob.glob(os.path.join(a.web, cid, '*.finding.json'))
    return [json.load(open(f)) for f in files] if files else None

def taint_of(f):
    t = f.get('taint')
    return t.get('status') if isinstance(t, dict) else None

rows = {'pass': [], 'known-gap': [], 'gap-closed': [], 'fail': [], 'missing': []}
for c in cases:
    vj = json.load(open(os.path.join(a.corpus, c['path'], 'vulnerability.json')))
    if 'expected_verdict' not in vj:
        continue
    fs = findings(c['id'])
    ids = set(vj.get('aliases', [])) | {vj['id']}
    mine = [f for f in (fs or []) if f.get('package') == vj['package'] and f.get('advisoryId') in ids]
    exp = ' / '.join(x for x in (vj['expected_verdict'], vj.get('expected_taint'), vj.get('expected_proved_by')) if x)
    if not mine:
        rows['missing'].append((c['id'], exp, 'no finding' if fs is not None else 'no result', ''))
        continue
    f = mine[0]
    got = ' / '.join(x for x in (f.get('verdict'), taint_of(f) if 'expected_taint' in vj else None,
                                 f.get('provedBy') if 'expected_proved_by' in vj else None) if x)
    ok = (f.get('verdict') == vj['expected_verdict']
          and ('expected_taint' not in vj or taint_of(f) == vj['expected_taint'])
          and ('expected_proved_by' not in vj or f.get('provedBy') == vj['expected_proved_by']))
    gap = vj.get('known_gap')
    rows['gap-closed' if ok and gap else 'pass' if ok else 'known-gap' if gap else 'fail'].append((c['id'], exp, got, gap or ''))

TITLES = [('fail', 'FAILURES'), ('missing', 'MISSING'), ('known-gap', 'KNOWN GAPS (expected mismatch, not a failure)'),
          ('gap-closed', 'GAP CLOSED (matches now: remove the known_gap mark)'), ('pass', 'PASS')]
for key, title in TITLES:
    if not rows[key]:
        continue
    print(f'== {title}: {len(rows[key])}')
    for cid, exp, got, gap in rows[key]:
        print(f'  {cid}: expected {exp} | actual {got}')
        if gap and key == 'known-gap':
            print(f'      gap: {gap}')
print('summary: ' + ', '.join(f'{len(rows[k])} {k}' for k, _ in TITLES))
sys.exit(1 if rows['fail'] or rows['missing'] else 0)
