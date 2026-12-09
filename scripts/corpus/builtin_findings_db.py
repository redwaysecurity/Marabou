#!/usr/bin/env python3
"""Compare the BUILT-IN findings (MARABOU-DOM-XSS and the like) of two corpus runs, read from
the database.

For runs collected before 2026-12-08, whose OUT dumps hold only the target package's findings
(run_web_corpus.py gathers the built-in ones since). The analyses of both runs must still be
in the database; each run's state file maps a case to its analysis.

  python3 -I scripts/corpus/builtin_findings_db.py STATE_BEFORE.json STATE_AFTER.json [--container marabou-db]
"""
import argparse, json, subprocess


def query(container, sql):
    r = subprocess.run(['docker', 'exec', container, 'psql', '-U', 'marabou', '-d', 'marabou', '-Atc', sql], capture_output=True, text=True, check=True)
    return r.stdout


def load(container, state_file):
    with open(state_file, encoding='utf8') as fh:
        state = json.load(fh)
    case_of = {s['analysisId']: case for case, s in state.items() if 'analysisId' in s}
    out = {}
    for line in query(container, "select analysis_id, advisory_id, verdict, taint::text from findings where advisory_id like 'MARABOU-%'").splitlines():
        analysis, advisory, verdict, taint = line.split('|', 3)
        if analysis not in case_of:
            continue
        t = json.loads(taint) if taint else {}
        sinks = lambda key: sorted((s.get('file'), s.get('line')) for s in t.get(key) or [])
        out[(case_of[analysis], advisory)] = {'verdict': verdict, 'status': t.get('status'), 'trust': t.get('trust'), 'sinks': sinks('sinks'), 'reviewSinks': sinks('reviewSinks')}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('before'); ap.add_argument('after'); ap.add_argument('--container', default='marabou-db')
    a = ap.parse_args()
    b, af = load(a.container, a.before), load(a.container, a.after)
    print(f'built-in findings: before {len(b)} after {len(af)}')
    changed = 0
    for k in sorted(set(b) | set(af)):
        if b.get(k) != af.get(k):
            changed += 1
            print(' ', k)
            print('     before', b.get(k))
            print('     after ', af.get(k))
    print(f'changed: {changed}')


if __name__ == '__main__':
    main()
