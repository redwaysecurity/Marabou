#!/usr/bin/env python3
"""Diff two corpus runs of Marabou's web analysis (standard library only).

What it compares
  Two checker reports (`report.json` files produced by the corpus checker) — one
  per run over the same corpus. For every corpus case it pairs the TARGET
  findings (the finding whose advisory is the case's own CVE/GHSA or an alias)
  by advisory id and reports:
    * finding/verdict/taint counts before and after;
    * every target finding whose (verdict, taint status, unknown cause) changed,
      with the new finding's `reason` when the run's output directory is given;
    * the checker's flag kinds before and after (trace defects, expectation
      mismatches), so a presentation-only change shows up as flags moving while
      the status counts stay put.

Inputs
  BEFORE_REPORT  AFTER_REPORT     checker reports (JSON: a list of per-case entries
                                  with `id`, `package`, `scenario`, `findings[]`, `flags[]`)
  --out-after DIR                 optional: the AFTER run's per-case output directory
                                  (`<DIR>/<case>/<findingId>.finding.json`), used only to
                                  print the reason of each changed finding

Output
  Plain text on stdout, in the order above. Exit status 0; the script asserts nothing.

Example
  python3 scripts/corpus/diff_runs.py \
      ~/marabou-corpus-runs/2026-12-01-dataflow-bugs/baseline/report.json \
      ~/marabou-corpus-runs/2026-12-01-dataflow-bugs/report-phase3.json \
      --out-after ~/marabou-corpus-runs/2026-12-01-dataflow-bugs/out-phase3
"""
import argparse
import json
import os
from collections import Counter


def targets(entry):
    return {f['advisoryId']: f for f in entry.get('findings', []) if f.get('target')}


def status_key(finding):
    return (finding['verdict'], finding['taint'], finding.get('unknown'))


def reason_of(out_dir, case_id, finding):
    if not out_dir:
        return ''
    path = os.path.join(out_dir, case_id, f"{finding['findingId']}.finding.json")
    try:
        with open(path, encoding='utf8') as fh:
            return (json.load(fh).get('reason') or '')[:260]
    except OSError:
        return ''


def flag_kind(flag):
    # Flags read `ADVISORY: kind:detail` or `kind:detail`; keep the kind only.
    return flag.split(': ', 1)[-1].split(':')[0]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('before', help='checker report of the BEFORE run (report.json)')
    ap.add_argument('after', help='checker report of the AFTER run (report.json)')
    ap.add_argument('--out-after', help="the AFTER run's output directory, to print each changed finding's reason")
    args = ap.parse_args()

    with open(args.before, encoding='utf8') as fh:
        before = {r['id']: r for r in json.load(fh)}
    with open(args.after, encoding='utf8') as fh:
        after = {r['id']: r for r in json.load(fh)}

    verdict_a, verdict_b, taint_a, taint_b = Counter(), Counter(), Counter(), Counter()
    changed = []
    for case_id in sorted(set(before) | set(after)):
        ra, rb = before.get(case_id, {}), after.get(case_id, {})
        fa, fb = targets(ra), targets(rb)
        for adv in sorted(set(fa) | set(fb)):
            x, y = fa.get(adv), fb.get(adv)
            if x:
                verdict_a[x['verdict']] += 1
                taint_a[str(x['taint'])] += 1
            if y:
                verdict_b[y['verdict']] += 1
                taint_b[str(y['taint'])] += 1
            kx = status_key(x) if x else ('<no finding>',)
            ky = status_key(y) if y else ('<no finding>',)
            if kx != ky:
                changed.append((case_id, ra.get('package') or rb.get('package'), ra.get('scenario') or rb.get('scenario'), adv, kx, ky, reason_of(args.out_after, case_id, y) if y else ''))

    print('status before', dict(Counter(r['status'] for r in before.values())), 'after', dict(Counter(r['status'] for r in after.values())))
    print('target findings before', sum(verdict_a.values()), 'after', sum(verdict_b.values()))
    print('verdict  before', dict(verdict_a))
    print('verdict  after ', dict(verdict_b))
    print('taint    before', dict(taint_a))
    print('taint    after ', dict(taint_b))
    print(f'\nchanged target findings: {len(changed)}')
    for case_id, package, scenario, adv, kx, ky, reason in changed:
        print(f'  {case_id:18} {package:18} {scenario:12} {adv:22} {kx} -> {ky}')
        if reason:
            print(f'        {reason}')
    flags_a = Counter(flag_kind(x) for r in before.values() for x in r.get('flags', []))
    flags_b = Counter(flag_kind(x) for r in after.values() for x in r.get('flags', []))
    print('\nflag kinds before/after:')
    for kind in sorted(set(flags_a) | set(flags_b)):
        print(f'  {flags_a[kind]:4} -> {flags_b[kind]:4}  {kind}')


if __name__ == '__main__':
    main()
