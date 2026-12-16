#!/usr/bin/env python3
"""Run the Marabou CLI over the vulnerability corpus, one JSON report per case.

    python3 -I scripts/corpus/run_cli_corpus.py --out DIR [--cases FILE] [--strategy shared|per-package]
        [--only-target-package] [--parallel N] [--project NAME=PATH[:flag,flag,...]]...

Settings mirror the server's deep-analyze: taint on, approx on with its default budget, network
sources on, `--all` so every finding is in the report. Env MARABOU_CONCURRENCY / MARABOU_MAX_OLD_SPACE_MB
are passed through (set them to what the server ran with). Per-case extra flags neutralise
per-project settings the server reads from its DB (see EXTRA_FLAGS); every flag used is recorded in
`<out>/flags.json` so the report can list them.
"""
import argparse, json, os, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CORPUS = os.environ.get('CORPUS') or sys.exit('set CORPUS=<path to the vulnerability corpus checkout> (its corpus.json lists the cases)')
# Per-project server settings (projects.max_indirections, approx timeouts, app_packages) that the
# CLI only gets from flags. Keyed by case id.
EXTRA_FLAGS = {
    'CVE-2026-25639': ['--max-indirections', '3'],
}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', required=True)
    ap.add_argument('--cases', help='file with one case id per line (default: every corpus case)')
    ap.add_argument('--strategy', choices=['shared', 'per-package'], default='shared')
    ap.add_argument('--only-target-package', action='store_true', help="add --package-specs <case's package>")
    ap.add_argument('--parallel', type=int, default=3)
    ap.add_argument('--timeout-min', type=int, default=40)
    ap.add_argument('--project', action='append', default=[], help='extra NAME=PATH[:flag,flag] outside the corpus')
    ap.add_argument('--extra-flags', default='', help='flags added to EVERY case, comma-separated (e.g. --max-indirections,3 to match the server default)')
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    corpus = {c['id']: c for c in json.load(open(os.path.join(CORPUS, 'corpus.json')))['cases']}
    ids = [l.strip() for l in open(a.cases) if l.strip()] if a.cases else list(corpus)
    common = [f for f in a.extra_flags.split(',') if f]
    def case_flags(cid):
        # A case may declare per-project settings (vulnerability.json "project_settings"), which the web
        # collector PATCHes onto the project; the CLI gets them as flags, or the two surfaces analyse
        # different entry points.
        try:
            settings = json.load(open(os.path.join(CORPUS, corpus[cid]['path'], 'vulnerability.json'))).get('project_settings') or {}
        except (OSError, ValueError):
            settings = {}
        flags = []
        if settings.get('runtimeScripts'): flags += ['--runtime-scripts', *settings['runtimeScripts']]
        if settings.get('appPackages'): flags += ['--app-packages', *settings['appPackages']]
        if settings.get('servedDirs'): flags += ['--served-dir', *settings['servedDirs']]
        return flags
    jobs = [(cid, os.path.join(CORPUS, corpus[cid]['path']), corpus[cid]['package'], common + EXTRA_FLAGS.get(cid, []) + case_flags(cid)) for cid in ids]
    for spec in a.project:
        name, rest = spec.split('=', 1)
        path, _, flags = rest.partition(':')
        jobs.append((name, path, None, common + [f for f in flags.split(',') if f]))
    flags_used = {}
    env = {**os.environ}
    def one(job):
        cid, path, pkg, extra = job
        cmd = ['npx', 'tsx', 'src/cli.ts', 'reachability', path, '--specs', 'examples', '--all',
               '--taint-strategy', a.strategy, '-o', os.path.join(a.out, f'{cid}.json'), *extra]
        if a.only_target_package and pkg: cmd += ['--package-specs', pkg]
        if extra or (a.only_target_package and pkg): flags_used[cid] = cmd[cmd.index('-o') + 2:]
        t0 = time.time()
        with open(os.path.join(a.out, f'{cid}.err'), 'w') as err:
            try:
                p = subprocess.run(cmd, cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=err, timeout=a.timeout_min * 60)
                code = p.returncode
            except subprocess.TimeoutExpired:
                code = 'timeout'
        meta = {'case': cid, 'package': pkg, 'exit': code, 'seconds': round(time.time() - t0, 1), 'cmd': cmd[3:]}
        json.dump(meta, open(os.path.join(a.out, f'{cid}.meta.json'), 'w'))
        print(f"{time.strftime('%H:%M:%S')} {cid} exit={code} {meta['seconds']}s", flush=True)
    with ThreadPoolExecutor(max_workers=a.parallel) as ex:
        list(ex.map(one, jobs))
    json.dump({'strategy': a.strategy, 'onlyTargetPackage': a.only_target_package, 'commonFlags': common, 'env': {k: env.get(k) for k in ('MARABOU_CONCURRENCY', 'MARABOU_MAX_OLD_SPACE_MB')}, 'flags': flags_used}, open(os.path.join(a.out, 'flags.json'), 'w'), indent=1)

if __name__ == '__main__':
    main()
