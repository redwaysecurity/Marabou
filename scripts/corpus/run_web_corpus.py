#!/usr/bin/env python3
"""Drive Marabou's web server over the vulnerability corpus: register each case as a
project, deep-analyze its target package, wait, and collect finding + flow JSON.

  CORPUS=<corpus dir> [MARABOU_API=http://localhost:4000] [RUN_DIR=<dir>] \
  [STATE_FILE=state.json] [OUT_DIR=out] [ONLY_CASES=id,id] \
  python3 -I scripts/corpus/run_web_corpus.py reset|submit|wait|collect

Idempotent: state lives in RUN_DIR/STATE_FILE (default: the current directory); the
per-finding dumps go to RUN_DIR/OUT_DIR/<case>/<findingId>.{finding,flow}.json, which
scripts/corpus/diff_all_findings.py compares.

WHAT IS COLLECTED per case: every finding of the case's analysis — the target
package's advisories AND the built-in, spec-less findings the same analysis produced
(MARABOU-DOM-XSS and the like, package '<dom>'). Until 2026-12-08 only the target
package's rows were gathered, so a change in a built-in finding was invisible to every
diff; scripts/corpus/builtin_findings_db.py reads them from the database for runs
collected before that.

A case may declare per-project settings in its vulnerability.json
("project_settings": {"runtimeScripts": ["start"]}); they are PATCHed before analysing.
"""
import json, os, sys, time, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor

HERE = os.environ.get('RUN_DIR') or os.getcwd()
CORPUS = os.environ.get('CORPUS') or sys.exit('set CORPUS to the corpus directory')
API = os.environ.get('MARABOU_API', 'http://localhost:4000')
STATE = os.path.join(HERE, os.environ.get('STATE_FILE', 'state.json'))
OUT = os.path.join(HERE, os.environ.get('OUT_DIR', 'out'))
ONLY = {x for x in os.environ.get('ONLY_CASES', '').split(',') if x}  # restrict submit/wait/collect to these ids

def req(method, path, body=None, timeout=600):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(API + path, data=data, method=method, headers={'content-type': 'application/json'})
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read() or b'null')
    except urllib.error.HTTPError as e:
        try: return e.code, json.loads(e.read() or b'null')
        except Exception: return e.code, None

def load_state():
    return json.load(open(STATE)) if os.path.exists(STATE) else {}
def save_state(st):
    tmp = STATE + '.tmp'; json.dump(st, open(tmp, 'w'), indent=1); os.replace(tmp, STATE)

def cases():
    c = json.load(open(os.path.join(CORPUS, 'corpus.json')))['cases']
    out = []
    for x in c:
        vj = json.load(open(os.path.join(CORPUS, x['path'], 'vulnerability.json')))
        out.append({**x, 'project_settings': vj.get('project_settings'), 'aliases': vj.get('aliases') or [], 'vulnerable_api': vj.get('vulnerable_api'), 'call_path': vj.get('call_path') or [], 'entry_point': vj.get('entry_point')})
    return out

def submit():
    st = load_state()
    all_cases = [c for c in cases() if not ONLY or c['id'] in ONLY]
    def one(c):
        s = st.setdefault(c['id'], {'package': c['package'], 'scenario': c['scenario'], 'path': c['path']})
        if 'projectId' not in s:
            code, p = req('POST', '/api/projects', {'path': os.path.join(CORPUS, c['path']), 'name': c['id']})
            if code != 201: s['error'] = f'project {code} {p}'; return
            s['projectId'] = p['id']
        # Per-case project settings declared in the case metadata (e.g. runtimeScripts for a server entry).
        if c.get('project_settings') and not s.get('settingsApplied'):
            code, p = req('PATCH', '/api/projects/' + s['projectId'], c['project_settings'])
            if code != 200: s['error'] = f'settings {code} {p}'; return
            s['settingsApplied'] = True
        if 'analysisId' not in s and 'nospec' not in s:
            t0 = time.time()
            code, j = req('POST', '/api/analyze', {'projectId': s['projectId'], 'package': c['package']})
            s['submitSec'] = round(time.time() - t0, 1)
            if code == 422: s['nospec'] = (j or {}).get('error'); return
            if code not in (200, 201, 202): s['error'] = f'analyze {code} {j}'; return
            s['analysisId'] = j['analysisId']; s['submittedAt'] = time.time()
            if j.get('done'): s['shortCircuit'] = True  # dev-only / static proof: no fork, result already persisted
            else: s['jobId'] = j['jobId']
    def safe(c):
        try: one(c)
        except Exception as e: st.setdefault(c['id'], {})['error'] = f'driver {e!r}'
    with ThreadPoolExecutor(max_workers=3) as ex:
        for i, _ in enumerate(ex.map(safe, all_cases)):
            if i % 10 == 9: save_state(st); print('submitted', i + 1, flush=True)
    save_state(st)
    n = sum(1 for s in st.values() if 'analysisId' in s)
    print('submitted', n, 'no-spec', sum(1 for s in st.values() if 'nospec' in s), 'errors', sum(1 for s in st.values() if 'error' in s))

def finished(s):
    code, rows = req('GET', f"/api/projects/{s['projectId']}/vulnerabilities")
    if code != 200: return None
    found = []
    for r in rows:
        # The target package's advisories, and the built-in findings (spec-less, package '<dom>' …)
        # the same analysis produced — a diff that cannot see those misses every DOM-XSS change.
        if r['package'] != s['package'] and not r['advisoryId'].startswith('MARABOU-'): continue
        code, f = req('GET', f"/api/findings/{r['findingId']}")
        if code == 200 and f.get('analysisId') == s['analysisId']:
            found.append(r['findingId'])
    return found or None

def log_done(s):
    """The analysis log's last records: a top-level `end` means the job finished (ok or failed)."""
    code, log = req('GET', f"/api/analyses/{s['analysisId']}/log")
    if code != 200: return None
    text = log if isinstance(log, str) else json.dumps(log)
    return text

def wait(max_minutes=240):
    st = load_state(); t0 = time.time()
    pending = {k for k, s in st.items() if (not ONLY or k in ONLY) and 'analysisId' in s and 'findingIds' not in s and 'failed' not in s}
    while pending and time.time() - t0 < max_minutes * 60:
        for k in sorted(pending):
            s = st[k]
            f = finished(s)
            if f:
                s['findingIds'] = f; s['doneAt'] = time.time(); pending.discard(k); continue
            code, log = req('GET', f"/api/analyses/{s['analysisId']}/log")
            status = (log or {}).get('status') if code == 200 else None
            if status in ('failed', 'error'):
                s['failed'] = status; pending.discard(k)
        save_state(st)
        print(f'{time.strftime("%H:%M:%S")} pending {len(pending)}', flush=True)
        if pending: time.sleep(30)
    print('still pending:', sorted(pending))

def reset():
    """Forget analyses (keep projects) so `submit` re-runs every case; optionally only the ids given."""
    st = load_state(); only = set(sys.argv[2:])
    for k, s in st.items():
        if only and k not in only: continue
        for key in ('analysisId', 'jobId', 'findingIds', 'doneAt', 'shortCircuit', 'submittedAt', 'nospec', 'error', 'submitSec'):
            s.pop(key, None)
    save_state(st); print('reset', len(only) or len(st))

def collect():
    st = load_state()
    for k, s in st.items():
        if 'findingIds' not in s or (ONLY and k not in ONLY): continue
        d = os.path.join(OUT, k); os.makedirs(d, exist_ok=True)
        for fid in s['findingIds']:
            if os.path.exists(os.path.join(d, f'{fid}.flow.json')): continue
            code, f = req('GET', f'/api/findings/{fid}')
            code2, g = req('GET', f'/api/findings/{fid}/flow')
            json.dump(f, open(os.path.join(d, f'{fid}.finding.json'), 'w'))
            json.dump(g, open(os.path.join(d, f'{fid}.flow.json'), 'w'))
    print('collected')

if __name__ == '__main__':
    {'submit': submit, 'wait': wait, 'collect': collect, 'reset': reset}[sys.argv[1]]()
