#!/usr/bin/env bash
# Benchmark one taint strategy on one app, sampling the whole process tree.
#
# Three configurations share the SAME per-package orchestration and differ only in
# where/how the value flow is obtained, so the comparison isolates that choice:
#   default      shared post-pass, app-only scope (today's behaviour)
#   per-package  one bounded deep pass inside each package's own fork
#   fused        Jelly in-process per fork, its fixpoint reused for taint
#
# Sampling the TREE matters: Jelly runs as a subprocess of each fork, and --approx
# forks children of its own, so measuring only the root understates peak by ~2x.
# Jelly subprocesses are counted as DISTINCT pids seen across the run (not the max
# concurrent) — that is the number the fused path is supposed to drive to zero.
#
# usage: bench-taint-strategy.sh <label> <project> <specs> <default|per-package|fused>
set -u
label="$1"; project="$2"; specs="$3"; mode="$4"
out="${BENCH_OUT:-/tmp/marabou-bench}"; mkdir -p "$out"

args=(reachability "$project" --specs "$specs" --all)
case "$mode" in
  per-package) args+=(--taint-strategy per-package) ;;
  fused)       args+=(--taint-strategy fused) ;;
  default)     ;;
  *) echo "unknown mode: $mode" >&2; exit 2 ;;
esac

start=$(date +%s.%N)
npx tsx src/cli.ts "${args[@]}" >"$out/$label.json" 2>"$out/$label.err" &
root=$!

peak=0; jelly_pids=""; fork_pids=""; samples=0
while kill -0 "$root" 2>/dev/null; do
  # Whole tree from the root: repeatedly expand the frontier of children.
  pids="$root"; frontier="$root"
  while [ -n "$frontier" ]; do
    kids=$(ps -o pid= --ppid "$(echo $frontier | tr ' ' ',')" 2>/dev/null | tr -d ' ' | tr '\n' ' ')
    [ -z "$kids" ] && break
    pids="$pids $kids"; frontier="$kids"
  done
  sum=$(ps -o rss= -p "$(echo $pids | tr ' ' ',')" 2>/dev/null | awk '{s+=$1} END{print s+0}')
  [ "${sum:-0}" -gt "$peak" ] && peak=$sum
  # Distinct Jelly subprocesses and analysis forks seen over the whole run.
  jelly_pids="$jelly_pids $(ps -o pid=,args= -p "$(echo $pids | tr ' ' ',')" 2>/dev/null | awk '/jelly\/lib\/main.js/{print $1}' | tr '\n' ' ')"
  fork_pids="$fork_pids $(ps -o pid=,args= -p "$(echo $pids | tr ' ' ',')" 2>/dev/null | awk '/analyze-one-package/{print $1}' | tr '\n' ' ')"
  samples=$((samples+1))
  sleep 0.2
done
wait "$root"; code=$?
end=$(date +%s.%N)

# DISTINCT pids over the whole run — the count the fused path should drive to zero.
njelly=$(echo $jelly_pids | tr ' ' '\n' | sort -u | grep -c '[0-9]')
nfork=$(echo $fork_pids | tr ' ' '\n' | sort -u | grep -c '[0-9]')

python3 - "$label" "$mode" "$out/$label.json" "$peak" "$start" "$end" "$njelly" "$nfork" "$code" <<'PY'
import json, sys, collections, os
label, mode, path, peak, start, end, njelly, nfork, code = sys.argv[1:10]
# `--approx` diagnostics: the adapter logs a warning and retries WITHOUT approx when
# approx produced no call graph (a native abort) or blew its budget. Fused has no
# such retry -- it runs Jelly in-process, so an abort takes the worker with it.
err = os.path.splitext(path)[0] + ".err"
retries = aborts = 0
try:
    with open(err, errors="replace") as fh:
        log = fh.read()
    retries = log.count("Retrying without --approx")
    aborts = log.count("Assertion failed") + log.count("FATAL ERROR")
except Exception:
    pass

row = {
    "label": label, "mode": mode, "exit": int(code),
    "approxRetries": retries, "nativeAbortsOrOom": aborts,
    "seconds": round(float(end) - float(start), 1),
    "peakRssGB": round(int(peak) / 1048576, 2),
    "jellySubprocesses": int(njelly), "analysisForks": int(nfork),
}
try:
    with open(path) as fh:
        rep = json.load(fh)
    findings = rep.get("findings", [])
    row.update({
        "findings": len(findings),
        "verdicts": dict(collections.Counter(f["verdict"] for f in findings)),
        "confirmed": rep.get("confirmedCount"),
        "reaches": (rep.get("taint") or {}).get("reaches"),
        "taintScope": (rep.get("taint") or {}).get("scope"),
        "sourcesDetected": (rep.get("taint") or {}).get("sourcesDetected"),
        # Total matched vulnerable call sites across findings.
        "matchSites": sum(len(f.get("targets") or []) for f in findings),
        "packagesAnalyzed": len({f["package"] for f in findings}),
        "reachablePackages": (rep.get("jelly") or {}).get("reachablePackages"),
        "analysisWarnings": (rep.get("jelly") or {}).get("analysisWarnings"),
        # The confirmed set itself, so per-app diffs between arms are exact.
        "confirmedIds": sorted(f"{f['package']}|{f['advisoryId']}" for f in findings if f.get("confirmed")),
    })
except Exception as e:
    row["reportError"] = str(e)
print(json.dumps(row))
PY
