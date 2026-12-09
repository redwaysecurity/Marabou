#!/usr/bin/env bash
#
# backup.sh — write a dated tarball of the vulnerability corpus.
#
# The corpus is not under version control (decided 2026-12-07); each modified case
# records its changes in a `changelog` array in its vulnerability.json, and this
# script snapshots everything that cannot be reinstalled: sources, manifests,
# lockfiles, configs and metadata. Installed dependencies and build output are
# reproducible (`npm ci` per case) and are left out, as are generated Jelly
# visualisations (`dataflow.html`, often over 1 MB each).
#
# Usage:
#   CORPUS=<corpus dir> scripts/corpus/backup.sh [DEST]
#
#   CORPUS  the corpus root (the directory holding corpus.json). Required.
#   DEST    output directory (default: ~/marabou-corpus-backups).
#
# Writes DEST/corpus-YYYYmmdd-HHMMSS.tar.gz and a .sha256 beside it, prints the
# archive's path, size and file count, and refuses to run when CORPUS does not
# look like the corpus.

set -euo pipefail

if [[ -z "${CORPUS:-}" ]]; then
  echo "backup.sh: set CORPUS to the corpus root (the directory holding corpus.json)" >&2
  exit 2
fi
if [[ ! -f "$CORPUS/corpus.json" ]]; then
  echo "backup.sh: $CORPUS has no corpus.json — not the corpus root" >&2
  exit 2
fi

dest="${1:-$HOME/marabou-corpus-backups}"
mkdir -p "$dest"
stamp="$(date +%Y%m%d-%H%M%S)"
archive="$dest/corpus-$stamp.tar.gz"
root="$(cd "$CORPUS" && pwd)"
name="$(basename "$root")"

# Excludes match at any depth: every case has its own node_modules/dist/.next.
tar -C "$(dirname "$root")" \
  --exclude='node_modules' \
  --exclude='dist' \
  --exclude='.next' \
  --exclude='dataflow.html' \
  -czf "$archive" "$name"

(cd "$dest" && sha256sum "$(basename "$archive")" > "$(basename "$archive").sha256")
files="$(tar -tzf "$archive" | grep -vc '/$' || true)"
size="$(du -h "$archive" | cut -f1)"
echo "$archive ($size, $files files)"
