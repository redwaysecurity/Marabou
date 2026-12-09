#!/usr/bin/env bash
#
# marabou.sh — start/stop the Marabou SCA platform (Postgres + server + web UI).
#
# Usage:
#   scripts/marabou.sh up          # DB + migrations + build dist + build web + start server
#   scripts/marabou.sh down        # stop the server (keeps Postgres + data)
#   scripts/marabou.sh down --all  # also stop the Postgres container
#   scripts/marabou.sh restart     # down then up
#   scripts/marabou.sh rebuild     # rebuild dist/ and web/dist (running server serves web/dist live)
#   scripts/marabou.sh status      # show server + DB status
#   scripts/marabou.sh logs        # tail the server log
#   scripts/marabou.sh db-up       # only ensure Postgres is running + migrated
#   scripts/marabou.sh db-down     # only stop Postgres
#   scripts/marabou.sh db-backup   # pg_dump the DB to backups/ (keeps last 20)
#   scripts/marabou.sh db-restore <file>  # restore a dump (REPLACES current data)
#
# Configuration is read from a `.env` file at the repo root (copy .env.example),
# with these built-in fallbacks. A value already set in the shell environment
# overrides the file (e.g. `DATABASE_URL=… scripts/marabou.sh up`):
#   POSTGRES_USER (marabou)  POSTGRES_PASSWORD (marabou)  POSTGRES_DB (marabou)
#   PORT (4000)  HOST (127.0.0.1)
#   DATABASE_URL (postgres://$POSTGRES_USER:$POSTGRES_PASSWORD@localhost:5432/$POSTGRES_DB)
#   MARABOU_SKIP_WEB_BUILD (unset) — set to 1 to skip building web/dist
#   MARABOU_SKIP_BUILD (unset)     — set to 1 to skip compiling dist/ (the packaged CLI)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Load .env (KEY=value lines) as the single source of truth for the DB config,
# shared with docker-compose.yml (which auto-loads the same file). Values already
# present in the environment WIN — the file only fills what's unset — so an
# explicit `VAR=… scripts/marabou.sh` still overrides the file, matching how
# docker compose treats its own .env.
if [ -f "$ROOT/.env" ]; then
  while IFS= read -r _line || [ -n "$_line" ]; do
    case "$_line" in ''|\#*) continue ;; esac
    _key="${_line%%=*}"; _val="${_line#*=}"
    _key="$(printf '%s' "$_key" | tr -d '[:space:]')"
    [ -n "$_key" ] || continue
    # Strip one layer of surrounding quotes, if present.
    _val="${_val%\"}"; _val="${_val#\"}"; _val="${_val%\'}"; _val="${_val#\'}"
    if [ -z "${!_key:-}" ]; then export "$_key=$_val"; fi
  done < "$ROOT/.env"
  unset _line _key _val
fi
RUN_DIR="$ROOT/.marabou-run"
PID_FILE="$RUN_DIR/server.pid"
LOG_FILE="$RUN_DIR/server.log"
DB_CONTAINER="marabou-db"
# The PERSISTENT data volume. Must match docker-compose.yml's `volumes.*.name` so
# the compose path and the host-network fallback below share the SAME volume — a
# fallback that used a different (or no) volume is what silently wiped the DB.
DB_VOLUME="marabou_marabou-pgdata"
BACKUP_DIR="$ROOT/backups"

: "${POSTGRES_USER:=marabou}"
: "${POSTGRES_PASSWORD:=marabou}"
: "${POSTGRES_DB:=marabou}"
: "${PORT:=4000}"
: "${HOST:=127.0.0.1}"
: "${DATABASE_URL:=postgres://${POSTGRES_USER}:${POSTGRES_PASSWORD}@localhost:5432/${POSTGRES_DB}}"

mkdir -p "$RUN_DIR"

log()  { printf '\033[1;34m[marabou]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[marabou]\033[0m %s\n' "$*" >&2; }
err()  { printf '\033[1;31m[marabou]\033[0m %s\n' "$*" >&2; }

# The minimum Node.js major the server needs. The BINDING constraint is the
# vendored Jelly fork: the server spawns it once per package, and it hard-exits on
# an older Node ("Error: Node.js >=22.0.0 is required, you are running vX") — which
# surfaces as EVERY package analysis failing while the server itself looks healthy.
# Read the requirement from the fork's package.json so the two cannot drift; fall
# back to 22 if it can't be parsed.
required_node_major() {
  local v
  v="$(sed -n 's/.*"node"[[:space:]]*:[[:space:]]*">=[[:space:]]*\([0-9][0-9]*\).*/\1/p' \
        "$ROOT/vendor/jelly/package.json" 2>/dev/null | head -1)"
  [ -n "$v" ] && printf '%s' "$v" || printf '22'
}

# Verify the Node.js that WOULD launch the server is new enough. Returns non-zero
# (blocking the start) with actionable advice when it isn't — better to refuse than
# to start a server on which every scan silently fails.
check_node_version() {
  local req cur cur_major
  req="$(required_node_major)"
  if ! command -v node >/dev/null 2>&1; then
    err "Node.js was not found on PATH. Marabou needs Node.js >= ${req} (the Jelly analysis engine requires it)."
    err "Install it and try again, e.g.:  nvm install ${req} && nvm use ${req}"
    return 1
  fi
  cur="$(node -v 2>/dev/null)"                 # e.g. v20.12.2
  cur_major="${cur#v}"; cur_major="${cur_major%%.*}"
  if ! printf '%s' "$cur_major" | grep -qE '^[0-9]+$' || [ "$cur_major" -lt "$req" ]; then
    err "Unsupported Node.js: this shell runs ${cur:-unknown}, but Marabou needs Node.js >= ${req}.0.0."
    err "Jelly (the analysis engine, spawned once per package) hard-fails on older Node, so every"
    err "package analysis would fail with: 'Error: Node.js >=${req}.0.0 is required'."
    err "Fix — switch to a supported Node in THIS shell, then start Marabou from it:"
    err "    nvm install ${req} && nvm use ${req}    # or update your system Node"
    err "    $0 up"
    return 1
  fi
  log "Node.js ${cur} (>= ${req} required) — OK"
}

# --- Postgres -------------------------------------------------------------

db_running() { docker ps --format '{{.Names}}' 2>/dev/null | grep -qx "$DB_CONTAINER"; }

db_wait() {
  log "waiting for Postgres to accept connections…"
  for _ in $(seq 1 30); do
    if docker exec "$DB_CONTAINER" pg_isready -U "$POSTGRES_USER" >/dev/null 2>&1; then
      log "Postgres is ready."
      return 0
    fi
    sleep 1
  done
  err "Postgres did not become ready in time."
  return 1
}

db_up() {
  if db_running; then
    log "Postgres container already running."
  else
    log "starting Postgres…"
    # Prefer docker-compose; fall back to a host-network container if the
    # daemon can't set up the bridge network (host iptables issue).
    if docker compose -f "$ROOT/docker-compose.yml" up -d db 2>"$RUN_DIR/compose.err"; then
      :
    else
      warn "═══════════════════════════════════════════════════════════════════════"
      warn "docker compose FAILED (see $RUN_DIR/compose.err) — usually a host"
      warn "bridge/iptables issue. Falling back to a host-network container."
      warn "Fix docker networking when you can; this is a DEGRADED path."
      warn "═══════════════════════════════════════════════════════════════════════"
      docker rm -f "$DB_CONTAINER" >/dev/null 2>&1 || true
      # CRITICAL: mount the SAME persistent named volume compose uses. Without a
      # volume, Postgres uses fresh anonymous storage → an EMPTY database, and a
      # restart looks like total data loss. This mount is the whole fix.
      docker run -d --name "$DB_CONTAINER" --network host --restart unless-stopped \
        -e POSTGRES_USER="$POSTGRES_USER" -e POSTGRES_PASSWORD="$POSTGRES_PASSWORD" -e POSTGRES_DB="$POSTGRES_DB" \
        -v "$DB_VOLUME":/var/lib/postgresql/data \
        postgres:16 >/dev/null
    fi
  fi
  db_wait
  # Back up BEFORE applying migrations, so a schema change always has a restore
  # point. Skipped automatically when the DB is empty (never clobber good history).
  db_backup pre-migrate || true
  log "applying migrations…"
  ( cd "$ROOT" && DATABASE_URL="$DATABASE_URL" npm run --silent db:migrate )
}

# Dump the DB to backups/ (custom format). Skips when the DB has no user data
# (an empty/freshly-wiped DB), so an automatic pre-migrate backup never overwrites
# retained good dumps with an empty one. Keeps the most recent 20 dumps.
db_backup() {
  local tag="${1:-manual}"
  db_running || { warn "db_backup: Postgres not running — skipped."; return 1; }
  # Guard: only back up when there is real data (at least one project or scan).
  local rows
  rows="$(docker exec "$DB_CONTAINER" psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc \
    "select coalesce((select count(*) from projects),0) + coalesce((select count(*) from scans),0)" 2>/dev/null || echo 0)"
  if [ "${rows:-0}" = "0" ]; then
    log "db_backup: database is empty — nothing to back up (skipped)."
    return 0
  fi
  mkdir -p "$BACKUP_DIR"
  local ts file
  ts="$(date -u +%Y%m%dT%H%M%SZ)"
  file="$BACKUP_DIR/marabou-${tag}-${ts}.dump"
  if docker exec "$DB_CONTAINER" pg_dump -U "$POSTGRES_USER" -Fc "$POSTGRES_DB" > "$file" 2>/dev/null && [ -s "$file" ]; then
    log "backup written: ${file#"$ROOT"/} ($(du -h "$file" | cut -f1))"
    # Retention: keep the newest 20 dumps.
    ls -1t "$BACKUP_DIR"/marabou-*.dump 2>/dev/null | tail -n +21 | xargs -r rm -f
  else
    rm -f "$file"
    warn "db_backup: pg_dump failed."
    return 1
  fi
}

# Restore a dump into the DB. Usage: marabou.sh db-restore <file.dump>
db_restore() {
  local file="${1:-}"
  [ -n "$file" ] && [ -f "$file" ] || { err "db-restore: pass a dump file (see $BACKUP_DIR/)."; return 1; }
  db_running || { err "db-restore: Postgres not running (run 'db-up' first)."; return 1; }
  warn "Restoring $file — this REPLACES the current database contents."
  docker exec -i "$DB_CONTAINER" pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --clean --if-exists --no-owner < "$file"
  log "restore complete."
}

db_down() {
  log "stopping Postgres…"
  docker compose -f "$ROOT/docker-compose.yml" stop db >/dev/null 2>&1 || true
  docker rm -f "$DB_CONTAINER" >/dev/null 2>&1 || true
  log "Postgres stopped (data volume preserved)."
}

# --- Server ---------------------------------------------------------------

server_pid() { [ -f "$PID_FILE" ] && cat "$PID_FILE" 2>/dev/null || true; }
server_running() {
  local pid; pid="$(server_pid)"
  [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null
}

# Compile the packaged CLI (dist/) so `node dist/cli.js` and the `marabou` binary
# (package.json `bin`) are never older than the source the server runs from. The
# server itself runs `src/` through tsx and does not need it; the audit of
# 2026-12-02 found a dist/ 51 commits behind the docs that pointed at it.
ensure_dist() {
  if [ "${MARABOU_SKIP_BUILD:-}" = "1" ]; then return; fi
  log "compiling the CLI (dist/)…"
  ( cd "$ROOT" && npm run --silent build )
}

ensure_web() {
  if [ "${MARABOU_SKIP_WEB_BUILD:-}" = "1" ]; then return; fi
  if [ ! -f "$ROOT/web/dist/index.html" ]; then
    log "building the web UI (web/dist)…"
    ( cd "$ROOT" && npm run --silent web:build )
  else
    log "web/dist present (set MARABOU_SKIP_WEB_BUILD=0 and rebuild with 'npm run web:build' to refresh)."
  fi
}

web_build() {
  ensure_dist
  log "building the web UI (web/dist)…"
  ( cd "$ROOT" && npm run --silent web:build )
  if server_running; then
    log "rebuilt. The running server serves web/dist live — hard-refresh the browser (Ctrl+Shift+R)."
  else
    log "rebuilt. Start the server with '$0 up' to serve it."
  fi
}

# The PID of whoever is LISTENING on $PORT, whatever started it. The pid file can
# only ever describe processes this script started — a leftover from an earlier run
# (or a manually started server) still owns the port and must be found this way.
port_listener() {
  local out=''
  # NOTE the trailing `|| true`: nobody listening means grep/lsof exit non-zero, and
  # under `set -e -o pipefail` that would abort the caller's assignment — silently.
  if command -v ss >/dev/null 2>&1; then
    out="$(ss -lptnH "sport = :$PORT" 2>/dev/null | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2 || true)"
  elif command -v lsof >/dev/null 2>&1; then
    out="$(lsof -tiTCP:"$PORT" -sTCP:LISTEN 2>/dev/null | head -1 || true)"
  fi
  printf '%s' "$out"
}

# Does the server actually ANSWER? Liveness is the only trustworthy signal: a live
# pid proves nothing (the process can be a wrapper whose child died), and a served
# response can come from a stale process still holding the port.
server_responding() {
  curl -fs -o /dev/null --max-time 2 "http://$HOST:$PORT/" 2>/dev/null
}

server_up() {
  if server_running && server_responding; then
    log "server already running (pid $(server_pid)) at http://$HOST:$PORT"
    return
  fi
  # Verify the Node.js in this shell is new enough BEFORE launching — otherwise the
  # server starts fine but every Jelly-backed analysis fails (see check_node_version).
  check_node_version || return 1
  # Refuse to start on an occupied port. Otherwise the new server dies with
  # EADDRINUSE while the STALE one keeps answering — the script reports success and
  # you spend an hour wondering why your code changes have no effect.
  local squatter; squatter="$(port_listener)"
  if [ -n "$squatter" ]; then
    err "port $PORT is already taken by pid $squatter, which this script did not start."
    err "It is probably a leftover server serving STALE code. Stop it with:"
    err "    kill -- -$squatter   (or: $0 down)"
    return 1
  fi
  ensure_web
  log "starting server on http://$HOST:$PORT …"
  # Run the server in its OWN process group so the whole tree can be signalled at
  # once: `npx` spawns sh, which spawns node, and killing only the recorded pid left
  # the node GRANDCHILD alive holding the port — a "restart" that silently kept
  # serving the old code.
  #
  # The pid must be written by the group LEADER, not by the launching shell: `setsid`
  # forks when its caller is already a group leader, so `$!` would name the (already
  # exited) parent and the group kill would signal the wrong group. So `setsid bash`
  # records its own $$ — which IS the new PGID — and then `exec`s the server, keeping
  # that pid. Every descendant inherits the group.
  rm -f "$PID_FILE"   # never read a stale pid while the new one is being written
  # MARABOU_MAX_OLD_SPACE_MB (from .env) also raises the SERVER's own heap, not
  # just the workers': the workers get it as an explicit --max-old-space-size in
  # their execArgv (see util/heap.ts), while NODE_OPTIONS covers this process.
  if [ -n "${MARABOU_MAX_OLD_SPACE_MB:-}" ]; then
    export NODE_OPTIONS="--max-old-space-size=$MARABOU_MAX_OLD_SPACE_MB${NODE_OPTIONS:+ $NODE_OPTIONS}"
    log "analysis heap cap: ${MARABOU_MAX_OLD_SPACE_MB} MB per worker (MARABOU_MAX_OLD_SPACE_MB)"
  fi
  # The approx interpreter gets a cap of its OWN. Deliberately NOT folded into
  # NODE_OPTIONS above: that variable is inherited by every Node process in the
  # tree, which is exactly why the interpreter used to run on the analysis's
  # allowance. It is exported (the .env loader above did that) and the Jelly fork
  # applies it to that one child via execArgv.
  if [ -n "${JELLY_APPROX_MAX_OLD_SPACE_MB:-}" ]; then
    log "approx interpreter heap cap: ${JELLY_APPROX_MAX_OLD_SPACE_MB} MB (JELLY_APPROX_MAX_OLD_SPACE_MB)"
  fi
  ( cd "$ROOT" && \
    DATABASE_URL="$DATABASE_URL" PORT="$PORT" HOST="$HOST" \
    setsid bash -c "echo \$\$ > '$PID_FILE'; exec npx tsx src/server/main.ts" \
      >"$LOG_FILE" 2>&1 < /dev/null & )

  # The pid file is written by the child, so wait for it before judging liveness.
  for _ in $(seq 1 10); do
    if [ -s "$PID_FILE" ]; then break; fi
    sleep 0.5
  done

  # Wait for it to actually serve, not merely to exist.
  for _ in $(seq 1 30); do
    if server_responding; then break; fi
    server_running || break   # died early — stop waiting, show the log
    sleep 1
  done
  if server_responding; then
    log "server up (pid $(server_pid)). Open http://$HOST:$PORT — logs: $LOG_FILE"
  else
    err "server failed to start (not answering on http://$HOST:$PORT). Last log lines:"
    tail -n 20 "$LOG_FILE" >&2 || true
    kill_tree "$(server_pid)"
    rm -f "$PID_FILE"; return 1
  fi
}

# Kill a process GROUP (negative pid), then the pid itself as a fallback for a
# server started before this script grew `setsid`.
kill_tree() {
  local pid="$1" sig="${2:-TERM}"
  [ -n "$pid" ] || return 0
  kill "-$sig" -- "-$pid" 2>/dev/null || kill "-$sig" "$pid" 2>/dev/null || true
}

server_down() {
  local pid; pid="$(server_pid)"
  if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
    log "stopping server (pid $pid)…"
    kill_tree "$pid" TERM
    for _ in $(seq 1 10); do server_running || break; sleep 0.5; done
    if server_running; then kill_tree "$pid" KILL; fi
    log "server stopped."
  else
    log "server not running (no live pid file)."
  fi
  rm -f "$PID_FILE"

  # Belt and braces: whatever still holds the port — a pre-setsid leftover, a
  # manually started server — goes too, or the next `up` silently serves stale code.
  local squatter; squatter="$(port_listener)"
  if [ -n "$squatter" ]; then
    warn "pid $squatter still holds port $PORT (not started by this script) — stopping it."
    kill_tree "$squatter" TERM
    for _ in $(seq 1 10); do
      if [ -z "$(port_listener)" ]; then break; fi
      sleep 0.5
    done
    if [ -n "$(port_listener)" ]; then kill_tree "$(port_listener)" KILL; fi
  fi
  [ -z "$(port_listener)" ] || err "port $PORT is STILL held by pid $(port_listener)."
}

status() {
  # A live pid is not the same as a working server, and the port can be held by a
  # process this script never started — report what is actually true.
  local squatter; squatter="$(port_listener)"
  if server_running && server_responding; then
    log "server: RUNNING (pid $(server_pid)) — http://$HOST:$PORT"
  elif server_running; then
    warn "server: pid $(server_pid) is alive but NOT answering on http://$HOST:$PORT"
  elif [ -n "$squatter" ]; then
    warn "server: not ours, but pid $squatter holds port $PORT (stale server? run '$0 down')"
  else
    log "server: stopped"
  fi
  if db_running; then log "postgres: RUNNING ($DB_CONTAINER)"
  else log "postgres: stopped"; fi
}

# --- CLI ------------------------------------------------------------------

# Bring the global spec library up to date with the bundled examples/ (the seed
# only fills an EMPTY library): upserts bundled specs that are missing or whose
# content differs; keeps `enabled` and the user's own uploads. Needs the server.
specs_sync() {
  curl -fs -o /dev/null --max-time 2 "http://$HOST:$PORT/" 2>/dev/null \
    || { err "server is not running at http://$HOST:$PORT — start it first (marabou.sh up)"; exit 1; }
  curl -fsS -X POST "http://$HOST:$PORT/api/specs/sync" || { err "specs-sync failed"; exit 1; }
  echo
}

case "${1:-}" in
  up)        db_up; ensure_dist; server_up ;;
  down)      server_down; [ "${2:-}" = "--all" ] && db_down || true ;;
  restart)   server_down; db_up; server_up ;;
  rebuild)   web_build ;;
  status)    status ;;
  logs)      tail -n 100 -f "$LOG_FILE" ;;
  db-up)     db_up ;;
  db-down)   db_down ;;
  db-backup) db_backup "${2:-manual}" ;;
  db-restore) db_restore "${2:-}" ;;
  specs-sync) specs_sync ;;
  *)
    err "usage: $0 {up|down [--all]|restart|rebuild|status|logs|db-up|db-down|db-backup|db-restore <file>|specs-sync}"
    exit 2 ;;
esac
