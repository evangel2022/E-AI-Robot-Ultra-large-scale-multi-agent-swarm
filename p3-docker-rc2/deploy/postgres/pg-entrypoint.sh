#!/usr/bin/env bash
# P3 Docker RC PostgreSQL entrypoint. Runs as root inside the container and
# delegates to the official postgres:16 docker-entrypoint.sh (which drops
# privileges to the postgres OS user via gosu).
#
# P3_ROLE=primary : normal initdb + /docker-entrypoint-initdb.d (10-replication.sh
#                   creates the replicator role from P3_REPL_PASSWORD, then
#                   20-p3-schema.sql applies the P3 schema), then serve with
#                   synchronous streaming replication enabled.
# P3_ROLE=standby : wait for primary, pg_basebackup (-Fp -Xs -R) into empty
#                   PGDATA, then serve as a hot standby. On restart an existing
#                   PG_VERSION is reused (no re-clone); a stale/broken partial
#                   data dir without PG_VERSION is wiped and re-cloned.
set -Eeuo pipefail

PGDATA="${PGDATA:-/var/lib/postgresql/data}"
export PGDATA
P3_ROLE="${P3_ROLE:-primary}"
PRIMARY_HOST="${P3_PRIMARY_HOST:-p3-postgres-primary}"
PRIMARY_PORT="${P3_PRIMARY_PORT:-5432}"
P3_REPL_USER="${P3_REPL_USER:-replicator}"
P3_WAIT_TIMEOUT="${P3_WAIT_TIMEOUT:-180}"
PG_BIN="/usr/lib/postgresql/16/bin"
HBA_FILE="/etc/postgresql/p3/pg_hba.conf"

log() { printf '[pg-entrypoint] %s\n' "$*" >&2; }

: "${POSTGRES_USER:=p3}"
: "${POSTGRES_DB:=p3swarm}"
export POSTGRES_USER POSTGRES_DB

# Common server options. hba_file is our explicit, read-only file so that the
# replication rule and scram-sha-256 auth are deterministic on both roles.
COMMON_ARGS=(
  -c "hba_file=${HBA_FILE}"
  -c "listen_addresses=*"
  -c "port=${PGPORT:-5432}"
  -c "password_encryption=scram-sha-256"
  -c "wal_level=replica"
  -c "max_wal_senders=10"
  -c "wal_keep_size=256MB"
  -c "hot_standby=on"
  -c "logging_collector=off"
  -c "log_line_prefix=%m [%p] %q%u@%d "
)

wait_for_primary() {
  local deadline=$((SECONDS + P3_WAIT_TIMEOUT))
  log "waiting for primary ${PRIMARY_HOST}:${PRIMARY_PORT} to accept replication connections (timeout ${P3_WAIT_TIMEOUT}s)"
  while (( SECONDS < deadline )); do
    if PGPASSWORD="${P3_REPL_PASSWORD:-}" "${PG_BIN}/pg_isready" \
         -h "${PRIMARY_HOST}" -p "${PRIMARY_PORT}" -U "${P3_REPL_USER}" -d postgres -t 3 >/dev/null 2>&1; then
      log "primary is ready"
      return 0
    fi
    sleep 2
  done
  log "ERROR: primary ${PRIMARY_HOST}:${PRIMARY_PORT} not ready after ${P3_WAIT_TIMEOUT}s"
  return 1
}

clone_from_primary() {
  local empty_dir=1
  if [[ -d "${PGDATA}" ]] && [[ -n "$(ls -A "${PGDATA}" 2>/dev/null || true)" ]]; then
    empty_dir=0
  fi
  # A previous interrupted basebackup can leave partial files without PG_VERSION.
  # Only wipe PGDATA when it is not an initialized cluster (no PG_VERSION).
  if [[ "${empty_dir}" -eq 0 ]]; then
    log "PGDATA has no PG_VERSION (partial clone?); cleaning ${PGDATA} before re-clone"
    find "${PGDATA}" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +
  fi
  install -d -m 0700 -o postgres -g postgres "${PGDATA}"

  local deadline=$((SECONDS + P3_WAIT_TIMEOUT))
  local attempt=0
  while (( SECONDS < deadline )); do
    attempt=$((attempt + 1))
    log "pg_basebackup attempt ${attempt} from ${PRIMARY_HOST}:${PRIMARY_PORT} as ${P3_REPL_USER}"
    # PGPASSWORD is passed through the environment of the child only (never argv).
    if gosu postgres env PGPASSWORD="${P3_REPL_PASSWORD:-}" "${PG_BIN}/pg_basebackup" \
         -h "${PRIMARY_HOST}" -p "${PRIMARY_PORT}" -U "${P3_REPL_USER}" \
         -D "${PGDATA}" -Fp -Xs -P -R --checkpoint=fast --no-password; then
      log "pg_basebackup complete; standby.signal and primary_conninfo written by -R"
      return 0
    fi
    log "pg_basebackup attempt ${attempt} failed; cleaning partial PGDATA and retrying"
    find "${PGDATA}" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +
    sleep 2
  done
  log "ERROR: pg_basebackup did not succeed within ${P3_WAIT_TIMEOUT}s"
  return 1
}

case "${P3_ROLE}" in
  primary)
    if [[ -z "${POSTGRES_PASSWORD:-}" ]]; then
      log "ERROR: POSTGRES_PASSWORD is required"
      exit 1
    fi
    if [[ -z "${P3_REPL_PASSWORD:-}" ]]; then
      log "ERROR: P3_REPL_PASSWORD is required (used by 10-replication.sh)"
      exit 1
    fi
    log "role=primary db=${POSTGRES_DB} user=${POSTGRES_USER}; synchronous replication is enabled from postgresql.auto.conf (set by init/10-replication.sh) once init finishes"
    # docker-entrypoint.sh performs initdb + init scripts on a fresh PGDATA and
    # execs postgres with our options. No init scripts are re-run on restart.
    #
    # IMPORTANT: do NOT pass synchronous_standby_names on the command line here.
    # docker-entrypoint.sh starts a TEMPORARY init server (before any standby
    # can exist) and blocks CREATE DATABASE / schema DDL if sync replication is
    # requested with no standby connected (wait_event=SyncRep). Instead,
    # init/10-replication.sh runs ALTER SYSTEM, which writes postgresql.auto.conf
    # only (no reload): init stays async, and the FINAL server starts with
    # synchronous_standby_names='*' + synchronous_commit=on.
    exec /usr/local/bin/docker-entrypoint.sh postgres \
      "${COMMON_ARGS[@]}" \
      -c "wal_sender_timeout=30s" \
      -c "wal_receiver_timeout=30s" \
      -c "checkpoint_timeout=5min" \
      -c "max_wal_size=1GB"
    ;;
  standby)
    if [[ -z "${P3_REPL_PASSWORD:-}" ]]; then
      log "ERROR: P3_REPL_PASSWORD is required for standby basebackup"
      exit 1
    fi
    if [[ -s "${PGDATA}/PG_VERSION" ]]; then
      log "role=standby existing cluster found in ${PGDATA}; skipping basebackup (hot standby restart)"
    else
      wait_for_primary
      clone_from_primary
    fi
    log "role=standby starting postgres in hot standby mode (follows primary via primary_conninfo from -R)"
    exec /usr/local/bin/docker-entrypoint.sh postgres \
      "${COMMON_ARGS[@]}" \
      -c "wal_receiver_timeout=30s"
    ;;
  *)
    log "ERROR: unsupported P3_ROLE='${P3_ROLE}' (expected primary|standby)"
    exit 2
    ;;
esac
