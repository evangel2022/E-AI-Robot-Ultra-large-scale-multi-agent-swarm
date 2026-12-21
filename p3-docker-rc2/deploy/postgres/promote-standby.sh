#!/usr/bin/env bash
# MANUAL controlled promotion of the P3 standby (local RC helper; NOT automatic
# failover and NOT a HA manager). Run from the host:
#   docker exec -u root p3docker-db-standby /usr/local/bin/pg-promote-standby.sh
# After promotion the standby leaves recovery and becomes read-write. The old
# primary MUST stay stopped (or be re-cloned as a standby) to avoid split-brain.
# The compose DNS name p3-postgres-primary does NOT automatically follow the
# promoted container: the application DSN must be switched by the operator
# (no automatic client failover is claimed for this RC).
set -Eeuo pipefail
PGDATA="${PGDATA:-/var/lib/postgresql/data}"
PG_BIN="/usr/lib/postgresql/16/bin"
USER_NAME="${POSTGRES_USER:-p3}"
DB_NAME="${POSTGRES_DB:-p3swarm}"

if [[ "$(id -u)" -eq 0 ]]; then
  gosu postgres "${PG_BIN}/pg_ctl" -D "${PGDATA}" promote -w -t 60
  # The standby inherited synchronous_standby_names='*' from the primary's
  # postgresql.auto.conf via basebackup. On the promoted server there is no
  # synchronous standby, so reset it (async) or every commit would wait in
  # SyncRep forever. This is MANUAL promotion: RPO after promotion is no
  # longer guarded by a synchronous standby until a new one is configured.
  gosu postgres psql -U "${USER_NAME}" -d "${DB_NAME}" -v ON_ERROR_STOP=1 \
    -c "ALTER SYSTEM RESET synchronous_standby_names;" \
    -c "ALTER SYSTEM SET synchronous_commit = 'on';" \
    -c "SELECT pg_reload_conf();" >/dev/null
  echo "[pg-promote] standby promoted to read-write primary; synchronous_standby_names reset (async until a new standby is configured)"
else
  "${PG_BIN}/pg_ctl" -D "${PGDATA}" promote -w -t 60
  psql -U "${USER_NAME}" -d "${DB_NAME}" -v ON_ERROR_STOP=1 \
    -c "ALTER SYSTEM RESET synchronous_standby_names;" \
    -c "ALTER SYSTEM SET synchronous_commit = 'on';" \
    -c "SELECT pg_reload_conf();" >/dev/null
  echo "[pg-promote] standby promoted to read-write primary; synchronous_standby_names reset (async until a new standby is configured)"
fi
