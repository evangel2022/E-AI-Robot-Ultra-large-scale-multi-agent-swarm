#!/usr/bin/env bash
# Healthy = accepting connections AND in recovery (hot standby), as reported by
# the standby itself over 127.0.0.1. Optionally (P3_STANDBY_REQUIRE_STREAMING=1)
# also requires the WAL receiver to be actively streaming from the primary.
set -Eeuo pipefail
PGHOST="${P3_HEALTHCHECK_HOST:-127.0.0.1}"
PGPORT="${PGPORT:-5432}"
USER_NAME="${POSTGRES_USER:-p3}"
DB_NAME="${POSTGRES_DB:-p3swarm}"

pg_isready -h "${PGHOST}" -p "${PGPORT}" -U "${USER_NAME}" -d "${DB_NAME}" -t 4 >/dev/null 2>&1 || exit 1

IN_RECOVERY="$(PGPASSWORD="${POSTGRES_PASSWORD:-}" psql -h "${PGHOST}" -p "${PGPORT}" -U "${USER_NAME}" -d "${DB_NAME}" \
  -v ON_ERROR_STOP=1 -tAqc "SELECT pg_is_in_recovery()" 2>/dev/null)" || exit 1
[[ "${IN_RECOVERY}" == "t" ]] || exit 1

if [[ "${P3_STANDBY_REQUIRE_STREAMING:-0}" == "1" ]]; then
  STREAMING="$(PGPASSWORD="${POSTGRES_PASSWORD:-}" psql -h "${PGHOST}" -p "${PGPORT}" -U "${USER_NAME}" -d "${DB_NAME}" \
    -v ON_ERROR_STOP=1 -tAqc "SELECT COALESCE((SELECT status FROM pg_stat_wal_receiver LIMIT 1), 'none')" 2>/dev/null)" || exit 1
  [[ "${STREAMING}" == "streaming" ]] || exit 1
fi
exit 0
