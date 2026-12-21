#!/usr/bin/env bash
# Healthy = accepting TCP connections, answering SQL as the app user, and NOT
# in recovery. Reads credentials from container env; never prints the password.
set -Eeuo pipefail
PGHOST="${P3_HEALTHCHECK_HOST:-127.0.0.1}"
PGPORT="${PGPORT:-5432}"
USER_NAME="${POSTGRES_USER:-p3}"
DB_NAME="${POSTGRES_DB:-p3swarm}"

pg_isready -h "${PGHOST}" -p "${PGPORT}" -U "${USER_NAME}" -d "${DB_NAME}" -t 4 >/dev/null 2>&1 || exit 1

IN_RECOVERY="$(PGPASSWORD="${POSTGRES_PASSWORD:-}" psql -h "${PGHOST}" -p "${PGPORT}" -U "${USER_NAME}" -d "${DB_NAME}" \
  -v ON_ERROR_STOP=1 -tAqc "SELECT pg_is_in_recovery()" 2>/dev/null)" || exit 1
[[ "${IN_RECOVERY}" == "f" ]] || exit 1

# Confirm the P3 schema is present (init completed) on the primary.
HAS_SCHEMA="$(PGPASSWORD="${POSTGRES_PASSWORD:-}" psql -h "${PGHOST}" -p "${PGPORT}" -U "${USER_NAME}" -d "${DB_NAME}" \
  -v ON_ERROR_STOP=1 -tAqc "SELECT to_regclass('public.p3_tasks') IS NOT NULL" 2>/dev/null)" || exit 1
[[ "${HAS_SCHEMA}" == "t" ]] || exit 1
exit 0
