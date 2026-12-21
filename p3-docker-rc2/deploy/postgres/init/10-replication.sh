#!/usr/bin/env bash
# Runs once on primary initdb via /docker-entrypoint-initdb.d (executed by the
# official postgres entrypoint while the temporary init server is up).
# Creates/updates the replication role from P3_REPL_PASSWORD using psql's
# \getenv so the secret is never placed on a command line or in an SQL file.
set -Eeuo pipefail

: "${P3_REPL_PASSWORD:?P3_REPL_PASSWORD must be set for replication role creation}"

psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER}" --dbname "${POSTGRES_DB}" <<'EOSQL'
\getenv repl_password P3_REPL_PASSWORD
\if :{?repl_password}
SELECT format('CREATE ROLE replicator WITH REPLICATION LOGIN PASSWORD %L', :'repl_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'replicator')\gexec
SELECT format('ALTER ROLE replicator WITH REPLICATION LOGIN PASSWORD %L', :'repl_password')\gexec
\else
\echo 'P3_REPL_PASSWORD is not set' 1>&2
\quit 3
\endif
EOSQL

echo "[10-replication] replication role 'replicator' ready (password from P3_REPL_PASSWORD)"

# Enable synchronous streaming replication for the FINAL server only.
# ALTER SYSTEM writes postgresql.auto.conf without reloading the running
# (temporary init) server, which has no standby yet - passing
# synchronous_standby_names on the command line would deadlock CREATE DATABASE
# and the schema init in wait_event=SyncRep. The final postmaster started by
# docker-entrypoint.sh reads postgresql.auto.conf and runs with RPO-0 sync rep.
# NOTE: with sync rep enabled, commits block in wait_event=SyncRep whenever
# the standby is not connected/acknowledging (verified on PG16: even with zero
# standbys connected, DDL/DML waits). Stopping the standby while workload runs
# therefore stalls primary writes until it returns; this is the availability
# trade-off of RPO=0 and is documented in docs/ and the lab report.
psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER}" --dbname "${POSTGRES_DB}" <<'EOSQL'
ALTER SYSTEM SET synchronous_standby_names = '*';
ALTER SYSTEM SET synchronous_commit = 'on';
EOSQL
echo "[10-replication] ALTER SYSTEM: synchronous_standby_names='*', synchronous_commit='on' written to postgresql.auto.conf for the final server"
