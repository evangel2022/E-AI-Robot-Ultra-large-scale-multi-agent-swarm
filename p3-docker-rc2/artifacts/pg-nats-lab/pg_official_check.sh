#!/usr/bin/env bash
# Non-destructive replication checks against the running official p3docker compose
# pair: sync state, committed-row visibility, standby outage blocking + recovery.
# Uses only a temporary probe table (dropped at the end). Never prints passwords.
set -uo pipefail
LOG="${1:-<workspace>/p3-docker/artifacts/pg-nats-lab/logs/pg-official-replication.log}"
exec > >(tee -a "$LOG") 2>&1

P=p3docker-db-primary
S=p3docker-db-standby
p_sql() { printf '%s\n' "$1" | docker exec -i "$P" sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -At -X'; }
s_sql() { printf '%s\n' "$1" | docker exec -i "$S" sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -At -X'; }

echo "=== official p3docker PG replication check $(date -Is) ==="
echo "--- primary settings / pg_stat_replication ---"
p_sql "SHOW synchronous_standby_names; SHOW synchronous_commit; SHOW wal_level; SHOW hot_standby; SELECT application_name||'|'||state||'|'||sync_state||'|'||sync_priority FROM pg_stat_replication;"
echo "--- standby recovery / wal receiver ---"
s_sql "SELECT 'in_recovery='||pg_is_in_recovery(); SELECT 'wal_receiver='||status||' sender='||sender_host||':'||sender_port FROM pg_stat_wal_receiver; SELECT 'receive_lsn='||pg_last_wal_receive_lsn()||' replay_lsn='||pg_last_wal_replay_lsn();"

echo "--- probe table: create + sync commit + standby visibility ($(date -Is)) ---"
p_sql "DROP TABLE IF EXISTS p3_lab_probe; CREATE TABLE p3_lab_probe(id int PRIMARY KEY, note text, at timestamptz DEFAULT clock_timestamp()); INSERT INTO p3_lab_probe(id,note) VALUES (1,'sync-commit-row'); SELECT 'commit_lsn='||pg_current_wal_lsn();"
for i in $(seq 1 20); do
  n="$(s_sql "SELECT count(*) FROM p3_lab_probe WHERE id=1;")"
  [[ "$n" == "1" ]] && break
  sleep 0.5
done
echo "standby sees row id=1: ${n:-ERROR} (poll ${i})"

echo "--- stop standby; write with statement_timeout=3000ms (expected SyncRep timeout) ($(date -Is)) ---"
docker stop -t 20 "$S"
sleep 2
out="$(p_sql "SET statement_timeout='3000ms'; INSERT INTO p3_lab_probe(id,note) VALUES (2,'during-standby-down');" 2>&1)"; rc=$?
echo "write while standby stopped: rc=${rc} output=${out}"
echo "pg_stat_replication while standby stopped: $(p_sql "SELECT coalesce(string_agg(application_name||'|'||state||'|'||sync_state, ','),'NONE') FROM pg_stat_replication;")"

echo "--- restart standby; wait healthy + sync; retry write ($(date -Is)) ---"
docker start "$S" >/dev/null
healthy=f; sync=none
for i in $(seq 1 40); do
  sleep 1
  healthy="$(docker inspect --format '{{.State.Health.Status}}' "$S" 2>/dev/null || echo unknown)"
  sync="$(p_sql "SELECT coalesce(string_agg(sync_state,','),'NONE') FROM pg_stat_replication;")"
  [[ "$healthy" == "healthy" && "$sync" == "sync" ]] && break
done
echo "standby health=${healthy} sync_state=${sync} after ${i}s"
out="$(p_sql "INSERT INTO p3_lab_probe(id,note) VALUES (2,'after-standby-return');" 2>&1)"; rc=$?
echo "write after standby return: rc=${rc} output=${out}"
for i in $(seq 1 20); do
  n="$(s_sql "SELECT count(*) FROM p3_lab_probe;")"
  [[ "$n" == "2" ]] && break
  sleep 0.5
done
echo "standby sees rows count: ${n:-ERROR} (poll ${i})"

echo "--- cleanup probe table; verify drop replicated ---"
p_sql "DROP TABLE p3_lab_probe;"
sleep 1
echo "standby probe table dropped (t=yes): $(s_sql "SELECT to_regclass('public.p3_lab_probe') IS NULL;")"
echo "--- final state $(date -Is) ---"
p_sql "SELECT application_name||'|'||state||'|'||sync_state FROM pg_stat_replication;"
docker ps --format '{{.Names}}|{{.Status}}' | grep '^p3docker' || true
echo "=== done ==="
