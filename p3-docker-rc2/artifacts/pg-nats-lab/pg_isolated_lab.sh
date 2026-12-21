#!/usr/bin/env bash
# Isolated PostgreSQL primary/standby lab for the p3-postgres:local image.
# Separate project namespace (p3pgtest-* containers/volumes/network): never
# touches the official p3docker compose stack, P1/P2/P3 DBs or host ports.
# Covers: init/health, streaming sync replication, row commit visibility,
# standby outage -> primary commits block (RPO0 tradeoff) -> restart/catch-up,
# primary stop -> MANUAL promotion -> committed data/fencing counter retained
# -> new writes accepted with sync names reset. Cleans up afterwards.
set -uo pipefail
ROOT="<workspace>/p3-docker"
LAB="$ROOT/artifacts/pg-nats-lab"
LOG="$LAB/logs/pg-isolated-lab.log"
ENVFILE="$LAB/.pgtest.env"
FACTS="$LAB/pg-lab-facts.env"
NET=p3pgtest-net
P=p3pgtest-primary
S=p3pgtest-standby
VP=p3pgtest-pg-primary-data
VS=p3pgtest-pg-standby-data
mkdir -p "$LAB/logs"
: > "$LOG"
: > "$FACTS"
exec > >(tee -a "$LOG") 2>&1

fact() { printf '%s=%s\n' "$1" "$2" >> "$FACTS"; }
run_ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
now_ms() { date +%s%3N; }

p_sql() { printf '%s\n' "$1" | docker exec -i "$P" sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -At -X'; }
s_sql() { printf '%s\n' "$1" | docker exec -i "$S" sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -At -X'; }
wait_healthy() { # container healthcheck path
  local c="$1" hc="$2" i st
  for i in $(seq 1 60); do
    docker inspect --format '{{.State.Running}}' "$c" 2>/dev/null | grep -q true || return 1
    docker exec "$c" "$hc" >/dev/null 2>&1 && return 0
    sleep 1
  done
  return 1
}
wait_sync() {
  local i v
  for i in $(seq 1 40); do
    v="$(p_sql "SELECT coalesce(string_agg(sync_state,','),'NONE') FROM pg_stat_replication;")"
    [[ "$v" == "sync" ]] && return 0
    sleep 1
  done
  return 1
}
cleanup() {
  docker rm -f "$P" "$S" >/dev/null 2>&1 || true
  docker volume rm "$VP" "$VS" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -f "$ENVFILE"
}
trap cleanup EXIT

echo "=== isolated p3pgtest PG lab start $(run_ts) ==="
cleanup
rm -f "$FACTS"; : > "$FACTS"
DBPW="$(head -c 18 /dev/urandom | base64 | tr -d '/+=' | cut -c1-20)"
REPLPW="$(head -c 18 /dev/urandom | base64 | tr -d '/+=' | cut -c1-20)"
umask 077
printf 'POSTGRES_USER=p3\nPOSTGRES_DB=p3swarm\nPOSTGRES_PASSWORD=%s\nP3_REPL_PASSWORD=%s\n' "$DBPW" "$REPLPW" > "$ENVFILE"
umask 022
docker network create "$NET" >/dev/null
docker volume create "$VP" >/dev/null
docker volume create "$VS" >/dev/null

CAPS=(--cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add SETGID --cap-add SETUID --security-opt no-new-privileges:true)
t0=$(now_ms)
docker run -d --name "$P" --hostname p3-postgres-primary --network "$NET" --network-alias p3-postgres-primary \
  --env-file "$ENVFILE" -e P3_ROLE=primary -v "$VP:/var/lib/postgresql/data" "${CAPS[@]}" p3-postgres:local >/dev/null || { echo "primary run failed"; exit 1; }
wait_healthy "$P" /usr/local/bin/pg-healthcheck-primary.sh || { echo "FAIL: primary never healthy"; docker logs "$P" | tail -30; exit 1; }
primary_ready_ms=$(( $(now_ms) - t0 ))
echo "primary healthy in ${primary_ready_ms} ms"
fact primary_ready_ms "$primary_ready_ms"

docker run -d --name "$S" --hostname p3-postgres-standby --network "$NET" \
  --env-file "$ENVFILE" -e P3_ROLE=standby -e P3_PRIMARY_HOST=p3-postgres-primary -v "$VS:/var/lib/postgresql/data" "${CAPS[@]}" p3-postgres:local >/dev/null || { echo "standby run failed"; exit 1; }
wait_healthy "$S" /usr/local/bin/pg-healthcheck-standby.sh || { echo "FAIL: standby never healthy"; docker logs "$S" | tail -30; exit 1; }
standby_ready_ms=$(( $(now_ms) - t0 ))
echo "standby healthy in ${standby_ready_ms} ms"
fact standby_ready_ms "$standby_ready_ms"
wait_sync || { echo "FAIL: replication never reached sync"; exit 1; }
PSET="$(p_sql "SELECT current_setting('synchronous_standby_names')||'|'||current_setting('synchronous_commit')||'|'||current_setting('wal_level');")"
REP="$(p_sql "SELECT application_name||'|'||state||'|'||sync_state||'|'||sync_priority FROM pg_stat_replication;")"
SREC="$(s_sql "SELECT pg_is_in_recovery();")"
WR="$(s_sql "SELECT status||'|'||sender_host||':'||sender_port FROM pg_stat_wal_receiver;")"
echo "primary sync settings=$PSET"; echo "pg_stat_replication=$REP"; echo "standby in_recovery=$SREC wal_receiver=$WR"
fact primary_sync_settings "$PSET"; fact pg_stat_replication "$REP"; fact standby_in_recovery "$SREC"; fact standby_wal_receiver "$WR"
fact streaming_sync_state_ok "$([[ "$REP" == *'|streaming|sync|'* ]] && echo true || echo false)"

echo "--- committed row replicated to standby ($(run_ts)) ---"
p_sql "CREATE TABLE p3_lab_probe(id int PRIMARY KEY, note text, at timestamptz DEFAULT clock_timestamp()); INSERT INTO p3_lab_probe(id,note) VALUES (1,'sync-commit-row');"
n1=0; for i in $(seq 1 20); do n1="$(s_sql "SELECT count(*) FROM p3_lab_probe WHERE id=1;")"; [[ "$n1" == "1" ]] && break; sleep 0.5; done
echo "standby sees committed row id=1: $n1"
fact committed_row_visible_on_standby "$([[ "$n1" == "1" ]] && echo true || echo false)"

echo "--- stop standby; bounded client write should block in SyncRep ($(run_ts)) ---"
docker stop -t 20 "$S" >/dev/null
for i in $(seq 1 15); do docker inspect --format '{{.State.Running}}' "$S" | grep -q false && break; sleep 0.5; done
echo "standby running=$(docker inspect --format '{{.State.Running}}' "$S")"
out="$(timeout 8 docker exec -i "$P" sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -At -X -c "INSERT INTO p3_lab_probe(id,note) VALUES (2,'"'"'while-standby-down'"'"');"' 2>&1)"; rc=$?
echo "write while standby stopped: rc=${rc} (124=blocked until timeout) output=${out}"
fact write_blocked_while_standby_down "$([[ "$rc" == "124" ]] && echo true || echo false)"
fact write_while_standby_down_rc "$rc"
echo "pg_stat_replication while stopped: $(p_sql "SELECT coalesce(string_agg(application_name||'|'||state||'|'||sync_state, ','),'NONE') FROM pg_stat_replication;")"

echo "--- restart standby; sync resumes; blocked-window write retried ($(run_ts)) ---"
docker start "$S" >/dev/null
t1=$(now_ms)
wait_healthy "$S" /usr/local/bin/pg-healthcheck-standby.sh || { echo "FAIL: standby not healthy after restart"; exit 1; }
wait_sync || { echo "FAIL: sync not restored"; exit 1; }
recover_ms=$(( $(now_ms) - t1 ))
echo "standby healthy + sync restored in ${recover_ms} ms"
fact standby_recover_ms "$recover_ms"
p_sql "INSERT INTO p3_lab_probe(id,note) VALUES (2,'after-standby-return');"
n2=0; for i in $(seq 1 20); do n2="$(s_sql "SELECT count(*) FROM p3_lab_probe;")"; [[ "$n2" == "2" ]] && break; sleep 0.5; done
echo "standby rows after restart + new commit: $n2"
fact rows_after_standby_restart "$n2"

echo "--- primary stop + MANUAL promotion of standby ($(run_ts)) ---"
p_sql "INSERT INTO p3_lab_probe(id,note) VALUES (3,'before-failover'); UPDATE p3_fencing_counter SET value = value + 10 WHERE id = 1;"
pre_fence="$(p_sql "SELECT value FROM p3_fencing_counter WHERE id=1;")"; pre_rows="$(p_sql "SELECT count(*) FROM p3_lab_probe;")"
pre_lsn="$(p_sql "SELECT pg_current_wal_lsn();")"
echo "before failover: fencing_counter=$pre_fence rows=$pre_rows lsn=$pre_lsn"
fact pre_failover_fencing_counter "$pre_fence"; fact pre_failover_rows "$pre_rows"; fact pre_failover_lsn "$pre_lsn"
promote_start=$(now_ms)
docker stop -t 30 "$P" >/dev/null
echo "primary running=$(docker inspect --format '{{.State.Running}}' "$P")"
for i in $(seq 1 20); do r="$(s_sql "SELECT pg_is_in_recovery();")"; [[ "$r" == "t" ]] && break; sleep 0.25; done
echo "standby in_recovery before promote: $r"
promote_out="$(docker exec -u root "$S" /usr/local/bin/pg-promote-standby.sh 2>&1)"; prc=$?
echo "promote rc=${prc} output=${promote_out}"
promoted=t
for i in $(seq 1 60); do promoted="$(s_sql "SELECT pg_is_in_recovery();")"; [[ "$promoted" == "f" ]] && break; sleep 0.25; done
# New write on promoted standby: first attempt may race the reload of sync names; retry bounded.
wrc=1; wout=""
for i in $(seq 1 20); do
  wout="$(s_sql "INSERT INTO p3_lab_probe(id,note) VALUES (4,'after-promote'); UPDATE p3_fencing_counter SET value = value + 10 WHERE id = 1;" 2>&1)"; wrc=$?
  [[ "$wrc" == "0" ]] && break
  sleep 0.5
done
rto_ms=$(( $(now_ms) - promote_start ))
post_fence="$(s_sql "SELECT value FROM p3_fencing_counter WHERE id=1;")"; post_rows="$(s_sql "SELECT count(*) FROM p3_lab_probe;")"
post_sync="$(s_sql "SELECT coalesce(current_setting('synchronous_standby_names'),'<empty>');")"
post_rec="$(s_sql "SELECT pg_is_in_recovery();")"
echo "promoted in_recovery=$promoted; new write rc=$wrc; rto_ms=$rto_ms; post fencing_counter=$post_fence rows=$post_rows sync_names='${post_sync}'"
fact promote_rc "$prc"; fact promoted_in_recovery "$promoted"; fact post_promote_write_rc "$wrc"
fact post_failover_fencing_counter "$post_fence"; fact post_failover_rows "$post_rows"; fact post_failover_sync_names "$post_sync"
fact promote_rto_ms "$rto_ms"
fact rpo0_committed_rows_retained "$([[ "$post_rows" == "$pre_rows" || "$post_rows" -ge "$pre_rows" ]] && echo true || echo false)"
fact fencing_counter_nonrollback "$([[ "$post_fence" -gt "$pre_fence" ]] && echo true || echo false)"
fact old_primary_stopped "$([[ "$(docker inspect --format '{{.State.Running}}' "$P")" == "false" ]] && echo true || echo false)"
echo "old primary remains stopped (no dual primary, no rejoin tested); promoted standby is the only writer. DNS p3-postgres-primary NOT switched: application DSN switch is manual/NOT_RUN."
fact note "Manual promotion only; old primary not rejoined; application DSN switch to promoted standby not automated/verified."

echo "--- final container state ---"
docker ps -a --format '{{.Names}}|{{.Status}}' | grep -E '^p3pgtest-' || true
echo "=== isolated p3pgtest PG lab done $(run_ts) ==="
