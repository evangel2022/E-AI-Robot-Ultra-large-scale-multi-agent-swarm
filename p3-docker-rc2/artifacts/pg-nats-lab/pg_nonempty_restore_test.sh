#!/usr/bin/env bash
# Non-empty backup/restore round-trip in an isolated scratch container
# (p3pgtest-restore). Does NOT write to the official p3docker DB:
#   schema backup -> restore into scratch DB -> insert rows -> pg_backup of
#   seeded scratch DB -> pg_restore into a second fresh scratch DB -> verify
#   table names + row counts via .meta and spot-check values.
set -uo pipefail
ROOT="<workspace>/p3-docker"
LAB="$ROOT/artifacts/pg-nats-lab"
LOG="$LAB/logs/pg-nonempty-restore-test.log"
ENVFILE="$LAB/.pgnonempty.env"
C=p3pgtest-restore
NET=p3pgtest-net
VOL=p3pgtest-restore-data
SRC_DUMP="$LAB/backups/pgrestore-src.dump"
SEEDED="$LAB/backups/pgrestore-seeded.dump"
mkdir -p "$LAB/logs"
: > "$LOG"
exec > >(tee -a "$LOG") 2>&1
cleanup() {
  docker rm -f "$C" >/dev/null 2>&1 || true
  docker volume rm "$VOL" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -f "$ENVFILE"
}
trap cleanup EXIT
cleanup
DBPW="$(head -c 18 /dev/urandom | base64 | tr -d '/+=' | cut -c1-20)"
umask 077
printf 'POSTGRES_USER=p3\nPOSTGRES_PASSWORD=%s\nPOSTGRES_DB=postgres\n' "$DBPW" > "$ENVFILE"
umask 022

q() { # $1=db $2=sql
  printf '%s\n' "$2" | docker exec -i "$C" sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" exec psql -U "$POSTGRES_USER" -d "$1" -v ON_ERROR_STOP=1 -At -X' -- "$1"
}

echo "=== non-empty backup/restore round-trip $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
docker network create "$NET" >/dev/null
docker volume create "$VOL" >/dev/null
docker run -d --name "$C" --network "$NET" --env-file "$ENVFILE" -v "$VOL:/var/lib/postgresql/data" postgres:16 >/dev/null
for i in $(seq 1 40); do docker exec "$C" pg_isready -U p3 -d postgres >/dev/null 2>&1 && break; sleep 1; done

echo "--- 1) seed scratch DB from schema backup --db p3swarm_restore_seed ---"
bash "$ROOT/scripts/pg_restore.sh" "$SRC_DUMP" --container "$C" --db p3swarm_restore_seed --keep --report "$LAB/logs/pg-restore-seed-schema.log" >/dev/null || { echo "FAIL schema restore"; exit 1; }
q p3swarm_restore_seed "INSERT INTO p3_run_meta(key,value) VALUES ('lab.restore.nonempty.1','ok-1'),('lab.restore.nonempty.2','ok-2'); UPDATE p3_fencing_counter SET value=7 WHERE id=1; INSERT INTO p3_workflows(workflow_id,title,status) VALUES ('lab-wf-1','restore lab workflow 1','RUNNING'),('lab-wf-2','restore lab workflow 2','RUNNING'); INSERT INTO p3_tasks(task_id,workflow_id,task_type,status,payload,input_digest,idempotency_key) VALUES ('lab-task-1','lab-wf-1','lab','PENDING','{}'::jsonb,'digest-1','idem-1'),('lab-task-2','lab-wf-1','lab','PENDING','{}'::jsonb,'digest-2','idem-2');"
echo "seeded rows: p3_run_meta=$(q p3swarm_restore_seed "SELECT count(*) FROM p3_run_meta;") p3_workflows=$(q p3swarm_restore_seed "SELECT count(*) FROM p3_workflows;") p3_tasks=$(q p3swarm_restore_seed "SELECT count(*) FROM p3_tasks;") fencing_counter=$(q p3swarm_restore_seed "SELECT value FROM p3_fencing_counter WHERE id=1;")"

echo "--- 2) pg_backup.sh on the seeded scratch DB (non-empty source) ---"
bash "$ROOT/scripts/pg_backup.sh" --container "$C" --db p3swarm_restore_seed --out "$LAB/backups" --label pgrestore-seeded || { echo "FAIL backup"; exit 1; }
echo "seeded dump sha256: $(awk '{print $1}' "$SEEDED.sha256")"

echo "--- 3) pg_restore.sh seeded dump into fresh p3swarm_restore_verify (verified against .meta) ---"
bash "$ROOT/scripts/pg_restore.sh" "$SEEDED" --container "$C" --db p3swarm_restore_verify --keep --report "$LAB/logs/pg-restore-nonempty-verify.log"
RRC=$?
echo "pg_restore.sh exit=${RRC}"

echo "--- 4) independent spot checks on restored non-empty DB ---"
echo "run_meta: $(q p3swarm_restore_verify "SELECT string_agg(key||'='||value, ',' ORDER BY key) FROM p3_run_meta;")"
echo "workflows: $(q p3swarm_restore_verify "SELECT string_agg(workflow_id||':'||status, ',' ORDER BY workflow_id) FROM p3_workflows;")"
echo "tasks: $(q p3swarm_restore_verify "SELECT string_agg(task_id||':'||status, ',' ORDER BY task_id) FROM p3_tasks;")"
echo "fencing_counter: $(q p3swarm_restore_verify "SELECT value FROM p3_fencing_counter WHERE id=1;")"
echo "trigger count: $(q p3swarm_restore_verify "SELECT count(*) FROM pg_trigger WHERE tgname LIKE 'p3_%';")"
echo "--- 5) official DB untouched by this lab ---"
echo "official p3_tasks rows now: $(docker exec p3docker-db-primary sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" exec psql -U "$POSTGRES_USER" -d p3swarm -At -X -c "SELECT count(*) FROM p3_tasks;"' 2>/dev/null || echo n/a)"
echo "=== non-empty round-trip done $(date -u +%Y-%m-%dT%H:%M:%SZ), exit=$RRC ==="
exit "$RRC"
