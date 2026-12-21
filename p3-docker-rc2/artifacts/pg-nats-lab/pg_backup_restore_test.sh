#!/usr/bin/env bash
# Backup/restore test: read-only pg_dump of the official p3docker-db-primary
# (official run DB is NOT written), restore into a FRESH scratch DB inside an
# isolated scratch container p3pgtest-restore (own volume/network), verify
# table list + row counts against backup .meta, then clean up scratch resources.
set -uo pipefail
ROOT="<workspace>/p3-docker"
LAB="$ROOT/artifacts/pg-nats-lab"
LOG="$LAB/logs/pg-backup-restore-test.log"
ENVFILE="$LAB/.pgrestore.env"
C=p3pgtest-restore
NET=p3pgtest-net
VOL=p3pgtest-restore-data
DUMP="$LAB/backups/pgrestore-src.dump"
mkdir -p "$LAB/logs" "$LAB/backups"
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
rm -f "$DUMP" "$DUMP.meta" "$DUMP.sha256"
DBPW="$(head -c 18 /dev/urandom | base64 | tr -d '/+=' | cut -c1-20)"
umask 077
printf 'POSTGRES_USER=p3\nPOSTGRES_PASSWORD=%s\nPOSTGRES_DB=postgres\n' "$DBPW" > "$ENVFILE"
umask 022

echo "=== backup/restore lab $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
echo "--- 1) read-only pg_dump of official p3docker-db-primary -> artifacts/pg-nats-lab/backups/pgrestore-src.dump ---"
bash "$ROOT/scripts/pg_backup.sh" --out "$LAB/backups" --label pgrestore-src || { echo "FAIL backup"; exit 1; }

echo "--- 2) start isolated scratch container $C (image postgres:16, own volume $VOL, network $NET) ---"
docker network create "$NET" >/dev/null
docker volume create "$VOL" >/dev/null
docker run -d --name "$C" --network "$NET" --env-file "$ENVFILE" -v "$VOL:/var/lib/postgresql/data" postgres:16 >/dev/null
for i in $(seq 1 40); do docker exec "$C" pg_isready -U p3 -d postgres >/dev/null 2>&1 && break; sleep 1; done
docker exec "$C" pg_isready -U p3 -d postgres

echo "--- 3) safety guard: restoring over protected official DB name must be refused ---"
bash "$ROOT/scripts/pg_restore.sh" "$DUMP" --container "$C" --db p3swarm 2>&1 | tail -2
echo "guard exit=${PIPESTATUS[0]} (expected 65)"

echo "--- 4) restore into fresh scratch DB p3swarm_restore_verify (--keep for inspection) ---"
bash "$ROOT/scripts/pg_restore.sh" "$DUMP" --container "$C" --db p3swarm_restore_verify --keep --report "$LAB/logs/pg-restore-verify.log"
RRC=$?
echo "pg_restore.sh exit=${RRC}"

echo "--- 5) independent spot checks on restored scratch DB ---"
qs() { printf '%s\n' "$1" | docker exec -i "$C" sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" exec psql -U "$POSTGRES_USER" -d p3swarm_restore_verify -v ON_ERROR_STOP=1 -At -X'; }
echo "restored tables: $(qs "SELECT count(*) FROM pg_tables WHERE schemaname='public';")"
echo "p3_tasks rows: $(qs "SELECT count(*) FROM p3_tasks;")  p3_fencing_counter: $(qs "SELECT value FROM p3_fencing_counter WHERE id=1;")"
echo "p3 schema triggers present: $(qs "SELECT count(*) FROM pg_trigger WHERE tgname LIKE 'p3_%';")"
echo "p3_workflows rows: $(qs "SELECT count(*) FROM p3_workflows;")  p3_run_meta rows: $(qs "SELECT count(*) FROM p3_run_meta;")"
SRC_TABLES="$(grep -c '^count\.' "$DUMP.meta")"
echo "backup meta table count: $SRC_TABLES"

echo "--- 6) confirm official primary has NO scratch DB and official tables unchanged by restore ---"
OFF_DBS="$(docker exec p3docker-db-primary sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" exec psql -U "$POSTGRES_USER" -d postgres -At -X -c "SELECT datname FROM pg_database WHERE datname LIKE '"'"'p3swarm_restore%'"'"';"')"
echo "scratch DBs on official primary: '${OFF_DBS}' (expected empty)"
echo "official p3_tasks rows: $(docker exec p3docker-db-primary sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" exec psql -U "$POSTGRES_USER" -d p3swarm -At -X -c "SELECT count(*) FROM p3_tasks;"')"
echo "=== backup/restore lab done $(date -u +%Y-%m-%dT%H:%M:%SZ), exit=$RRC ==="
exit "$RRC"
