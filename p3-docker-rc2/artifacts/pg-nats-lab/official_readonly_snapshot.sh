#!/usr/bin/env bash
# READ-ONLY snapshot of the official p3docker PG/NATS state for the lab report.
# Only docker ps/inspect, healthcheck scripts and SELECT/SHOW/wget monitoring.
# No writes, no restarts, no stops, no volume changes.
set -uo pipefail
LOG="<workspace>/p3-docker/artifacts/pg-nats-lab/logs/pg-nats-official-readonly.log"
: > "$LOG"
exec > >(tee -a "$LOG") 2>&1
p() { printf '%s\n' "$1" | docker exec -i p3docker-db-primary sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -At -X'; }
s() { printf '%s\n' "$1" | docker exec -i p3docker-db-standby sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -At -X'; }
echo "=== official p3docker PG/NATS read-only snapshot $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
echo "--- p3docker containers (first column name, second status) ---"
docker ps --format '{{.Names}}|{{.Status}}' | grep '^p3docker-' | sort
echo "--- PG healthcheck scripts (exit code) ---"
docker exec p3docker-db-primary /usr/local/bin/pg-healthcheck-primary.sh; echo "primary_healthcheck_rc=$?"
docker exec p3docker-db-standby /usr/local/bin/pg-healthcheck-standby.sh; echo "standby_healthcheck_rc=$?"
echo "--- PG primary settings + replication ---"
p "SHOW synchronous_standby_names; SHOW synchronous_commit; SHOW wal_level; SHOW hot_standby; SELECT application_name||'|'||state||'|'||sync_state||'|'||sync_priority FROM pg_stat_replication;"
echo "--- PG standby recovery + wal receiver ---"
s "SELECT 'in_recovery='||pg_is_in_recovery(); SELECT 'wal_receiver='||status||' sender='||sender_host||':'||sender_port FROM pg_stat_wal_receiver;"
echo "--- PG official data counts (read-only; run is live) ---"
p "SELECT 'p3_workflows='||count(*) FROM p3_workflows; SELECT 'p3_tasks='||count(*) FROM p3_tasks; SELECT 'p3_results='||count(*) FROM p3_results; SELECT 'p3_events='||count(*) FROM p3_events; SELECT 'p3_fencing_counter='||value FROM p3_fencing_counter WHERE id=1;"
echo "--- NATS healthz / varz summary per node ---"
for n in 1 2 3; do
  echo "p3-nats-$n healthz: $(docker exec p3docker-nats-$n sh -c 'wget -qO- http://127.0.0.1:8222/healthz')"
  echo "p3-nats-$n varz: server_name=$(docker exec p3docker-nats-$n sh -c 'wget -qO- http://127.0.0.1:8222/varz' | grep -o '"server_name": *"[^"]*"' | head -1) cluster=$(docker exec p3docker-nats-$n sh -c 'wget -qO- http://127.0.0.1:8222/varz' | grep -o '"name": *"P3-DOCKER"' | head -1) num_routes=$(docker exec p3docker-nats-$n sh -c 'wget -qO- http://127.0.0.1:8222/routez' | grep -o '"num_routes": *[0-9]*' | head -1)"
done
echo "--- NATS /healthz all nodes ---"
for n in 1 2 3; do echo "p3-nats-$n: $(docker exec p3docker-nats-$n sh -c 'wget -qO- http://127.0.0.1:8222/healthz')"; done
echo "--- confirm no host ports published for DB/NATS (docker port) ---"
for c in p3docker-db-primary p3docker-db-standby p3docker-nats-1 p3docker-nats-2 p3docker-nats-3; do echo "$c ports: '$(docker port "$c" 2>&1 | tr '\n' ' ')'"; done
echo "=== snapshot done $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
