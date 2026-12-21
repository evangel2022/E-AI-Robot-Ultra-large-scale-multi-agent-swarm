#!/usr/bin/env bash
# Isolated NATS 3-node JetStream lab (p3natstest-* containers/volumes/network).
# Never touches the official p3docker NATS containers. Uses the same p3-nats:local
# image + baked nats-1..3.conf as compose, no published host ports.
# Tests: full mesh, R3 stream + leader, Nats-Msg-Id dedupe, durable consumer,
# ack-wait redelivery, kill stream leader -> re-election -> publish/consume,
# restart node -> rejoin R3 -> final publish/consume.
set -uo pipefail
ROOT="<workspace>/p3-docker"
LAB="$ROOT/artifacts/pg-nats-lab"
LOG="$LAB/logs/nats-isolated-lab.log"
PY="$LAB/nats_lab.py"
STATE="$LAB/nats-lab-state.json"
SUMMARY="$LAB/nats-lab-summary.json"
NET=p3natstest-net
CLIENT=p3natstest-client
mkdir -p "$LAB/logs"
: > "$LOG"
rm -f "$STATE" "$SUMMARY"
exec > >(tee -a "$LOG") 2>&1

node_c() { echo "p3natstest-nats-$1"; }

cleanup() {
  docker rm -f "$CLIENT" "$(node_c 1)" "$(node_c 2)" "$(node_c 3)" >/dev/null 2>&1 || true
  docker volume rm p3natstest-nats-1-data p3natstest-nats-2-data p3natstest-nats-3-data >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup
echo "=== isolated p3natstest NATS lab start $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
echo "image: $(docker image inspect p3-nats:local --format '{{.Id}}' | cut -c1-19)  binary: $(docker run --rm --entrypoint /usr/local/bin/nats-server p3-nats:local -v 2>&1)"

docker network create "$NET" >/dev/null
for i in 1 2 3; do
  docker run -d --name "$(node_c "$i")" --hostname "p3-nats-$i" --network "$NET" --network-alias "p3-nats-$i" \
    --cap-drop ALL --security-opt no-new-privileges:true --cpus 0.5 --memory 256m \
    -v "p3natstest-nats-$i-data:/data" p3-nats:local -c "/etc/nats/nats-$i.conf" >/dev/null || { echo "FAIL: cannot start node $i"; exit 1; }
done
for i in 1 2 3; do
  ok=f
  for t in $(seq 1 40); do
    if docker exec "$(node_c "$i")" sh -c 'wget -qO- http://127.0.0.1:8222/healthz | grep -q ok' >/dev/null 2>&1; then ok=t; break; fi
    sleep 0.5
  done
  echo "node p3-nats-$i healthz=$ok"
  [[ "$ok" == "t" ]] || { echo "FAIL: nats node $i not healthy"; docker logs "$(node_c "$i")" 2>&1 | tail -20; exit 1; }
done
docker run -d --name "$CLIENT" --network "$NET" -v "$LAB:/lab" python:3.12-slim sleep 1800 >/dev/null || { echo "FAIL: cannot start python client"; exit 1; }

run_phase() {
  local phase="$1"; shift
  local out rc
  out="$(docker exec -i "$CLIENT" python3 - "$phase" "$@" < "$PY" 2>&1)"; rc=$?
  printf '%s\n' "$out" | tee -a "$LOG"
  return "$rc"
}

echo "--- phase 1: cluster + R3 stream + dedupe + durable consumer + redelivery ---"
run_phase phase1; rc1=$?
echo "phase1 exit=${rc1}"
if [[ "$rc1" -ne 0 || ! -f "$STATE" ]]; then echo "FAIL: phase1"; exit 1; fi
LEADER="$(python3 -c "import json;print(json.load(open('$STATE'))['leader_initial'])" 2>/dev/null || true)"
TARGET="p3natstest-${LEADER#p3-}"
echo "stream leader before kill: '${LEADER}' -> container '${TARGET}'"
if [[ -z "$LEADER" || "$(docker inspect --format '{{.State.Running}}' "$TARGET" 2>/dev/null)" != "true" ]]; then echo "FAIL: cannot resolve leader container"; exit 1; fi

echo "--- phase 2: kill stream-leader container ${TARGET} (docker stop, graceful), wait re-election ---"
T0="$(date +%s%3N)"
docker stop -t 15 "$TARGET" >/dev/null
STOP_MS=$(( $(date +%s%3N) - T0 ))
echo "docker stop ${TARGET} returned after ${STOP_MS} ms; container running=$(docker inspect --format '{{.State.Running}}' "$TARGET")"
echo "$TARGET stopped_after_ms=${STOP_MS}" >> "$LAB/nats-lab-facts.env"
run_phase phase2 --t0-ms "$T0"; rc2=$?
echo "phase2 exit=${rc2}"
if [[ "$rc2" -ne 0 ]]; then echo "FAIL: phase2"; exit 1; fi

echo "--- phase 3: restart ${TARGET}, wait rejoin to R3 + full mesh, final publish/consume ---"
T0="$(date +%s%3N)"
docker start "$TARGET" >/dev/null
echo "docker start ${TARGET} issued; container running=$(docker inspect --format '{{.State.Running}}' "$TARGET")"
run_phase phase3 --t0-ms "$T0"; rc3=$?
echo "phase3 exit=${rc3}"
echo "--- final container state ---"
docker ps -a --format '{{.Names}}|{{.Status}}' | grep -E '^p3natstest-' || true
echo "=== isolated p3natstest NATS lab done $(date -u +%Y-%m-%dT%H:%M:%SZ) rc=${rc3} ==="
exit "$rc3"
