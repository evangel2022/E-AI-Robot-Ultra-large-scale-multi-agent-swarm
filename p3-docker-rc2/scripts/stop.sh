#!/usr/bin/env bash
# Stop P3 Docker RC; keeps volumes unless --volumes is passed (explicit reset).
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ "${1:-}" == "--volumes" ]]; then
  echo "[stop] WARNING: removing p3docker volumes (p3-pg-*-data, p3-nats-*-data, p3-evidence)"
  docker compose -p p3docker --env-file .env -f compose.yaml down --remove-orphans -v
else
  docker compose -p p3docker --env-file .env -f compose.yaml down --remove-orphans
fi
