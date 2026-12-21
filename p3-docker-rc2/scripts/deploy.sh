#!/usr/bin/env bash
# One-click deploy (Linux/macOS/WSL with docker CLI + compose plugin).
# Does not publish images or modify host network/firewall.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ! -f .env ]]; then
  db_pw="$(openssl rand -hex 16 2>/dev/null || od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
  repl_pw="$(openssl rand -hex 16 2>/dev/null || od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
  sed -e "s/change-me-local-p3-db-password/${db_pw}/" -e "s/change-me-local-repl-password/${repl_pw}/" .env.example > .env
  chmod 600 .env 2>/dev/null || true
  echo "[deploy] .env generated with random local credentials (not committed; never reuse in production)"
fi
if grep -q 'change-me-local' .env; then echo "[deploy] .env still has placeholder credentials; refusing to deploy" >&2; exit 1; fi
docker compose -p p3docker --env-file .env -f compose.yaml up -d --build "${@}"
echo "[deploy] containers started; run scripts/health.ps1 or docker compose -p p3docker ps"
