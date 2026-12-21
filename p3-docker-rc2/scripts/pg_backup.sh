#!/usr/bin/env bash
# P3 Docker RC — logical PostgreSQL backup helper (run from host/WSL bash).
#
#   scripts/pg_backup.sh [--container p3docker-db-primary] [--db p3swarm]
#                        [--out DIR] [--label LABEL]
#
# What it does
#   * runs `pg_dump -Fc` INSIDE the running primary container and streams the
#     custom-format archive to a host file (atomic .part -> final rename);
#   * uses the container's own POSTGRES_PASSWORD/POSTGRES_USER environment
#     through PGPASSWORD inside the container, so the password never appears
#     in host argv, logs, or the repository;
#   * validates the archive TOC with `pg_restore -l`, writes `.sha256` and a
#     `.meta` file (timestamp, server version, sha256, per-table row counts)
#     used by pg_restore.sh to verify a restored scratch database;
#   * READ-ONLY against the database (pg_dump + SELECT count(*) only).
#
# Default output dir: p3-docker-rc2/artifacts/pg-nats-lab/backups
# Override with --out or P3_BACKUP_DIR. Never touches the official data volumes.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
CONTAINER="${P3_BACKUP_CONTAINER:-p3docker-db-primary}"
DB="${P3_BACKUP_DB:-p3swarm}"
OUT_DIR="${P3_BACKUP_DIR:-$ROOT_DIR/artifacts/pg-nats-lab/backups}"
LABEL=""

usage() {
  sed -n '2,22p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
  cat <<'EOF'
Options:
  --container NAME   running postgres container (default: p3docker-db-primary)
  --db NAME          database to dump (default: p3swarm)
  --out DIR          output directory (default: p3-docker-rc2/artifacts/pg-nats-lab/backups)
  --label LABEL      filename label (default: UTC timestamp)
  -h, --help         show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --container) CONTAINER="${2:?}"; shift 2 ;;
    --db)        DB="${2:?}"; shift 2 ;;
    --out)       OUT_DIR="${2:?}"; shift 2 ;;
    --label)     LABEL="${2:?}"; shift 2 ;;
    -h|--help)   usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage >&2; exit 64 ;;
  esac
done

command -v docker >/dev/null 2>&1 || { echo "ERROR: docker CLI not found" >&2; exit 127; }
docker inspect --format '{{.State.Running}}' "$CONTAINER" 2>/dev/null | grep -q '^true$' \
  || { echo "ERROR: container '$CONTAINER' is not running" >&2; exit 1; }
[[ "$DB" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || { echo "ERROR: unsafe database name '$DB'" >&2; exit 64; }

mkdir -p "$OUT_DIR"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
NAME="${LABEL:-${DB}-${STAMP}}"
DUMP="$OUT_DIR/${NAME}.dump"
META="$OUT_DIR/${NAME}.dump.meta"
SHAFILE="$OUT_DIR/${NAME}.dump.sha256"
PART="$OUT_DIR/.${NAME}.dump.part"
rm -f "$PART"

# psql/pg_dump helper: the SQL / arguments are passed via stdin or non-secret
# env only; PGPASSWORD is expanded inside the container from POSTGRES_PASSWORD.
run_psql() {
  printf '%s\n' "$1" | docker exec -i "$CONTAINER" sh -c \
    'PGPASSWORD="$POSTGRES_PASSWORD" exec psql -U "$POSTGRES_USER" -d "$1" -v ON_ERROR_STOP=1 -At -X' -- "$DB"
}

echo "[pg_backup] dumping database '$DB' from container '$CONTAINER'"
echo "[pg_backup] target: $DUMP"
docker exec "$CONTAINER" sh -c \
  'PGPASSWORD="$POSTGRES_PASSWORD" exec pg_dump -U "$POSTGRES_USER" -d "$1" -Fc -Z 6 --no-owner --no-privileges --no-password' \
  -- "$DB" > "$PART" || { rm -f "$PART"; echo "ERROR: pg_dump failed" >&2; exit 1; }
[[ -s "$PART" ]] || { rm -f "$PART"; echo "ERROR: empty dump" >&2; exit 1; }

# Validate the archive can be listed before publishing it.
docker exec -i "$CONTAINER" pg_restore -l < "$PART" > /dev/null \
  || { rm -f "$PART"; echo "ERROR: pg_restore -l rejected the archive" >&2; exit 1; }
mv -f "$PART" "$DUMP"

HASH="$(sha256sum "$DUMP" | awk '{print $1}')"
BYTES="$(wc -c < "$DUMP" | tr -d ' ')"
( cd "$OUT_DIR" && printf '%s  %s\n' "$HASH" "$(basename "$DUMP")" > "$(basename "$SHAFILE")" )

PG_VERSION="$(docker exec "$CONTAINER" pg_dump --version | tr -d '\r')"
SERVER_VERSION="$(run_psql "SHOW server_version;")"
CREATED_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
TABLES="$(run_psql "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename;")"
TABLE_COUNT="$(printf '%s\n' "$TABLES" | grep -c . || true)"

{
  printf 'backup_file=%s\n' "$(basename "$DUMP")"
  printf 'created_utc=%s\n' "$CREATED_UTC"
  printf 'source_container=%s\n' "$CONTAINER"
  printf 'source_db=%s\n' "$DB"
  printf 'sha256=%s\n' "$HASH"
  printf 'bytes=%s\n' "$BYTES"
  printf 'pg_dump_version=%s\n' "$PG_VERSION"
  printf 'server_version=%s\n' "$SERVER_VERSION"
  printf 'table_count=%s\n' "$TABLE_COUNT"
} > "$META"
while IFS= read -r t; do
  [[ -n "$t" ]] || continue
  c="$(run_psql "SELECT count(*) FROM public.\"$t\";")"
  printf 'count.%s=%s\n' "$t" "$c" >> "$META"
done <<< "$TABLES"

echo "[pg_backup] OK sha256=$HASH bytes=$BYTES tables=$TABLE_COUNT"
echo "[pg_backup] dump: $DUMP"
echo "[pg_backup] meta: $META"
echo "[pg_backup] sha256 file: $SHAFILE"
