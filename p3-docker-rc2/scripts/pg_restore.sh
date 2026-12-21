#!/usr/bin/env bash
# P3 Docker RC — logical PostgreSQL restore helper (run from host/WSL bash).
#
#   scripts/pg_restore.sh <backup.dump> [--container TARGET] [--db SCRATCH_DB]
#                         [--keep] [--no-verify] [--report FILE]
#
# SAFETY: restores ONLY into a FRESH SCRATCH database, never over the official
# run database. The target DB defaults to `p3swarm_restore_verify`; protected
# names (p3swarm, p3test, p3ha, p1swarm, p2swarm, p2control, postgres, ...) are
# refused unconditionally. The scratch DB is dropped after verification unless
# --keep is given. For a fully isolated restore test point --container at a
# scratch postgres container (e.g. p3pgtest-restore) with the same
# POSTGRES_USER/POSTGRES_PASSWORD; by default the helper only creates/drops the
# scratch database inside the target container and never touches its volumes
# or other databases.
#
# Steps: verify .sha256 (if present) -> drop/create scratch DB -> pg_restore
# --no-owner --no-privileges --exit-on-error (archive streamed over stdin, no
# password in argv) -> compare table list + per-table row counts against the
# .meta written by pg_backup.sh -> optionally drop scratch DB.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
CONTAINER="${P3_RESTORE_CONTAINER:-p3docker-db-primary}"
TARGET_DB="p3swarm_restore_verify"
KEEP=0
VERIFY=1
REPORT=""
BACKUP=""

usage() {
  cat <<'EOF'
Usage: pg_restore.sh <backup.dump> [options]
  --container NAME   running postgres container (default: p3docker-db-primary)
  --db NAME          fresh scratch database name (default: p3swarm_restore_verify)
  --keep             keep the scratch database after verification
  --no-verify        skip .meta count comparison (still checks pg_restore rc)
  --report FILE      write the verification report to FILE
  -h, --help         show this help
Protected DB names are refused: p3swarm p3test p3ha p1swarm p2swarm p2control postgres template0 template1.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --container) CONTAINER="${2:?}"; shift 2 ;;
    --db)        TARGET_DB="${2:?}"; shift 2 ;;
    --keep)      KEEP=1; shift ;;
    --no-verify) VERIFY=0; shift ;;
    --report)    REPORT="${2:?}"; shift 2 ;;
    -h|--help)   usage; exit 0 ;;
    -*) echo "unknown option: $1" >&2; usage >&2; exit 64 ;;
    *) [[ -z "$BACKUP" ]] || { echo "ERROR: more than one backup file given" >&2; exit 64; }; BACKUP="$1"; shift ;;
  esac
done
[[ -n "$BACKUP" ]] || { usage >&2; exit 64; }
[[ -f "$BACKUP" ]] || { echo "ERROR: backup file not found: $BACKUP" >&2; exit 1; }
[[ "$TARGET_DB" =~ ^[a-z_][a-z0-9_]*$ ]] || { echo "ERROR: unsafe scratch database name '$TARGET_DB' (lowercase identifier required)" >&2; exit 64; }
case "$TARGET_DB" in
  p3swarm|p3test|p3ha|p1swarm|p2swarm|p2control|postgres|template0|template1)
    echo "ERROR: refusing to restore into protected database '$TARGET_DB'; choose a fresh scratch DB name" >&2; exit 65 ;;
esac
if [[ "$TARGET_DB" != p3swarm_restore_* ]]; then
  echo "ERROR: scratch database must start with 'p3swarm_restore_' (got '$TARGET_DB')" >&2; exit 65
fi
docker inspect --format '{{.State.Running}}' "$CONTAINER" 2>/dev/null | grep -q '^true$' \
  || { echo "ERROR: target container '$CONTAINER' is not running" >&2; exit 1; }

BACKUP="$(cd "$(dirname "$BACKUP")" && pwd)/$(basename "$BACKUP")"
META="${BACKUP}.meta"
SHAFILE="${BACKUP}.sha256"
REPORT="${REPORT:-$ROOT_DIR/artifacts/pg-nats-lab/logs/pg-restore-$(date -u +%Y%m%dT%H%M%SZ).log}"
mkdir -p "$(dirname "$REPORT")"
exec > >(tee -a "$REPORT") 2>&1
echo "=== pg_restore $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
echo "backup: $BACKUP"
echo "target container: $CONTAINER  scratch db: $TARGET_DB"

if [[ -f "$SHAFILE" ]]; then
  ( cd "$(dirname "$BACKUP")" && sha256sum -c "$(basename "$SHAFILE")" ) || { echo "ERROR: sha256 mismatch/verification failed" >&2; exit 2; }
else
  echo "WARN: no .sha256 sidecar; skipping checksum verification"
fi

# All SQL/psql calls inherit POSTGRES_PASSWORD inside the container via PGPASSWORD.
target_psql() { # $1=db  (SQL on stdin)
  docker exec -i "$CONTAINER" sh -c \
    'PGPASSWORD="$POSTGRES_PASSWORD" exec psql -U "$POSTGRES_USER" -d "$1" -v ON_ERROR_STOP=1 -At -X' -- "$1"
}
admin_psql() { # SQL on stdin against maintenance DB 'postgres'
  docker exec -i "$CONTAINER" sh -c \
    'PGPASSWORD="$POSTGRES_PASSWORD" exec psql -U "$POSTGRES_USER" -d postgres -v ON_ERROR_STOP=1 -At -X'
}

echo "--- dropping/creating fresh scratch database '$TARGET_DB' ---"
admin_psql <<SQL
SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '${TARGET_DB}' AND pid <> pg_backend_pid();
DROP DATABASE IF EXISTS "${TARGET_DB}";
CREATE DATABASE "${TARGET_DB}";
SQL

echo "--- restoring archive (custom format, --no-owner --no-privileges --exit-on-error) ---"
docker exec -i -e "P3_RESTORE_DB=${TARGET_DB}" "$CONTAINER" sh -c \
  'PGPASSWORD="$POSTGRES_PASSWORD" exec pg_restore -U "$POSTGRES_USER" -d "$P3_RESTORE_DB" --no-owner --no-privileges --exit-on-error --no-password' \
  < "$BACKUP"
echo "pg_restore exit=0"

RC=0
if [[ "$VERIFY" -eq 1 && -f "$META" ]]; then
  echo "--- verifying restored catalog/counts against $(basename "$META") ---"
  declare -A EXPECT=()
  while IFS='=' read -r k v; do
    case "$k" in count.*) EXPECT["${k#count.}"]="$v" ;; esac
  done < "$META"
  mapfile -t ACTUAL_TABLES < <(printf "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename;\n" | target_psql "$TARGET_DB")
  declare -A ACTUAL=()
  for t in "${ACTUAL_TABLES[@]}"; do
    [[ -n "$t" ]] || continue
    ACTUAL["$t"]="$(printf 'SELECT count(*) FROM public."%s";\n' "$t" | target_psql "$TARGET_DB")"
  done
  mismatch=0
  for t in "${!EXPECT[@]}"; do
    if [[ -z "${ACTUAL[$t]+x}" ]]; then echo "MISSING table: $t (expected ${EXPECT[$t]} rows)"; mismatch=$((mismatch+1))
    elif [[ "${ACTUAL[$t]}" != "${EXPECT[$t]}" ]]; then echo "COUNT MISMATCH $t: backup=${EXPECT[$t]} restored=${ACTUAL[$t]}"; mismatch=$((mismatch+1)); fi
  done
  for t in "${!ACTUAL[@]}"; do [[ -n "${EXPECT[$t]+x}" ]] || { echo "UNEXPECTED table in restore: $t"; mismatch=$((mismatch+1)); }; done
  echo "tables expected=${#EXPECT[@]} restored=${#ACTUAL[@]} mismatches=${mismatch}"
  if [[ "$mismatch" -ne 0 ]]; then RC=3; echo "RESTORE VERIFY: FAIL"; else echo "RESTORE VERIFY: PASS (all table names and row counts match backup metadata)"; fi
elif [[ "$VERIFY" -eq 1 ]]; then
  echo "WARN: no .meta sidecar; skipping row-count verification"
fi

if [[ "$KEEP" -eq 1 ]]; then
  echo "scratch database '$TARGET_DB' KEPT in container '$CONTAINER' (drop manually when done)"
else
  echo "--- dropping scratch database '$TARGET_DB' ---"
  admin_psql <<SQL
SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '${TARGET_DB}' AND pid <> pg_backend_pid();
DROP DATABASE IF EXISTS "${TARGET_DB}";
SQL
  echo "scratch database dropped; official databases untouched"
fi
echo "report: $REPORT"
exit "$RC"
