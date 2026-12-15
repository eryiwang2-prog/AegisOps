#!/usr/bin/env bash
# Production daily backup (PostgreSQL + Attack Surface SQLite) and 7-source incremental CVE sync.
# Example crontab (02:30 daily):
#   30 2 * * * /path/to/vulnlens-tip/scripts/backup_and_sync.sh >> /var/log/vulnlens-ops.log 2>&1

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKUP_DIR="${BACKUP_DIR:-${ROOT_DIR}/backups}"
RETENTION_DAYS="${RETENTION_DAYS:-14}"
STAMP="$(date +%Y%m%d_%H%M%S)"

mkdir -p "${BACKUP_DIR}"

echo "[$(date -Iseconds)] 1/3 Backing up PostgreSQL (vulnhub)..."
docker exec vulnhub-postgres pg_dump -U "${POSTGRES_USER:-vulnhub}" "${POSTGRES_DB:-vulnhub}" \
  | gzip > "${BACKUP_DIR}/vulnhub_pg_${STAMP}.sql.gz"

echo "[$(date -Iseconds)] 2/3 Backing up Attack Surface SQLite (assets.db)..."
docker cp vulnlens-edr:/app/server/data/assets.db "${BACKUP_DIR}/edr_assets_${STAMP}.db" 2>/dev/null || true

echo "[$(date -Iseconds)] Cleaning backups older than ${RETENTION_DAYS} days..."
find "${BACKUP_DIR}" -type f \( -name "vulnhub_pg_*.sql.gz" -o -name "edr_assets_*.db" \) -mtime +"${RETENTION_DAYS}" -delete

echo "[$(date -Iseconds)] 3/3 Running incremental 7-source vulnerability feed sync..."
cd "${ROOT_DIR}"
python3 server/sync/real_ingest.py --stage kev
python3 server/sync/real_ingest.py --stage epss
python3 server/sync/real_ingest.py --stage nuclei
python3 server/sync/real_ingest.py --stage poc_github
python3 server/sync/real_ingest.py --stage osv
python3 server/sync/real_ingest.py --stage finalize

echo "[$(date -Iseconds)] Backup and sync completed successfully."
