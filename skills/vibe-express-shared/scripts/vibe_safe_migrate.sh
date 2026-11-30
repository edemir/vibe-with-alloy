#!/usr/bin/env bash
# ============================================================================
# Ring-2 Pre-DDL Snapshot Wrapper (`vibe_safe_migrate.sh`)
# Streams a zstd-compressed pg_dump to the app's isolated GCS Managed Folder
# BEFORE applying a SQL migration against AlloyDB Express.
# ============================================================================
set -euo pipefail

MIGRATION_SQL_FILE="${1:?Usage: vibe_safe_migrate.sh <migration.sql>}"
: "${DATABASE_URL:?DATABASE_URL must point to local AlloyDB Auth Proxy (:5432)}"
: "${VIBE_STATE_FOLDER:?VIBE_STATE_FOLDER must be gs://vibe-factory-state/tenants/<owner>/<app>/}"

TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
SNAPSHOT_URI="${VIBE_STATE_FOLDER%/}/snapshots/pre-ddl-${TIMESTAMP}.dump"

echo "[vibe-migrate] Taking Ring-2 pre-DDL snapshot -> ${SNAPSHOT_URI} ..."
pg_dump "${DATABASE_URL}" \
  --format=custom \
  --compress=zstd:3 \
  --no-owner \
  --no-privileges \
  | gcloud storage cp - "${SNAPSHOT_URI}"

echo "[vibe-migrate] Snapshot verified. Applying ${MIGRATION_SQL_FILE} ..."
psql "${DATABASE_URL}" --single-transaction --set ON_ERROR_STOP=1 --file "${MIGRATION_SQL_FILE}"
echo "[vibe-migrate] Migration succeeded cleanly."
