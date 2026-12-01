#!/usr/bin/env bash
# ============================================================================
# Governed Deployment Entrypoint (`vibe_deploy.sh`)
#
# Security Posture (Zero Client-Trusted `_OWNER_EMAIL`):
#   - Runs local pre-flight AST admission + `vibe_lint.py` + secret scan first.
#   - In `--mode=broker` (Shared Project `prj-vibe-factory` default):
#     Builders NEVER call `gcloud builds submit` (blocked by IAM Deny Policy so
#     `_OWNER_EMAIL` can never be spoofed). Instead, this script uploads a
#     SHA-256-verified tarball into the caller's own GCS Managed Folder
#     (`gs://vibe-factory-state/tenants/<owner>/<app>/staging/`) and calls the
#     IAP-protected `vibe-provisioner` endpoint (`POST /v1/deploy`) with a
#     signed OIDC Bearer token — `vibe-provisioner` extracts the caller's email
#     from Google IAP's signed JWT header and triggers Cloud Build server-side.
#   - In `--mode=direct` (single-owner personal sandbox): runs `orchestrate_deploy.py`
#     with the caller's personal GCP credentials.
# ============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
ORCHESTRATOR="${REPO_ROOT}/deploy-broker/orchestrate_deploy.py"
SPEC_TOOL="${SCRIPT_DIR}/vibe_workspace_spec.py"

OWNER_EMAIL=""
APP_SLUG=""
APP_DIR="."
SERVICE_YAML="service.yaml"
REGION="us-west1"
PROJECT_ID="prj-vibe-factory"
MODE="broker"
PROVISIONER_URL="${VIBE_PROVISIONER_URL:-https://vibe-provisioner-mcp.internal.run.app}"
APPLY_FLAG=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --owner-email) OWNER_EMAIL="$2"; shift 2 ;;
    --app) APP_SLUG="$2"; shift 2 ;;
    --app-dir) APP_DIR="$2"; shift 2 ;;
    --service-yaml) SERVICE_YAML="$2"; shift 2 ;;
    --region) REGION="$2"; shift 2 ;;
    --project-id) PROJECT_ID="$2"; shift 2 ;;
    --mode) MODE="$2"; shift 2 ;;
    --provisioner-url) PROVISIONER_URL="$2"; shift 2 ;;
    --apply) APPLY_FLAG="--apply"; shift 1 ;;
    *) echo "Unknown flag: $1" >&2; exit 2 ;;
  esac
done

: "${OWNER_EMAIL:?--owner-email is required for local pre-flight check}"
: "${APP_SLUG:?--app is required}"

# 1. Local fail-fast AST admission + policy + secret scan
python3 "${ORCHESTRATOR}" \
  --mode="${MODE}" \
  --owner-email="${OWNER_EMAIL}" \
  --app="${APP_SLUG}" \
  --app-dir="${APP_DIR}" \
  --service-yaml="${SERVICE_YAML}" \
  --region="${REGION}" \
  --project-id="${PROJECT_ID}"

if [[ -z "${APPLY_FLAG}" ]]; then
  echo "[vibe-deploy] Dry-run AST admission & policy gates passed. Pass --apply to execute rollout."
  exit 0
fi

export CLOUDSDK_METRICS_REQUEST_ATTRIBUTION="agent-skills/1.0 (plugin:vibe-with-alloy)"

if [[ "${MODE}" == "broker" ]]; then
  STATE_FOLDER="$(python3 "${SPEC_TOOL}" --email "${OWNER_EMAIL}" --app "${APP_SLUG}" --region "${REGION}" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["VIBE_STATE_FOLDER"])')"

  TMP_TAR="$(mktemp /tmp/vibe-bundle-XXXXXX.tar.gz)"
  trap 'rm -f "${TMP_TAR}"' EXIT
  tar --exclude='.git' --exclude='__pycache__' --exclude='node_modules' --exclude='.env' \
    -czf "${TMP_TAR}" -C "${APP_DIR}" .

  BUNDLE_SHA256="$(sha256sum "${TMP_TAR}" | awk '{print $1}')"
  BUNDLE_URI="${STATE_FOLDER}staging/bundle-${BUNDLE_SHA256}.tar.gz"

  echo "[vibe-deploy] Uploading source bundle (${BUNDLE_SHA256:0:12}) -> ${BUNDLE_URI} ..."
  gcloud storage cp "${TMP_TAR}" "${BUNDLE_URI}" --project="${PROJECT_ID}"

  echo "[vibe-deploy] Requesting IAP-authenticated server-side rollout via ${PROVISIONER_URL}/v1/deploy ..."
  OIDC_TOKEN="$(gcloud auth print-identity-token --audiences="${PROVISIONER_URL}")"

  # Notice: `owner_email` is INTENTIONALLY OMITTED from the JSON payload;
  # `vibe-provisioner` derives identity strictly from the signed IAP JWT header!
  curl --fail --silent --show-error -X POST "${PROVISIONER_URL}/v1/deploy" \
    -H "Authorization: Bearer ${OIDC_TOKEN}" \
    -H "Content-Type: application/json" \
    -d "{\"app_name\":\"${APP_SLUG}\",\"region\":\"${REGION}\",\"bundle_gcs_uri\":\"${BUNDLE_URI}\",\"bundle_sha256\":\"${BUNDLE_SHA256}\"}"
else
  echo "[vibe-deploy] Running direct personal-sandbox rollout (${PROJECT_ID})..."
  python3 "${ORCHESTRATOR}" \
    --mode="direct" \
    --apply \
    --owner-email="${OWNER_EMAIL}" \
    --app="${APP_SLUG}" \
    --app-dir="${APP_DIR}" \
    --service-yaml="${SERVICE_YAML}" \
    --region="${REGION}" \
    --project-id="${PROJECT_ID}"
fi
