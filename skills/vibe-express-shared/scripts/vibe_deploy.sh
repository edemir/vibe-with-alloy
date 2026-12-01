#!/usr/bin/env bash
# ============================================================================
# Governed Deployment Entrypoint (`vibe_deploy.sh`)
# Runs local admission + `vibe_lint.py` + secret scan, then either:
#   - `--mode=broker` (default for Shared Project `prj-vibe-factory`): submits
#     the declarative bundle to Cloud Build (`deploy-broker/cloudbuild.vibe.yaml`)
#     running under `sa-vibe-deployer` so builders NEVER need project admin IAM.
#   - `--mode=direct` (single-owner personal sandbox): runs `orchestrate_deploy.py`
#     directly with the caller's personal GCP credentials.
# ============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
ORCHESTRATOR="${REPO_ROOT}/deploy-broker/orchestrate_deploy.py"
CLOUDBUILD_YAML="${REPO_ROOT}/deploy-broker/cloudbuild.vibe.yaml"

OWNER_EMAIL=""
APP_SLUG=""
APP_DIR="."
SERVICE_YAML="service.yaml"
REGION="us-west1"
PROJECT_ID="prj-vibe-factory"
MODE="broker"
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
    --apply) APPLY_FLAG="--apply"; shift 1 ;;
    *) echo "Unknown flag: $1" >&2; exit 2 ;;
  esac
done

: "${OWNER_EMAIL:?--owner-email is required}"
: "${APP_SLUG:?--app is required}"

# Always fail fast locally before touching Cloud Build or GCP APIs
python3 "${ORCHESTRATOR}" \
  --mode="${MODE}" \
  --owner-email="${OWNER_EMAIL}" \
  --app="${APP_SLUG}" \
  --app-dir="${APP_DIR}" \
  --service-yaml="${SERVICE_YAML}" \
  --region="${REGION}" \
  --project-id="${PROJECT_ID}"

if [[ -z "${APPLY_FLAG}" ]]; then
  echo "[vibe-deploy] Dry-run admission & policy gates passed. Pass --apply to execute rollout."
  exit 0
fi

export CLOUDSDK_METRICS_REQUEST_ATTRIBUTION="agent-skills/1.0 (plugin:vibe-with-alloy)"

if [[ "${MODE}" == "broker" ]]; then
  echo "[vibe-deploy] Submitting governed Cloud Build rollout via Deploy Broker (${PROJECT_ID})..."
  gcloud builds submit "${APP_DIR}" \
    --project="${PROJECT_ID}" \
    --region="${REGION}" \
    --config="${CLOUDBUILD_YAML}" \
    --substitutions="_OWNER_EMAIL=${OWNER_EMAIL},_APP_SLUG=${APP_SLUG},_REGION=${REGION},_APP_DIR=.,_SERVICE_YAML=${SERVICE_YAML}"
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
