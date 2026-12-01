#!/usr/bin/env bash
# ============================================================================
# Governed Deployment Entrypoint (`vibe_deploy.sh`)
#
# Resolves the target GCP Housing Project from:
#   1. `--project-id <PROJECT_ID>`
#   2. `--housing-config <path>` or `./vibe-housing.json` (emitted by Terraform)
#   3. `$VIBE_PROJECT_ID` or `$GOOGLE_CLOUD_PROJECT`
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
REGION="${VIBE_REGION:-}"
PROJECT_ID="${VIBE_PROJECT_ID:-${GOOGLE_CLOUD_PROJECT:-}}"
HOUSING_CONFIG="${VIBE_HOUSING_CONFIG:-}"
MODE="broker"
PROVISIONER_URL="${VIBE_PROVISIONER_URL:-}"
APPLY_FLAG=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --owner-email) OWNER_EMAIL="$2"; shift 2 ;;
    --app) APP_SLUG="$2"; shift 2 ;;
    --app-dir) APP_DIR="$2"; shift 2 ;;
    --service-yaml) SERVICE_YAML="$2"; shift 2 ;;
    --region) REGION="$2"; shift 2 ;;
    --project-id) PROJECT_ID="$2"; shift 2 ;;
    --housing-config) HOUSING_CONFIG="$2"; shift 2 ;;
    --mode) MODE="$2"; shift 2 ;;
    --provisioner-url) PROVISIONER_URL="$2"; shift 2 ;;
    --apply) APPLY_FLAG="--apply"; shift 1 ;;
    *) echo "Unknown flag: $1" >&2; exit 2 ;;
  esac
done

: "${OWNER_EMAIL:?--owner-email is required for local pre-flight check}"
: "${APP_SLUG:?--app is required}"

SPEC_ARGS=(--email "${OWNER_EMAIL}" --app "${APP_SLUG}")
[[ -n "${PROJECT_ID}" ]] && SPEC_ARGS+=(--project-id "${PROJECT_ID}")
[[ -n "${REGION}" ]] && SPEC_ARGS+=(--region "${REGION}")
[[ -n "${HOUSING_CONFIG}" ]] && SPEC_ARGS+=(--housing-config "${HOUSING_CONFIG}")

RESOLVED_JSON="$(python3 "${SPEC_TOOL}" "${SPEC_ARGS[@]}")"
PROJECT_ID="$(echo "${RESOLVED_JSON}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["PROJECT_ID"])')"
REGION="$(echo "${RESOLVED_JSON}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["REGION"])')"
STATE_FOLDER="$(echo "${RESOLVED_JSON}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["VIBE_STATE_FOLDER"])')"

# 1. Local fail-fast AST admission + policy + secret scan against resolved Housing Project
python3 "${ORCHESTRATOR}" \
  --mode="${MODE}" \
  --owner-email="${OWNER_EMAIL}" \
  --app="${APP_SLUG}" \
  --app-dir="${APP_DIR}" \
  --service-yaml="${SERVICE_YAML}" \
  --region="${REGION}" \
  --project-id="${PROJECT_ID}"

if [[ -z "${APPLY_FLAG}" ]]; then
  echo "[vibe-deploy] Dry-run AST admission & policy gates passed for project '${PROJECT_ID}'. Pass --apply to deploy."
  exit 0
fi

export CLOUDSDK_METRICS_REQUEST_ATTRIBUTION="agent-skills/1.0 (plugin:vibe-with-alloy)"

if [[ "${MODE}" == "broker" ]]; then
  if [[ -z "${PROVISIONER_URL}" && -f "vibe-housing.json" ]]; then
    PROVISIONER_URL="$(python3 -c 'import json; print(json.load(open("vibe-housing.json")).get("provisioner_url",""))')"
  fi
  : "${PROVISIONER_URL:?Set --provisioner-url, VIBE_PROVISIONER_URL, or provisioner_url in vibe-housing.json}"

  TMP_TAR="$(mktemp /tmp/vibe-bundle-XXXXXX.tar.gz)"
  trap 'rm -f "${TMP_TAR}"' EXIT
  tar --exclude='.git' --exclude='__pycache__' --exclude='node_modules' --exclude='.env' \
    -czf "${TMP_TAR}" -C "${APP_DIR}" .

  BUNDLE_SHA256="$(sha256sum "${TMP_TAR}" | awk '{print $1}')"
  BUNDLE_URI="${STATE_FOLDER}staging/bundle-${BUNDLE_SHA256}.tar.gz"

  echo "[vibe-deploy] Uploading source bundle (${BUNDLE_SHA256:0:12}) -> ${BUNDLE_URI} (project: ${PROJECT_ID}) ..."
  gcloud storage cp "${TMP_TAR}" "${BUNDLE_URI}" --project="${PROJECT_ID}"

  echo "[vibe-deploy] Requesting IAP-authenticated server-side rollout via ${PROVISIONER_URL}/v1/deploy ..."
  OIDC_TOKEN="$(gcloud auth print-identity-token --audiences="${PROVISIONER_URL}")"

  curl --fail --silent --show-error -X POST "${PROVISIONER_URL}/v1/deploy" \
    -H "Authorization: Bearer ${OIDC_TOKEN}" \
    -H "Content-Type: application/json" \
    -d "{\"project_id\":\"${PROJECT_ID}\",\"app_name\":\"${APP_SLUG}\",\"region\":\"${REGION}\",\"bundle_gcs_uri\":\"${BUNDLE_URI}\",\"bundle_sha256\":\"${BUNDLE_SHA256}\"}"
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
