#!/usr/bin/env bash
# Set up (or upgrade) the vibe housing project, then write the installable
# builder plugin `./<org_slug>-vibe-workgroup/` into the current directory.
#
# Usage: housing/bootstrap.sh [--plan] [--yes] [--skip-build]
#   --plan        show the Terraform plan and exit
#   --yes         apply without the interactive Terraform confirmation
#   --skip-build  keep the currently deployed publisher image
#
# Needs: terraform, gcloud (logged in, with application-default credentials),
# docker (or falls back to Cloud Build), and housing/terraform/terraform.tfvars.
# Safe to re-run: each run reapplies Terraform and rebuilds the publisher.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TF_DIR="$HERE/terraform"
PUBLISHER_DIR="$HERE/../publisher"
OUT_DIR="$PWD"

PLAN_ONLY=0
SKIP_BUILD=0
APPROVE=()
for arg in "$@"; do
  case "$arg" in
    --plan) PLAN_ONLY=1 ;;
    --yes) APPROVE=(-auto-approve) ;;
    --skip-build) SKIP_BUILD=1 ;;
    -h | --help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $arg (see --help)" >&2; exit 2 ;;
  esac
done

die() { echo "error: $*" >&2; exit 1; }
step() { printf '\n==> %s\n' "$*"; }
tf() { terraform -chdir="$TF_DIR" "$@"; }

for cmd in terraform gcloud curl; do
  command -v "$cmd" >/dev/null || die "$cmd is not installed"
done
[[ -f "$TF_DIR/terraform.tfvars" ]] ||
  die "copy $TF_DIR/terraform.tfvars.example to terraform.tfvars and fill it in"
gcloud auth print-access-token >/dev/null 2>&1 || die "run: gcloud auth login"
gcloud auth application-default print-access-token >/dev/null 2>&1 ||
  die "run: gcloud auth application-default login"

tf init -input=false >/dev/null

# Ensure core bootstrap APIs are enabled on brand-new projects (user_project_override requires them).
cfg_project="$(sed -n 's/^[[:space:]]*project_id[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$TF_DIR/terraform.tfvars" | head -n1)"
if [[ -n "$cfg_project" ]]; then
  gcloud services enable serviceusage.googleapis.com cloudresourcemanager.googleapis.com --project="$cfg_project" --quiet >/dev/null
  gcloud auth application-default set-quota-project "$cfg_project" --quiet >/dev/null 2>&1 || true
fi

# Reuse the deployed image so re-running never tears the publisher down (ignore Terraform's
# stdout warning when no state file exists yet).
current_image="$(tf output -raw publisher_image 2>/dev/null || true)"
[[ "$current_image" =~ @sha256:[0-9a-f]{64}$ ]] || current_image=""

if ((PLAN_ONLY)); then
  tf plan -input=false -var "publisher_image=$current_image"
  exit 0
fi

step "1/4 Base infrastructure (network, storage, service accounts, registry)"
tf apply -input=false ${APPROVE[@]+"${APPROVE[@]}"} -var "publisher_image=$current_image"

image="$current_image"
if ((SKIP_BUILD == 0)); then
  step "2/4 Build the vibe-publisher image"
  repo="$(tf output -raw publisher_repo)"
  project="$(tf output -raw housing_project_id)"
  region="$(tf output -raw region)"
  tag="$(git -C "$HERE" rev-parse --short HEAD 2>/dev/null || echo dev)-$(date +%Y%m%d%H%M%S)"

  if command -v docker >/dev/null; then
    dcfg="$(mktemp -d)"
    trap 'rm -rf "$dcfg"' EXIT
    gcloud auth print-access-token | DOCKER_CONFIG="$dcfg" docker login -u oauth2accesstoken --password-stdin "https://${repo%%/*}" >/dev/null
    docker build --platform linux/amd64 -t "$repo:$tag" "$PUBLISHER_DIR"
    DOCKER_CONFIG="$dcfg" docker push "$repo:$tag" >/dev/null
    image="$(docker inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$repo:$tag" | grep -m1 "^$repo@" || true)"
  else
    gcloud builds submit "$PUBLISHER_DIR" --project "$project" --region "$region" --tag "$repo:$tag"
    digest="$(gcloud artifacts docker images describe "$repo:$tag" --format='value(image_summary.digest)')"
    image="$repo@$digest"
  fi
  [[ "$image" =~ @sha256:[0-9a-f]{64}$ ]] || die "could not resolve image digest (got: $image)"
  echo "image: $image"
fi
[[ -n "$image" ]] || die "no publisher image yet; run without --skip-build"

step "3/4 Deploy vibe-publisher"
tf apply -input=false ${APPROVE[@]+"${APPROVE[@]}"} -var "publisher_image=$image"

step "4/4 Smoke test and builder skill"
url="$(tf output -raw publisher_url)"
if curl -sf -H "Authorization: Bearer $(gcloud auth print-identity-token)" "$url/v1/apps" >/dev/null; then
  echo "publisher OK: $url"
else
  echo "warning: $url/v1/apps did not answer 200. You must be in builder_principals to call it." >&2
fi

skill_name="$(tf output -raw workgroup_skill_name)"
plugin_dir="$OUT_DIR/$skill_name"
mkdir -p "$plugin_dir/skills/$skill_name" "$plugin_dir/.claude-plugin"
tf output -raw workgroup_plugin_json >"$plugin_dir/plugin.json"
tf output -raw workgroup_plugin_json >"$plugin_dir/.claude-plugin/plugin.json"
tf output -raw workgroup_plugin_json >"$plugin_dir/gemini-extension.json"
tf output -raw workgroup_skill_md >"$plugin_dir/skills/$skill_name/SKILL.md"
cat <<EOF

Done. Builder workgroup plugin written to: $plugin_dir
Builders install it alongside vibe-builder with:
  agy plugin install google-cloud-developer
  agy plugin install <path-to>/vibe-builder
  agy plugin install $plugin_dir
(Keep $skill_name out of public repos: it contains your publisher URL and domain.)
Note: new GCP projects default to 5 AlloyDB clusters per region (ClustersPerProjectPerRegion).
Request a quota increase in Cloud Console -> IAM & Admin -> Quotas for teams publishing >5 apps.
EOF
