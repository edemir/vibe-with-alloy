---
name: vibe-admin-bootstrap
description: "Bootstrap a shared Google Cloud Vibe Housing Project (`infra/terraform/`, golden PgBouncer sidecar image) and author a tailored, zero-jargon `<org>-vibe-workgroup` skill (`SKILL.md` + `references/vibe-housing.json`) for an organization's builders. Use when a Platform Admin wants to set up a new Vibe Housing Project, configure shared VPC/PSC/HNS-GCS/IAM guardrails for AlloyDB Express + Cloud Run `--iap`, or package a workgroup config skill for coworkers. Don't use when building or deploying an individual user application inside an already-bootstrapped Housing Project (use `<org>-vibe-workgroup` + `vibe-express-shared`)."
---

# Platform Admin Housing Bootstrap & Workgroup Skill Authoring

Guide a Platform Admin from a fresh Google Cloud project to a ready-to-share, zero-jargon **`<org>-vibe-workgroup`** skill for their team — composing directly with official [`google/skills`](https://github.com/google/skills) (`google-cicd-terraform`, `iam-helper-for-policy-management`, `cloud-build-basics`, `gcloud`, `google-cloud-recipe-auth`).

---

## 1. Provision the Shared Housing Project (`infra/terraform/`)

1. **Select an AlloyDB Express Region:** AlloyDB Express (`POSTGRES_18`) currently requires `us-west1`, `europe-west2`, `asia-east1`, `asia-northeast1`, `asia-south1`, `asia-southeast1`, or `australia-southeast1` (`us-central1` fails tenant creation in Preview).
2. **Apply `infra/terraform/`:** Defer standard Terraform state, provider, and IAM workflows to `google-cicd-terraform` and `iam-helper-for-policy-management`:
   - `infra/terraform/main.tf` enables APIs, sets project-level org policies (`iam.disableServiceAccountKeyCreation`), provisions `vibe-shared-vpc` + east-west `DENY` firewall + PSC Service Connection Policy (`vibe-alloydb-psc-<region>`), HNS GCS bucket (`<project_id>-vibe-state`), Artifact Registry repos (`vibe-apps`, `golden-sidecars`), project-scoped `vibe-owner`/`vibe-app` tags, broker SAs (`sa-vibe-provisioner`, `sa-vibe-deployer`, `sa-vibe-day2-ops`), and pre-warms AlloyDB + Cloud Run IAP Service Agents.
   - Note: Only set `enable_iam_deny_policy = true` if the caller holds Organization-level `roles/iam.denyAdmin`; project-scoped admins leave the default `false`.
3. **Publish the Golden PgBouncer Sidecar Once per Housing Project:**
   Build `infra/sidecars/pgbouncer/` into `${REGION}-docker.pkg.dev/${PROJECT_ID}/golden-sidecars/pgbouncer:1.23` (`sa-vibe-deployer`, `CLOUD_LOGGING_ONLY`).

---

## 2. Author the Tailored `<org>-vibe-workgroup` Skill

Instead of rigid generator scripts, author `<org>-vibe-workgroup/` directly from `references/workgroup_skill_template.md`:

1. **Export Housing Metadata (`references/vibe-housing.json`):**
   Take `terraform -chdir=infra/terraform output -raw housing_config_json` and enrich it with:
   - `"workgroup_slug": "<org>"`
   - `"company_domain": "<company_domain>"`
   - `"team_share_principal": "<domain:company.com or group:team@company.com>"`
   - `"default_share_policy": "<creator_and_team_on_request | domain_always | creator_only>"`
2. **Tailor `SKILL.md` to Organizational Policy:**
   Adapt `references/workgroup_skill_template.md` to capture any org-specific sharing rules (e.g., Google Groups vs. domain-wide access, data residency notes, or approved branding) while preserving the **Invisible Infrastructure** zero-jargon UX contract so non-technical coworkers never see `gcloud`, project IDs, or database internals.
3. **Save / Distribute:** Save or publish `<org>-vibe-workgroup` alongside `vibe-express-shared`, `alloydb-ai-data`, and the official `google/skills` cloud bundle (`gcloud`, `google-cloud-recipe-auth`, `alloydb-basics`, `cloud-run-basics`, `cloud-build-basics`, `google-cloud-storage-basics`) — never committing org-specific `vibe-housing.json` files back into public upstream repos.
