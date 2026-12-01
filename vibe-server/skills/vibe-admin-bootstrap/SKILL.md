---
name: vibe-admin-bootstrap
description: "Bootstrap a shared Google Cloud Vibe Housing Project (`infra/terraform/`) and author a tailored, zero-jargon `<org>-vibe-workgroup` skill (`SKILL.md` + `references/vibe-housing.json`) for an organization's builders. Use whenever a Platform Admin wants to set up a new Vibe Housing Project, configure shared VPC/PSC/HNS-GCS/IAM guardrails for AlloyDB Express + Cloud Run `--iap`, or package a workgroup config skill for coworkers. Don't use when building or deploying an individual user application inside an already-bootstrapped Housing Project (use `<org>-vibe-workgroup` + `vibe-express-shared`)."
---

# Platform Admin Housing Bootstrap & Workgroup Skill Authoring

Guide a Platform Admin from a fresh Google Cloud project to a ready-to-share, zero-jargon **`<org>-vibe-workgroup`** skill for their team — composing directly with [`google/skills`](https://github.com/google/skills) (`google-cicd-terraform`, `iam-helper-for-policy-management`, `gcloud`, `google-cloud-recipe-auth`).

---

## 1. Provision the Shared Housing Project (`infra/terraform/`)

1. **Select an AlloyDB Express Region:** AlloyDB Express (`POSTGRES_18`) currently supports `us-west1`, `europe-west2`, `asia-east1`, `asia-east2`, `asia-northeast1`, `asia-southeast1`, and `australia-southeast1` (choosing an unsupported region like `us-central1` fails tenant creation in Preview).
2. **Apply `infra/terraform/`:** Defer standard Terraform state, provider, and IAM workflows to `google-cicd-terraform` and `iam-helper-for-policy-management`:
   - `infra/terraform/main.tf` enables required APIs, enforces project-level org policies (`iam.disableServiceAccountKeyCreation`, `compute.vmExternalIpAccess`), provisions `vibe-shared-vpc` + east-west `DENY` firewall + PSC Service Connection Policy (`vibe-alloydb-psc-<region>`), HNS GCS bucket (`<project_id>-vibe-state`), `vibe-apps` Artifact Registry, project-scoped `vibe-owner`/`vibe-app` tags, Housing service accounts (`sa-vibe-provisioner`, `sa-vibe-deployer`, `sa-vibe-day2-ops`), and pre-warms AlloyDB + Cloud Run IAP Service Agents.
   - Only set `enable_iam_deny_policy = true` if the caller holds Organization-level `roles/iam.denyAdmin`; project-scoped admins leave the default `false`.

---

## 2. Author the Tailored `<org>-vibe-workgroup` Skill

Author `<org>-vibe-workgroup/` from `references/workgroup_skill_template.md`:

1. **Export Housing Metadata (`references/vibe-housing.json`):**
   Take `terraform -chdir=infra/terraform output -raw housing_config_json` and enrich it with:
   - `"workgroup_slug": "<org>"`
   - `"company_domain": "<company_domain>"`
   - `"team_share_principal": "<domain:company.com or group:team@company.com>"`
   - `"default_share_policy": "<creator_and_team_on_request | domain_always | creator_only>"`
2. **Tailor `SKILL.md` to Organizational Policy:**
   Adapt `references/workgroup_skill_template.md` for org-specific sharing rules (e.g., Google Groups vs. domain-wide access, data residency notes, or branding) while preserving the plain-language UX so non-technical coworkers never have to deal with `gcloud`, project IDs, or database internals.
3. **Distribute Cleanly:** Share `<org>-vibe-workgroup` alongside `vibe-builder` and `google-cloud-developer` — keeping org-specific `vibe-housing.json` files out of public upstream repositories.
