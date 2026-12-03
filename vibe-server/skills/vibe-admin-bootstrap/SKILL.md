---
name: vibe-admin-bootstrap
description: "Bootstrap a shared Google Cloud Vibe Housing Project (`infra/terraform/`), deploy its `vibe-publisher` service, and author a tailored, zero-jargon `<org>-vibe-workgroup` skill (`SKILL.md` + `references/vibe-housing.json`) for an organization's builders. Use whenever a Platform Admin wants to set up a new Vibe Housing Project, configure shared VPC/PSC/HNS-GCS/IAM guardrails for AlloyDB Express + Cloud Run `--iap`, deploy or upgrade vibe-publisher, grant builders access, or package a workgroup config skill for coworkers. Don't use when building or publishing an individual app inside an already-bootstrapped Housing Project (use `<org>-vibe-workgroup` + `vibe-publish`)."
---

# Platform Admin Housing Bootstrap & Workgroup Skill Authoring

Guide a Platform Admin from a fresh Google Cloud project to a running **`vibe-publisher`** and a ready-to-share **`<org>-vibe-workgroup`** skill. Compose with [`google/skills`](https://github.com/google/skills) (`google-cicd-terraform`, `iam-helper-for-policy-management`, `gcloud`, `google-cloud-recipe-auth`).

**Trust model in one line:** builders hold only `roles/run.invoker` on the publisher. The publisher's service account does all provisioning, under conditional IAM grants. Each app runs as its own runtime service account and database login. People reach apps only through IAP.

---

## 1. Provision the Housing Project (`infra/terraform/`)

1. **Region:** AlloyDB Express (`POSTGRES_18`) currently supports `us-west1`, `europe-west2`, `asia-east1`, `asia-east2`, `asia-northeast1`, `asia-southeast1`, and `australia-southeast1`. Other regions fail at the first publish.
2. **First apply (infrastructure, no publisher yet):** copy `terraform.tfvars.example` to `terraform.tfvars` and set `project_id`, `region`, `allowed_email_domains`, `builder_principals` (`group:` recommended), and `team_share_principal`. Leave `publisher_image` empty, then run `terraform init && terraform apply`. This creates:
   - APIs and project org policies.
   - `vibe-shared-vpc` + DENY firewall + PSC policy.
   - The HNS state bucket (with a 1-day lifecycle on `cloudbuild-staging/`).
   - The `vibe-apps` Artifact Registry repository.
   - `sa-vibe-publisher` (conditional grants only) and `sa-vibe-builder` (no storage access).
   - De-privileged default compute SA, plus pre-warmed AlloyDB/IAP agents.
3. **Build the publisher image** from the repo-root `publisher/` directory and push it to the housing registry (as the admin; the image never comes from builders):
   ```bash
   REPO=<region>-docker.pkg.dev/<project_id>/vibe-apps
   gcloud auth configure-docker <region>-docker.pkg.dev
   docker build -t $REPO/vibe-publisher:v1 publisher && docker push $REPO/vibe-publisher:v1
   gcloud artifacts docker images describe $REPO/vibe-publisher:v1 --format='value(image_summary.fully_qualified_digest)'
   ```
   (Cloud Build works too, if the build SA you choose can read its source bucket. Builders' `sa-vibe-builder` deliberately can't.)
4. **Second apply:** set `publisher_image = "<…>/vibe-publisher@sha256:<digest>"` (digest only; tags are rejected) and run `terraform apply`. This deploys the private publisher (`invoker_iam_disabled = false`) and grants `run.invoker` to `builder_principals` only.
5. **Smoke test** as a member of `builder_principals`:
   - `curl -sf -H "Authorization: Bearer $(gcloud auth print-identity-token)" "$(terraform output -raw publisher_url)/v1/apps"` should return `{"owner": "<you>", "apps": []}`.
   - Someone outside `builder_principals` should get a 403 from Cloud Run.
   - The first real publish is the live end-to-end check; see `publisher/README.md` → *Live E2E*.
6. **Upgrades:** rebuild, then re-apply with the new digest. Running apps are unaffected. Unpublished apps keep their databases, and the publisher never deletes data.

---

## 2. Author the Tailored `<org>-vibe-workgroup` Skill

Author `<org>-vibe-workgroup/` from `references/workgroup_skill_template.md`:

1. **`references/vibe-housing.json`:** start from `terraform -chdir=infra/terraform output -raw housing_config_json` (it includes `publisher_url`, `allowed_email_domains`, `team_share_principal`, and `local_dev`). Add:
   - `"workgroup_slug": "<org>"`
   - `"company_domain": "<company_domain>"`
   - `"default_share_policy": "<creator_only | creator_and_team_on_request | domain_always>"`
2. **Tailor `SKILL.md`:** set sharing rules, data-residency notes, and branding. Keep the plain-language UX and the **local-first** defaults (PGlite + the three seams). Keep `vibe-publish` *deploy-only*.
3. **Distribute:** share `<org>-vibe-workgroup` alongside `vibe-builder` and `google-cloud-developer`. Keep org-specific `vibe-housing.json` out of public repos.
