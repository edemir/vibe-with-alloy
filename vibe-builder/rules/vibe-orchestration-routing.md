---
trigger: model_decision
description: Coordinate vibe-builder skills (vibe-express-shared, alloydb-ai-data, *-vibe-workgroup) with official google-cloud-developer skills when building or publishing internal apps on Cloud Run and AlloyDB Express.
---

# Vibe Builder Skill & Companion Routing Rules

This routing map coordinates `vibe-builder` skills with official [`google/skills`](https://github.com/google/skills) inside a shared GCP Housing Project.

## 1. Skill Selection

- **Workgroup Environment (`*-vibe-workgroup`, if installed):**
  Check available skills first; when present, activate it immediately to load `references/vibe-housing.json` (`project_id`, `region`, `state_bucket`, `vpc_network`, `vpc_subnet`, `team_share_principal`) and organization UX/sharing defaults without asking the user for cloud details.
- **Stateful App Runtime & Publishing (`vibe-express-shared`):**
  Activate whenever building, hosting, or sharing a stateful internal web app on Cloud Run (`--iap`) + AlloyDB Express (`POSTGRES_18`) + GCS Managed Folders.
- **PostgreSQL 18 Search, AI, Context Sets & Multimodal State (`alloydb-ai-data`):**
  Activate whenever the app needs vector/BM25/RUM search, `QueryData` Context Sets, in-SQL Gemini (`ai.if`, `ai.rank`, `ai.generate`), `TimesFM` forecasting, PG 18 recursive graphs, Iceberg scans, or external GCS media pointers (`gcs_uri` + `ltree` + `SKIP LOCKED`).

## 2. Composition With Official `google/skills`

- **`google-cloud-developer` (`gcloud`, `google-cloud-recipe-auth`, `finding-google-skills`, `retrieving-developer-knowledge`):** Use for CLI syntax validation, user/ADC sign-in, and grounded Google Cloud documentation — keeping CLI mechanics invisible to non-technical users.
- **`alloydb-basics`, `cloud-run-basics`, `cloud-build-basics`, `google-cloud-storage-basics`:** Use for standard service flags while applying the AlloyDB Express (`POSTGRES_18`) and Housing-Project deltas in `vibe-express-shared/references/gcp_playbook.md` (scoped per-app `vrt-*` Service Accounts, Managed-Folder-only `storage.objectAdmin`, `sa-vibe-deployer` builds, and 2-container `app` + `alloydb-proxy` pods).
