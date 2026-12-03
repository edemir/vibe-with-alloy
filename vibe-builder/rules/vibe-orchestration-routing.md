---
trigger: model_decision
description: Coordinate vibe-builder skills (vibe-publish, alloydb-ai-data, *-vibe-workgroup) with official google-cloud-developer skills when building internal apps locally and publishing them to the shared housing project.
---

# Vibe Builder Skill & Companion Routing Rules

Building is local-first; publishing is a separate, explicit step handled server-side by the organization's `vibe-publisher` service.

## 1. Skill Selection

- **Workgroup Environment (`*-vibe-workgroup`, if installed):**
  Check available skills first; when present, activate it to load `references/vibe-housing.json` (`publisher_url`, `allowed_email_domains`, `team_share_principal`, `local_dev`) and the organization's local-development defaults (PGlite + the `db` / `currentUser()` / `saveFile` seams) without asking the user for cloud details.
- **Building & iterating (no cloud skill):**
  While the user is creating or changing an app, stay local: PGlite (or the store the project already uses), local files under `./data/uploads`, a local user identity. Do **not** activate `vibe-publish`, create cloud resources, or ask about projects/regions.
- **Publishing (`vibe-publish`):**
  Activate only when the user asks to deploy, publish, host, go live, share with teammates, list, or unpublish. It ports local state to the team database, packages the bundle, and calls `vibe-publisher`; it never runs privileged `gcloud` provisioning itself.
- **PostgreSQL 18 Search, AI, Context Sets & Multimodal State (`alloydb-ai-data`):**
  Activate whenever the app needs vector/BM25/RUM search, `QueryData` Context Sets, in-SQL Gemini (`ai.if`, `ai.rank`, `ai.generate`), `TimesFM` forecasting, PG 18 recursive graphs, Iceberg scans, or external GCS media pointers (`gcs_uri` + `ltree` + `SKIP LOCKED`). Prototype the SQL against PGlite locally where the extension exists; AlloyDB-only functions run after publishing.

## 2. Composition With Official `google/skills`

- **`google-cloud-developer` (`gcloud`, `google-cloud-recipe-auth`, `finding-google-skills`, `retrieving-developer-knowledge`):** Use for work-account sign-in (`gcloud auth login`) and grounded documentation, keeping CLI mechanics invisible to non-technical users.
- **`alloydb-basics`, `cloud-run-basics`, `cloud-build-basics`, `google-cloud-storage-basics`:** Reference only. In a housing project, builders have no direct provisioning rights; all AlloyDB, Cloud Run, IAM, and Cloud Build actions happen inside `vibe-publisher`.
