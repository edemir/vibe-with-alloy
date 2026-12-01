---
name: vibe-express-shared
description: "Build, provision, and publish stateful internal company web apps and team tools (protected by company login, with persistent multi-user data, optional uploaded/generated images, videos, or documents in GCS, and $0 idle cost) onto Cloud Run + AlloyDB Express (PostgreSQL 18) inside a target GCP Housing Project. Use whenever a user wants to build, host, publish, or share an internal web app, team portal, tracker, approval board, or creative/analytics tool with coworkers (even if they never mention Cloud Run, IAP, or AlloyDB), or when configuring AlloyDB Auth Proxy sidecars, RLS-gated GCS media pointers, or 350ms zero-spinner cold-wake UX. Don't use for purely client-side/stateless calculators or widgets with no saved data, local laptop CLI scripts, bootstrapping a brand-new Housing Project (`vibe-admin-bootstrap`), existing Standard AlloyDB / Cloud SQL / Firestore / Spanner deployments, or pure SQL / Context Set design on an already-connected database (use `alloydb-ai-data`)."
---

# Shared Housing-Project Platform (Cloud Run + AlloyDB Express + GCS State)

Apply these platform, isolation, liveness, and data-safety invariants whenever provisioning an AlloyDB Express workspace or deploying a stateful internal application onto Cloud Run inside a **GCP Housing Project**.

Bundled declarative references & templates:
- `references/gcp_playbook.md` — Deterministic naming formula & Housing-Project / AlloyDB Express (`POSTGRES_18`) Preview deltas on top of [`google/skills`](https://github.com/google/skills).
- `assets/platform_bootstrap_v2.sql` — Server-side Ring-1/2 PostgreSQL 18 DDL + rolling-window bulk-`DELETE` blast shield.
- `assets/service.tmpl.yaml` — Canonical 2-container (`app` + `alloydb-proxy`) Cloud Run starter manifest.

> **Composable Skill Note:** Activate **`alloydb-ai-data`** whenever the app uses vector/hybrid search, `QueryData` Context Sets, multimodal embeddings, `ltree`, `ai.*` functions, `TimesFM`, recursive graphs, or Iceberg. Defer standard GCP CLI, auth/ADC, and service syntax to [`google/skills`](https://github.com/google/skills) (`gcloud`, `google-cloud-recipe-auth`, `alloydb-basics`, `cloud-build-basics`, `cloud-run-basics`, `google-cloud-storage-basics`) when installed.

---

## 0. Invisible Infrastructure UX & Resolving the Target Housing Project

1. **Product-Language UX:** Builders using these skills are often PMs, designers, or ops leads who think in workflows rather than cloud primitives — surfacing terms like `gcloud`, `ADC`, `AlloyDB`, `PSC`, `IAP`, `Cloud Build`, or Service Accounts breaks their flow and erodes confidence. Keep CLI readiness and cloud provisioning silent unless the user asks about technical internals, and present only a friendly work Google sign-in link if unauthenticated.
2. **Resolve the Target Housing Project (`vibe-housing.json`) Silently:**
   - **Workgroup Config Skill (`*-vibe-workgroup`):** Check available skills first. If an organization/workgroup config skill (`<org>-vibe-workgroup`) is present, activate it immediately and read its `references/vibe-housing.json` (`project_id`, `region`, `state_bucket`, `vpc_network`, `vpc_subnet`, `team_share_principal`) without prompting the user.
   - **Explicit Input or Local Manifest:** Otherwise check explicit user input, `./vibe-housing.json`, `$VIBE_HOUSING_CONFIG`, `$VIBE_PROJECT_ID`, or `$GOOGLE_CLOUD_PROJECT`, asking the user only if none exist.

---

## 1. Core Platform Meta-Principles

1. **Substrate Physics Over Conventions:** Enforce isolation via collision-free resource IDs (`vibe--<owner_slug>--<app_slug>`), resource-scoped Service Account `actAs`, IAM mTLS (`--psc --auto-iam-authn` on `127.0.0.1:5432`), and transaction-local PostgreSQL `FORCE ROW LEVEL SECURITY` fed from proxy-verified IAP headers rather than static passwords or client-supplied user IDs.
2. **Bounded Single-Process Pooling (`min=0, max=10`):** AlloyDB Express caps `max_connections` at `200` and pauses after `15m` of zero connections. Configure a single-process async/pooled app client (`min_size=0` so idle pods hold zero connections and let the DB hibernate, `max_size=10` so `10` pods never exceed `100` connections, and `connect_timeout=35` to ride out `~20s` cold wakes), backed by `ALTER ROLE "${DB_RUNTIME_ROLE}" CONNECTION LIMIT 120` in Postgres.
3. **Exogenous Scale-to-Zero Liveness:** Any health probe or timer that queries PostgreSQL resets the 15-minute auto-pause clock and causes `\$84–\$168/mo` of idle billing. Keep `/_vibe/alive` 100% in-memory with zero SQL timers or background pollers.

---

## 2. Non-Destructive Data Evolution, IAP RLS & External GCS Objects
1. **Reversible Schema Evolution:** Stream a pre-DDL `zstd` `pg_dump` snapshot to `${VIBE_STATE_FOLDER}snapshots/` before altering live schemas. Because server-side Ring-1/2 triggers block `DROP TABLE`, `DROP COLUMN`, `TRUNCATE`, and unapproved `>25%` bulk `DELETE`s, retire tables via `ALTER TABLE public.<t> SET SCHEMA _vibe_recycle_bin;` and columns via `RENAME COLUMN <c> TO _deprecated_<c>;`.
2. **Transaction-Local IAP Row-Level Security:** Extract the verified user from `X-Goog-Authenticated-User-Email` (strip `accounts.google.com:`), execute `SELECT set_config('app.iap_user_email', $1, true)` inside every DB transaction, and enforce `ENABLE` + `FORCE ROW LEVEL SECURITY`.
3. **External Binary Objects in GCS (`assets/` Managed Folder):** Because AlloyDB Express has a `20 GB` storage cap, store any binary payload (`> 64 KB`: images, PDFs, video, audio, archives) under `${VIBE_STATE_FOLDER}assets/` (`gcs_uri TEXT` + two-phase `UPLOADING` → `READY` status, never `BYTEA` or base64 data URIs) and serve them through an authenticated app route that checks RLS ownership first (never `make_public` / `allUsers`).

---

## 3. Cold-Wake UX & Pre-Deploy Self-Audit Checklist
1. **`wakeUpSingleflight` + `350ms` Cached Shell:** Coalesce concurrent cold-start requests behind a single in-process `SELECT 1` wake mutex (`connect_timeout=35`) and stream wake status (`/_vibe/wake-status` SSE `waking` → `db_ready`).
2. **Pre-Deploy Self-Audit (Verify Before Every `gcloud run services replace`):**
   - Single-document YAML with zero duplicate/merge keys; `metadata.name` matches `^vibe--[a-z][a-z0-9]{2,19}--[a-z][a-z0-9-]{1,22}[a-z0-9]$` (no `--` in `app_slug`) and `run.googleapis.com/iap-enabled: "true"`.
   - `serviceAccountName` is the dedicated tenant runtime SA (`vrt-<owner_prefix>-...@<project>.iam.gserviceaccount.com`), `app.image` is pinned to `@sha256:`, `vpc-access-egress: private-ranges-only`, `minScale: "0"`, and `maxScale * VIBE_DB_POOL_MAX <= 120` (`VIBE_DB_POOL_MIN: "0"`).
   - `app` `DATABASE_URL` connects to `127.0.0.1:5432` (`connect_timeout>=35`), `VIBE_STATE_FOLDER` matches `gs://<bucket>/tenants/<owner_slug>/<app_slug>/` (with trailing `/`), `app` probes target `/_vibe/alive` (zero SQL), and `alloydb-proxy` passes `--psc --auto-iam-authn --address=127.0.0.1` targeting `/clusters/${RESOURCE_ID}/instances/primary` (`:9090/startup`).
   - Every DB transaction sets `set_config('app.iap_user_email', $1, true)` (`is_local=true`, fed strictly from `X-Goog-Authenticated-User-Email`), and source/`migrations/` contain zero `DROP TABLE`/`COLUMN`/`SCHEMA`, `TRUNCATE`, `ALTER TRIGGER ... _vibe_`, `BYTEA`/base64 blobs, `make_public`/`allUsers`, `<@> ... DESC`, or periodic SQL timers.
