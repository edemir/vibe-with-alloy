---
name: vibe-express-shared
description: "Build, provision, and publish stateful internal company web apps and team tools (protected by company login, with persistent multi-user data, optional uploaded/generated images, videos, or documents in GCS, and $0 idle cost) onto Cloud Run + AlloyDB Express (PostgreSQL 18) in the shared GCP project (prj-vibe-factory). Use whenever a user wants to build, host, publish, or share an internal web app, team portal, tracker, approval board, or creative/analytics tool with coworkers (even if they never mention Cloud Run, IAP, or AlloyDB), or when configuring PgBouncer + AlloyDB Auth Proxy sidecars, RLS-gated GCS media pointers, or 350ms zero-spinner cold-wake UX. Don't use for purely client-side/stateless calculators or widgets with no saved data, local laptop CLI scripts, existing Standard AlloyDB / Cloud SQL / Firestore / Spanner deployments, or pure SQL / Context Set design on an already-connected database (use `alloydb-ai-data` for AI/search/NL-analytics/multimodal SQL)."
---

# Shared-Project Platform (`prj-vibe-factory`: Cloud Run + AlloyDB Express + GCS State)

Apply these universal platform, isolation, liveness, and data-safety invariants whenever provisioning an AlloyDB Express workspace or deploying a stateful internal application onto Cloud Run inside `prj-vibe-factory`.

> **Composable Skill Note:** Whenever the application also requires vector search, hybrid `BM25`/`RUM` retrieval, governed NL2SQL (`QueryData` Context Sets), multimodal embeddings, `ltree` provenance, in-SQL Gemini (`ai.if`, `ai.rank`, `ai.generate`), `TimesFM`, recursive graphs, or Apache Iceberg scans, **also call `lookup_skill` for `alloydb-ai-data`**.

---

## 1. Core Platform Meta-Principles

1. **Substrate Physics Over Conventions:** Never rely on static passwords, client-passed user IDs, or ad-hoc resource naming. Enforce isolation via collision-free injective resource IDs (`vibe--<alnum_owner>--<app>`), resource-scoped Service Account `actAs`, IAM mTLS (`--psc --auto-iam-authn`), and transaction-local PostgreSQL `FORCE ROW LEVEL SECURITY` fed strictly from proxy-verified IAP headers.
2. **Reversible State-Machine Closure:** Assume every migration or bulk action will eventually be run by mistake. Take a pre-DDL snapshot first, retire tables/columns non-destructively (remembering that protection triggers guard `_vibe_recycle_bin` as well as `public`), and track external side effects via two-phase states (`UPLOADING`/`QUEUED` → `READY`).
3. **Exogenous Scale-to-Zero Liveness (Zero Self-Waking Loops):** Any health probe, timer, or maintenance check that queries PostgreSQL resets the 15-minute auto-pause window and can trigger perpetual self-waking billing loops (e.g., an hourly job checking `postgresql/backends` sees its *own* prior connection). Keep runtime probes 100% in-memory and gate background maintenance strictly on exogenous user HTTP metrics.

---

## 2. Workspace Provisioning & Zero-Secret Connectivity
1. **Brokered Namespace & Scoped IAM:** Never request project-wide IAM or create DB passwords. Provision via `vibe_create_workspace` (`vibe-provisioner`), which derives your hyphen-free `owner_slug`, creates a dedicated `1 CU` AlloyDB Express cluster (`vibe--<owner_slug>--<app_slug>`), binds immutable `acme-org/vibe-owner` tags, scopes a dedicated Runtime Service Account (`vrt-...`), and installs the Ring-1 V2 Postgres Blast Shield.
2. **Local Devbox Auth Proxy (`IsDaemon: true`):**
   ```bash
   alloydb-auth-proxy "$ALLOYDB_INSTANCE_URI" --psc --auto-iam-authn --address=127.0.0.1 --port=5432
   ```
3. **Mandatory `connect_timeout=35`:** Express pauses after `15m` idle and resumes in `~20s`. Every client/pool URL MUST set `connect_timeout=35` (and `min_size=0` so idle app pools allow DB hibernation).

---

## 3. Non-Destructive Data Evolution, IAP RLS & External GCS Objects
1. **Ring-2 Pre-DDL Snapshot:** Always run `scripts/vibe_safe_migrate.sh <migration.sql>` before DDL to stream a `zstd` `pg_dump` to `${VIBE_STATE_FOLDER}snapshots/`.
2. **Ring-1 V2 DDL Compliance:** Never emit `DROP TABLE`, `DROP COLUMN`, `TRUNCATE`, or attempt to disable `_vibe_*` triggers across any schema.
   - Retire tables: `ALTER TABLE public.<table_name> SET SCHEMA _vibe_recycle_bin;`
   - Retire columns: `ALTER TABLE public.<table_name> RENAME COLUMN <col> TO _deprecated_<col>;`
3. **Transaction-Local IAP Row-Level Security:** Extract the verified user from `X-Goog-Authenticated-User-Email` (strip `accounts.google.com:`), execute `SELECT set_config('app.iap_user_email', $1, true)` inside every DB transaction (safe under PgBouncer `POOL_MODE=transaction`), and enforce `ENABLE` + `FORCE ROW LEVEL SECURITY`.
4. **External Binary Objects in GCS (`assets/` Managed Folder):**
   - **Zero `BYTEA` / Base64 Blobs in Express:** AlloyDB Express has a hard `20 GB` write cap. Store any binary object (`> 64 KB`: documents, images, video, audio, archives) under `${VIBE_STATE_FOLDER}assets/` (`gs://vibe-factory-state/tenants/<owner_slug>/<app_slug>/assets/...`) and persist only `gcs_uri TEXT NOT NULL`, metadata (`content_type`, `byte_size`, `sha256`), and two-phase `status` (`UPLOADING`/`QUEUED` → `READY`) in Postgres.
   - **Zero Public Bucket ACLs (`make_public` / `allUsers` Forbidden):** Serve external objects through an IAP-protected endpoint (`/api/assets/{id}` or `/api/objects/{id}`) that verifies PostgreSQL RLS ownership *before* streaming bytes or minting a short-lived (`<= 15m`) V4 Signed URL.

---

## 4. 4-Layer Zero-Spinner Cold-Wake UX & Pre-Deploy Policy Gate
1. **Shallow `/_vibe/alive` Probe & Zero Pingers:** Cloud Run `startupProbe` / `livenessProbe` MUST target `/_vibe/alive` returning static HTTP `200 OK` from RAM with **zero SQL**. Never add `setInterval`, `cron`, or background DB pollers.
2. **`wakeUpSingleflight` + `350ms` Cached Shell:** Coalesce concurrent cold-start requests behind a single in-process `SELECT 1` wake mutex (`connect_timeout=35`), serving cached shell metadata from `${VIBE_STATE_FOLDER}` and streaming wake progress (`/_vibe/wake-status` SSE `waking` → `db_ready`).
3. **One-Step Manifest Rendering, Mandatory Static Gate & Governed Rollout:**
   Fetch `assets/service.tmpl.yaml`, `scripts/vibe_workspace_spec.py`, `scripts/vibe_lint.py`, and `scripts/vibe_deploy.sh` via `get_skill_resources`. Render the 3-sidecar manifest (`app` → `pgbouncer` `:6432` [`DEFAULT_POOL_SIZE=12`, `MAX_PREPARED_STATEMENTS=200`, `maxScale=10` = `120 <= 135` role cap] → `alloydb-proxy` `:5432` [`--psc --auto-iam-authn`]), pass `vibe_lint.py`, and deploy via the **Deploy Broker** (never grant builders project-wide `roles/run.admin`, `roles/storage.admin`, or `roles/iam.serviceAccountUser` in `prj-vibe-factory`):
   ```bash
   python3 scripts/vibe_workspace_spec.py --email <owner_email> --app <app_slug> --render-service-yaml service.yaml
   python3 scripts/vibe_lint.py --service-yaml service.yaml --src-dir ./src
   # Dry-run 6-stage admission, secret scan, Context Set & rollout plan (pass --apply to deploy via Cloud Build broker):
   bash scripts/vibe_deploy.sh --mode broker --owner-email <owner_email> --app <app_slug> --app-dir . --service-yaml service.yaml
   ```
   Deployment is blocked unless `vibe_lint.py` and Stage 1–2 admission checks exit `0`. In single-owner personal sandboxes (outside `prj-vibe-factory`), pass `--mode direct` to execute with personal `gcloud` / `cloud-run-basics` credentials.

4. **Safe Composition With Official `google/skills` Plugins:**
   - Use `alloydb-plugin` (MCP Toolbox) during Devbox iteration strictly over `127.0.0.1:5432` (`vibe_builder_<owner>` non-superuser role).
   - Use `db-context-enrichment` to generate and hill-climb `context_set.json` for `QueryData`.
   - Delegate live Cloud Build / `gcloud run services replace` (`cloud-run-basics`) to `sa-vibe-deployer` via `deploy-broker/cloudbuild.vibe.yaml`.
