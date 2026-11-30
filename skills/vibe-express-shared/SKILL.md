---
name: vibe-express-shared
description: Provision scale-to-zero AlloyDB Express (PostgreSQL 18) workspaces and deploy IAP-protected stateful internal web apps (including apps pairing relational workflow state with external binary objects in GCS Managed Folders) onto Cloud Run in the shared GCP project (`prj-vibe-factory`). Use when deploying a stateful internal app or prototype to Cloud Run (avoiding ephemeral container SQLite), provisioning an isolated AlloyDB Express cluster via `vibe-provisioner`, configuring PgBouncer + AlloyDB Auth Proxy sidecars, gating private GCS objects behind IAP + Postgres RLS, or implementing the 350ms zero-spinner cold-wake UX for auto-paused Express databases. Don't use for stateless frontends, local CLI scripts, existing Standard AlloyDB / Cloud SQL / Firestore / Spanner deployments, or pure SQL / Context Set design without Cloud Run / Express provisioning (use `alloydb-ai-search` for vector, BM25/RUM, `QueryData` Context Sets, `ai.if`, multimodal search, `TimesFM`, graph, and Iceberg SQL patterns).
---

# Shared-Project Platform (`prj-vibe-factory`: Cloud Run + AlloyDB Express + GCS State)

Apply these universal platform, isolation, liveness, and data-safety invariants whenever provisioning an AlloyDB Express workspace or deploying a stateful internal application onto Cloud Run inside `prj-vibe-factory`.

> **Composable Skill Note:** Whenever the application also requires vector search, hybrid `BM25`/`RUM` retrieval, governed NL2SQL (`QueryData` Context Sets), multimodal embeddings, `ltree` provenance, in-SQL Gemini (`ai.if`, `ai.rank`, `ai.generate`), `TimesFM`, recursive graphs, or Apache Iceberg scans, **also call `lookup_skill` for `alloydb-ai-search`**.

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
3. **One-Step Manifest Rendering & Mandatory Static Gate:**
   Fetch `assets/service.tmpl.yaml`, `scripts/vibe_workspace_spec.py`, and `scripts/vibe_lint.py` via `get_skill_resources`. Render the 3-sidecar manifest (`app` → `pgbouncer` `:6432` [`DEFAULT_POOL_SIZE=12`, `MAX_PREPARED_STATEMENTS=200`, `maxScale=10` = `120 <= 135` role cap] → `alloydb-proxy` `:5432` [`--psc --auto-iam-authn`]) and validate before rollout:
   ```bash
   python3 scripts/vibe_workspace_spec.py --email <owner_email> --app <app_slug> --render-service-yaml service.yaml
   python3 scripts/vibe_lint.py --service-yaml service.yaml --src-dir ./src
   ```
   Deployment is blocked unless `vibe_lint.py` exits `0`.
