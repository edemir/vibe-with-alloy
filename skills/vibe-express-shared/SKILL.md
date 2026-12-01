---
name: vibe-express-shared
description: "Build, provision, and publish stateful internal company web apps and team tools (protected by company login, with persistent multi-user data, optional uploaded/generated images, videos, or documents in GCS, and $0 idle cost) onto Cloud Run + AlloyDB Express (PostgreSQL 18) inside a target GCP Housing Project. Use whenever a user wants to build, host, publish, or share an internal web app, team portal, tracker, approval board, or creative/analytics tool with coworkers (even if they never mention Cloud Run, IAP, or AlloyDB), or when configuring PgBouncer + AlloyDB Auth Proxy sidecars, RLS-gated GCS media pointers, or 350ms zero-spinner cold-wake UX. Don't use for purely client-side/stateless calculators or widgets with no saved data, local laptop CLI scripts, existing Standard AlloyDB / Cloud SQL / Firestore / Spanner deployments, or pure SQL / Context Set design on an already-connected database (use `alloydb-ai-data` for AI/search/NL-analytics/multimodal SQL)."
---

# Shared Housing-Project Platform (Cloud Run + AlloyDB Express + GCS State)

Apply these universal platform, isolation, liveness, and data-safety invariants whenever provisioning an AlloyDB Express workspace or deploying a stateful internal application onto Cloud Run inside an enterprise **GCP Housing Project**.

Fetch bundled references, templates, and deterministic validators as needed:
- `references/gcp_playbook.md` — Concise Housing-Project platform deltas on top of standard [`google/skills`](https://github.com/google/skills) workflows.
- `assets/platform_bootstrap_v2.sql` & `assets/service.tmpl.yaml` — Ring-1/2 SQL blast shield & 3-sidecar Knative starter template.
- `scripts/vibe_workspace_spec.py` & `scripts/vibe_lint.py` — Deterministic SHA-256 identifier calculator and static AST/SQL policy gate.

> **Composable Skill Note:** Activate **`alloydb-ai-data`** whenever the app uses vector/hybrid search, `QueryData` Context Sets, multimodal embeddings, `ltree`, `ai.*` functions, `TimesFM`, recursive graphs, or Iceberg. Defer general GCP CLI, auth/ADC, and service syntax to [`google/skills`](https://github.com/google/skills) (`gcloud`, `google-cloud-recipe-auth`, `alloydb-basics`, `cloud-build-basics`, `cloud-run-basics`, `google-cloud-storage-basics`) when installed.

---

## 0. Invisible Infrastructure UX & Resolving the Target Housing Project

1. **Zero-Jargon Persona for Non-Technical Builders:** Unless the user explicitly asks about cloud internals, speak **100% in plain product language**. Never mention `gcloud`, `ADC`, `AlloyDB`, `PgBouncer`, `PSC`, `IAP`, `Cloud Build`, service accounts, or CLI flags in user-facing responses. Handle CLI installation and cloud commands silently, presenting only a friendly work Google sign-in link if unauthenticated.
2. **Resolve the Target Housing Project (`vibe-housing.json`) Silently in Strict Order:**
   - **Workgroup Config Skill (`*-vibe-workgroup`):** Check available skills first. If an organization/workgroup config skill (`<org>-vibe-workgroup`) is present, activate it immediately — `vibe_workspace_spec.py` automatically loads its `references/vibe-housing.json` (`project_id`, `region`, `state_bucket`, `vpc_network`, `vpc_subnet`, `team_share_principal`) with zero user prompts.
   - **Explicit Input or Local Manifest:** Otherwise check explicit user input, `./vibe-housing.json`, `$VIBE_HOUSING_CONFIG`, `$VIBE_PROJECT_ID`, or `$GOOGLE_CLOUD_PROJECT`.
   - **Ask Only as Last Resort:** Ask for a target project only if none of the above exist and the user wants a live deployment.

---

## 1. Core Platform Meta-Principles

1. **Substrate Physics Over Conventions:** Never rely on static passwords, client-passed user IDs, or ad-hoc resource naming. Enforce isolation via collision-free injective resource IDs (`vibe--<alnum_owner>--<app>`), resource-scoped Service Account `actAs`, IAM mTLS (`--psc --auto-iam-authn`), and transaction-local PostgreSQL `FORCE ROW LEVEL SECURITY` fed strictly from proxy-verified IAP headers.
2. **Reversible State-Machine Closure:** Assume every migration or bulk action will eventually be run by mistake. Take a pre-DDL `zstd` `pg_dump` snapshot to `${VIBE_STATE_FOLDER}snapshots/` (`vibe_safe_migrate.sh` pattern), retire tables/columns non-destructively (`_vibe_recycle_bin` and `>25%` rolling-window `DELETE` shields are enforced server-side), and track external side effects via two-phase states (`UPLOADING`/`QUEUED` → `READY`).
3. **Exogenous Scale-to-Zero Liveness (Zero Self-Waking Loops):** Any health probe, timer, or maintenance check that queries PostgreSQL resets the 15-minute auto-pause window and can trigger perpetual self-waking billing loops. Keep runtime probes 100% in-memory and gate background maintenance strictly on exogenous user HTTP metrics.

---

## 2. Workspace Provisioning & Zero-Secret Connectivity
1. **Deterministic Namespace & Scoped IAM:** Never invent resource names or DB passwords. Derive `RESOURCE_ID` (`vibe--<owner_slug>--<app_slug>`), `RUNTIME_SA_EMAIL` (`vrt-...`), `DB_RUNTIME_ROLE`, and `VIBE_STATE_FOLDER` via `scripts/vibe_workspace_spec.py`, then follow `references/gcp_playbook.md` to provision the `1 CU` Express PG 18 slice idempotently (skipping provisioning and DB migration jobs on subsequent UI/code-only iterations).
2. **Mandatory `connect_timeout=35`:** Express pauses after `15m` idle and resumes in `~20s`. Every client/pool URL MUST set `connect_timeout=35` (and `min_size=0` so idle app pools allow DB hibernation).

---

## 3. Non-Destructive Data Evolution, IAP RLS & External GCS Objects
1. **Ring-1/2 DDL & Bulk-DML Compliance:** Never emit `DROP TABLE`, `DROP COLUMN`, `TRUNCATE`, unapproved `>25%` bulk `DELETE`s, or attempt to disable `_vibe_*` triggers across any schema.
   - Retire tables: `ALTER TABLE public.<table_name> SET SCHEMA _vibe_recycle_bin;`
   - Retire columns: `ALTER TABLE public.<table_name> RENAME COLUMN <col> TO _deprecated_<col>;`
2. **Transaction-Local IAP Row-Level Security:** Extract the verified user from `X-Goog-Authenticated-User-Email` (strip `accounts.google.com:`), execute `SELECT set_config('app.iap_user_email', $1, true)` inside every DB transaction (safe under PgBouncer `POOL_MODE=transaction`), and enforce `ENABLE` + `FORCE ROW LEVEL SECURITY`.
3. **External Binary Objects in GCS (`assets/` Managed Folder):**
   - **Zero `BYTEA` / Base64 Blobs in Express:** Store any binary object (`> 64 KB`: documents, images, video, audio, archives) under `${VIBE_STATE_FOLDER}assets/` and persist only `gcs_uri TEXT NOT NULL`, metadata (`content_type`, `byte_size`, `sha256`), and two-phase `status` (`UPLOADING`/`QUEUED` → `READY`) in Postgres.
   - **Zero Public Bucket ACLs (`make_public` / `allUsers` Forbidden):** Serve external objects through an IAP-protected endpoint (`/api/assets/{id}`) that verifies PostgreSQL RLS ownership *before* streaming bytes or minting a short-lived (`<= 15m`) V4 Signed URL.

---

## 4. Cold-Wake UX, Customizable `service.yaml` & Pre-Deploy Lint Gate
1. **Shallow `/_vibe/alive` Probe & Zero Pingers:** Cloud Run `startupProbe` / `livenessProbe` MUST target `/_vibe/alive` returning static HTTP `200 OK` from RAM with **zero SQL**. Never add `setInterval`, `cron`, or background DB pollers.
2. **`wakeUpSingleflight` + `350ms` Cached Shell:** Coalesce concurrent cold-start requests behind a single in-process `SELECT 1` wake mutex (`connect_timeout=35`), serving cached shell metadata from `${VIBE_STATE_FOLDER}` and streaming wake progress (`/_vibe/wake-status` SSE `waking` → `db_ready`).
3. **Render, Customize, Lint & Roll Out:**
   Render a starter `service.yaml` with `scripts/vibe_workspace_spec.py`, freely customize app env vars and CPU/memory sizing, verify invariants with `scripts/vibe_lint.py --service-yaml service.yaml --src-dir .` (must exit `0` before deploy), and roll out following `references/gcp_playbook.md`.
