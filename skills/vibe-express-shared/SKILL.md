---
name: vibe-express-shared
description: "Build, provision, and publish stateful internal company web apps and team tools (protected by company login, with persistent multi-user data, optional uploaded/generated images, videos, or documents in GCS, and $0 idle cost) onto Cloud Run + AlloyDB Express (PostgreSQL 18) inside a target GCP Housing Project. Use whenever a user wants to build, host, publish, or share an internal web app, team portal, tracker, approval board, or creative/analytics tool with coworkers (even if they never mention Cloud Run, IAP, or AlloyDB), or when configuring PgBouncer + AlloyDB Auth Proxy sidecars, RLS-gated GCS media pointers, or 350ms zero-spinner cold-wake UX. Don't use for purely client-side/stateless calculators or widgets with no saved data, local laptop CLI scripts, bootstrapping a brand-new Housing Project (`vibe-admin-bootstrap`), existing Standard AlloyDB / Cloud SQL / Firestore / Spanner deployments, or pure SQL / Context Set design on an already-connected database (use `alloydb-ai-data`)."
---

# Shared Housing-Project Platform (Cloud Run + AlloyDB Express + GCS State)

Apply these platform, isolation, liveness, and data-safety invariants whenever provisioning an AlloyDB Express workspace or deploying a stateful internal application onto Cloud Run inside a **GCP Housing Project**.

Bundled declarative references & templates (zero client-side wrapper scripts):
- `references/gcp_playbook.md` — Deterministic naming formula & Housing-Project / AlloyDB Express (`POSTGRES_18`) Preview deltas on top of standard [`google/skills`](https://github.com/google/skills) workflows.
- `assets/platform_bootstrap_v2.sql` — Server-side Ring-1/2 PostgreSQL 18 DDL + rolling-window bulk-`DELETE` blast shield.
- `assets/service.tmpl.yaml` — Canonical 3-sidecar (`app` + `pgbouncer` + `alloydb-proxy`) Cloud Run starter manifest.

> **Composable Skill Note:** Activate **`alloydb-ai-data`** whenever the app uses vector/hybrid search, `QueryData` Context Sets, multimodal embeddings, `ltree`, `ai.*` functions, `TimesFM`, recursive graphs, or Iceberg. Defer standard GCP CLI, auth/ADC, and service syntax to [`google/skills`](https://github.com/google/skills) (`gcloud`, `google-cloud-recipe-auth`, `alloydb-basics`, `cloud-build-basics`, `cloud-run-basics`, `google-cloud-storage-basics`) when installed.

---

## 0. Invisible Infrastructure UX & Resolving the Target Housing Project

1. **Zero-Jargon Persona for Non-Technical Builders:** Unless the user explicitly asks about cloud internals, speak **100% in plain product language**. Never mention `gcloud`, `ADC`, `AlloyDB`, `PgBouncer`, `PSC`, `IAP`, `Cloud Build`, service accounts, or CLI flags in user-facing responses. Handle CLI readiness and cloud commands silently, presenting only a friendly work Google sign-in link if unauthenticated.
2. **Resolve the Target Housing Project (`vibe-housing.json`) Silently in Strict Order:**
   - **Workgroup Config Skill (`*-vibe-workgroup`):** Check available skills first. If an organization/workgroup config skill (`<org>-vibe-workgroup`) is installed, activate it immediately and read its `references/vibe-housing.json` (`project_id`, `region`, `state_bucket`, `vpc_network`, `vpc_subnet`, `team_share_principal`) with zero user prompts.
   - **Explicit Input or Local Manifest:** Otherwise check explicit user input, `./vibe-housing.json`, `$VIBE_HOUSING_CONFIG`, `$VIBE_PROJECT_ID`, or `$GOOGLE_CLOUD_PROJECT`.
   - **Ask Only as Last Resort:** Ask for a target project only if none of the above exist and the user wants a live deployment.

---

## 1. Core Platform Meta-Principles

1. **Substrate Physics Over Conventions:** Never rely on static passwords, client-passed user IDs, or ad-hoc resource naming. Enforce isolation via collision-free resource IDs (`vibe--<owner_slug>--<app_slug>`), resource-scoped Service Account `actAs`, IAM mTLS (`--psc --auto-iam-authn`), and transaction-local PostgreSQL `FORCE ROW LEVEL SECURITY` fed strictly from proxy-verified IAP headers.
2. **Reversible State-Machine Closure:** Assume every migration or bulk action will eventually be run by mistake. Stream a pre-DDL `zstd` `pg_dump` snapshot to `${VIBE_STATE_FOLDER}snapshots/` before schema edits, retire tables/columns non-destructively (`_vibe_recycle_bin` and `>25%` rolling-window `DELETE` shields are enforced server-side), and track external side effects via two-phase states (`UPLOADING`/`QUEUED` → `READY`).
3. **Exogenous Scale-to-Zero Liveness (Zero Self-Waking Loops):** Express pauses after `15m` idle and wakes in `~20s` (`connect_timeout=35`, `min_size=0`). Keep runtime probes 100% in-memory (`/_vibe/alive`) with zero background SQL timers or pollers so idle databases sleep at `\$0` compute cost.

---

## 2. Non-Destructive Data Evolution, IAP RLS & External GCS Objects
1. **Ring-1/2 DDL & Bulk-DML Compliance:** Never emit `DROP TABLE`, `DROP COLUMN`, `TRUNCATE`, unapproved `>25%` bulk `DELETE`s, or disable `_vibe_*` triggers. Retire tables via `ALTER TABLE public.<t> SET SCHEMA _vibe_recycle_bin;` and columns via `RENAME COLUMN <c> TO _deprecated_<c>;`.
2. **Transaction-Local IAP Row-Level Security:** Extract the verified user from `X-Goog-Authenticated-User-Email` (strip `accounts.google.com:`), run `SELECT set_config('app.iap_user_email', $1, true)` inside every DB transaction (safe under PgBouncer `POOL_MODE=transaction`), and enforce `ENABLE` + `FORCE ROW LEVEL SECURITY`.
3. **External Binary Objects in GCS (`assets/` Managed Folder):** Store any binary payload (`> 64 KB`: images, PDFs, video, audio, archives) under `${VIBE_STATE_FOLDER}assets/` (`gcs_uri TEXT`, never `BYTEA` or base64 data URIs) and gate delivery behind an authenticated app route verifying RLS ownership (never `make_public` / `allUsers`).

---

## 3. Cold-Wake UX & Pre-Deploy Self-Audit Checklist
1. **`wakeUpSingleflight` + `350ms` Cached Shell:** Coalesce concurrent cold-start requests behind a single in-process `SELECT 1` wake mutex (`connect_timeout=35`) and stream wake status (`/_vibe/wake-status` SSE `waking` → `db_ready`).
2. **Mandatory Pre-Deploy Self-Audit (Verify Before Every `gcloud run services replace`):**
   - `metadata.name` matches `^vibe--[a-z][a-z0-9]{2,19}--[a-z][a-z0-9-]{1,22}[a-z0-9]$` (no `--` in `app_slug`) and `run.googleapis.com/iap-enabled: "true"`.
   - `vpc-access-egress: private-ranges-only`, `minScale: "0"`, and `maxScale * DEFAULT_POOL_SIZE <= 135` (Express hard cap is `200` connections; Express lacks Standard AlloyDB's managed PgBouncer, so the `pgbouncer` `:6432` sidecar is mandatory).
   - `app` `DATABASE_URL` routes through `127.0.0.1:6432` with `connect_timeout>=35` (no `&pgbouncer=true` on `libpq`), `app` probes target `/_vibe/alive` (zero SQL), and `alloydb-proxy` passes `--psc --auto-iam-authn`.
   - Zero `DROP TABLE`/`DROP COLUMN`/`TRUNCATE`, zero `BYTEA`/base64 blobs, zero `make_public`/`allUsers`, zero `<@> ... DESC`, and zero SQL timers in source or `migrations/`.
