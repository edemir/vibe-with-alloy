---
name: vibe-express-shared
description: "Build, provision, and publish stateful internal company web apps and team tools (protected by company login, with persistent multi-user data, optional uploaded/generated images, videos, or documents in GCS, and $0 idle cost) onto Cloud Run + AlloyDB Express (PostgreSQL 18) inside a target GCP Housing Project. Use whenever a user wants to build, host, publish, or share an internal web app, team portal, tracker, approval board, or creative/analytics tool with coworkers (even if they never mention Cloud Run, IAP, or AlloyDB), or when configuring PgBouncer + AlloyDB Auth Proxy sidecars, RLS-gated GCS media pointers, or 350ms zero-spinner cold-wake UX. Don't use for purely client-side/stateless calculators or widgets with no saved data, local laptop CLI scripts, existing Standard AlloyDB / Cloud SQL / Firestore / Spanner deployments, or pure SQL / Context Set design on an already-connected database (use `alloydb-ai-data` for AI/search/NL-analytics/multimodal SQL)."
---

# Shared Housing-Project Platform (Cloud Run + AlloyDB Express + GCS State)

Apply these universal platform, isolation, liveness, and data-safety invariants whenever provisioning an AlloyDB Express workspace or deploying a stateful internal application onto Cloud Run inside an enterprise **GCP Housing Project**.

> **Composable Skill Note:** Whenever the application also requires vector search, hybrid `BM25`/`RUM` retrieval, governed NL2SQL (`QueryData` Context Sets), multimodal embeddings, `ltree` provenance, in-SQL Gemini (`ai.if`, `ai.rank`, `ai.generate`), `TimesFM`, recursive graphs, or Apache Iceberg scans, **also call `lookup_skill` for `alloydb-ai-data`**.

---

## 0. Invisible Infrastructure UX & Resolving the Target Housing Project

1. **Zero-Jargon Persona for Non-Technical Builders:** Unless the user explicitly asks about cloud internals, speak **100% in plain product language**. Never mention `gcloud`, `ADC`, `AlloyDB`, `PgBouncer`, `PSC`, `IAP`, `Cloud Build`, service accounts, or CLI flags in user-facing responses, and never ask the user for GCP project IDs, regions, or their email address when resolvable automatically.
2. **Resolve the Target Housing Project (`vibe-housing.json`) Silently in Strict Order:**
   - **Workgroup Config Skill (`*-vibe-workgroup` in `<skills>`):** Check `<skills>` first. If an organization/workgroup config skill (such as `<org>-vibe-workgroup`) is installed, **immediately call `lookup_skill` on it** and fetch its `references/vibe-housing.json` via `get_skill_resources`! This provides `project_id`, `region`, `state_bucket`, `vpc_network`, `vpc_subnet`, and `team_share_principal` with zero user prompts.
   - **Explicit User Input or Local Manifest:** Otherwise check explicit user input, `./vibe-housing.json` (`terraform output -raw housing_config_json > vibe-housing.json`), `$VIBE_PROJECT_ID`, or `$GOOGLE_CLOUD_PROJECT`.
   - **Ask Only as Last Resort:** Ask for a target project only if none of the above exist and the user wants a live deployment.

---

## 1. Core Platform Meta-Principles

1. **Substrate Physics Over Conventions:** Never rely on static passwords, client-passed user IDs, or ad-hoc resource naming. Enforce isolation via collision-free injective resource IDs (`vibe--<alnum_owner>--<app>`), resource-scoped Service Account `actAs`, IAM mTLS (`--psc --auto-iam-authn`), and transaction-local PostgreSQL `FORCE ROW LEVEL SECURITY` fed strictly from proxy-verified IAP headers.
2. **Reversible State-Machine Closure:** Assume every migration or bulk action will eventually be run by mistake. Take a pre-DDL snapshot first, retire tables/columns non-destructively (`_vibe_recycle_bin` and `>25%` rolling-window `DELETE` shields are enforced server-side), and track external side effects via two-phase states (`UPLOADING`/`QUEUED` → `READY`).
3. **Exogenous Scale-to-Zero Liveness (Zero Self-Waking Loops):** Any health probe, timer, or maintenance check that queries PostgreSQL resets the 15-minute auto-pause window and can trigger perpetual self-waking billing loops. Keep runtime probes 100% in-memory and gate background maintenance strictly on exogenous user HTTP metrics.

---

## 2. Workspace Provisioning & Zero-Secret Connectivity
1. **Brokered Namespace & Scoped IAM:** Never request project-wide IAM or create DB passwords. Provision via `vibe_create_workspace` (`vibe-provisioner` on the target `PROJECT_ID`), which derives your hyphen-free `owner_slug`, creates a dedicated `1 CU` AlloyDB Express cluster (`vibe--<owner_slug>--<app_slug>`), binds immutable `<org_tag_namespace>/vibe-owner` tags, scopes a dedicated Runtime Service Account (`vrt-...`), and installs the Ring-1/2 Postgres Blast Shield.
2. **Local Devbox Auth Proxy (`IsDaemon: true`):**
   ```bash
   alloydb-auth-proxy "$ALLOYDB_INSTANCE_URI" --psc --auto-iam-authn --address=127.0.0.1 --port=5432
   ```
3. **Mandatory `connect_timeout=35`:** Express pauses after `15m` idle and resumes in `~20s`. Every client/pool URL MUST set `connect_timeout=35` (and `min_size=0` so idle app pools allow DB hibernation).

---

## 3. Non-Destructive Data Evolution, IAP RLS & External GCS Objects
1. **Ring-2 Pre-DDL Snapshot:** Always run `scripts/vibe_safe_migrate.sh <migration.sql>` before DDL to stream a `zstd` `pg_dump` to `${VIBE_STATE_FOLDER}snapshots/`.
2. **Ring-1/2 DDL & Bulk-DML Compliance:** Never emit `DROP TABLE`, `DROP COLUMN`, `TRUNCATE`, unapproved `>25%` bulk `DELETE`s, or attempt to disable `_vibe_*` triggers across any schema.
   - Retire tables: `ALTER TABLE public.<table_name> SET SCHEMA _vibe_recycle_bin;`
   - Retire columns: `ALTER TABLE public.<table_name> RENAME COLUMN <col> TO _deprecated_<col>;`
3. **Transaction-Local IAP Row-Level Security:** Extract the verified user from `X-Goog-Authenticated-User-Email` (strip `accounts.google.com:`), execute `SELECT set_config('app.iap_user_email', $1, true)` inside every DB transaction (safe under PgBouncer `POOL_MODE=transaction`), and enforce `ENABLE` + `FORCE ROW LEVEL SECURITY`.
4. **External Binary Objects in GCS (`assets/` Managed Folder):**
   - **Zero `BYTEA` / Base64 Blobs in Express:** Store any binary object (`> 64 KB`: documents, images, video, audio, archives) under `${VIBE_STATE_FOLDER}assets/` (`gs://<state_bucket>/tenants/<owner_slug>/<app_slug>/assets/...`) and persist only `gcs_uri TEXT NOT NULL`, metadata (`content_type`, `byte_size`, `sha256`), and two-phase `status` (`UPLOADING`/`QUEUED` → `READY`) in Postgres.
   - **Zero Public Bucket ACLs (`make_public` / `allUsers` Forbidden):** Serve external objects through an IAP-protected endpoint (`/api/assets/{id}` or `/api/objects/{id}`) that verifies PostgreSQL RLS ownership *before* streaming bytes or minting a short-lived (`<= 15m`) V4 Signed URL.

---

## 4. 4-Layer Zero-Spinner Cold-Wake UX & Pre-Deploy Policy Gate
1. **Shallow `/_vibe/alive` Probe & Zero Pingers:** Cloud Run `startupProbe` / `livenessProbe` MUST target `/_vibe/alive` returning static HTTP `200 OK` from RAM with **zero SQL**. Never add `setInterval`, `cron`, or background DB pollers.
2. **`wakeUpSingleflight` + `350ms` Cached Shell:** Coalesce concurrent cold-start requests behind a single in-process `SELECT 1` wake mutex (`connect_timeout=35`), serving cached shell metadata from `${VIBE_STATE_FOLDER}` and streaming wake progress (`/_vibe/wake-status` SSE `waking` → `db_ready`).
3. **Autonomous Live Publishing from Any Empty Workspace (`vibe_publish.py`):**
   Even when no GitHub repo is attached, fetch `assets/service.tmpl.yaml`, `assets/platform_bootstrap_v2.sql`, `scripts/ensure_gcloud.sh`, `scripts/vibe_workspace_spec.py`, `scripts/vibe_lint.py`, and `scripts/vibe_publish.py` via `get_skill_resources` and write them into `/tmp/vibe_kit/assets/` and `/tmp/vibe_kit/scripts/` (preserving `assets/` and `scripts/` sibling directories):
   - **Step A — Silent CLI Bootstrap & Friendly Sign-In:** Run `bash /tmp/vibe_kit/scripts/ensure_gcloud.sh`. Check `$HOME/.local/bin/gcloud auth print-access-token` silently. If unauthenticated, launch `export PATH="$HOME/.local/bin:$PATH" && gcloud auth login --no-launch-browser --update-adc` (`WaitMsBeforeAsync: 4000`), show the user **only** the clickable Google sign-in URL in plain product language (*"Sign in with your work Google account to publish your app, then paste the verification code here"*), and feed their pasted code back via `manage_task` (`send_input`).
   - **Step B — One-Command Provision + Migrate + Publish:** Run:
     ```bash
     python3 /tmp/vibe_kit/scripts/vibe_publish.py \
       --housing-config /tmp/vibe_kit/vibe-housing.json \
       --app <app_slug> \
       --app-dir <app_dir> \
       --share <creator|team>
     ```
     Use `--share team` when the user asks to share/publish for their team or coworkers, or `--share creator` for private drafts. `vibe_publish.py` auto-detects the signed-in email, runs `vibe_lint.py` source & Knative AST gates, provisions the isolated Express PG 18 slice + scoped GCS Managed Folder, applies Ring-1/2 blast shields + idempotent `migrations/*.sql` inside `vibe-shared-vpc`, builds an immutable `@sha256` container under `sa-vibe-deployer`, deploys the 3-sidecar `--iap` service, binds access, and prints the live `url`. Always bookmark the live `url` as a `UserFacing: true` `.url.json` artifact!
4. **Headless CI / IAP Broker Rollout (`vibe_deploy.sh`):**
   When generating manifests offline or deploying via an external IAP Deploy Broker:
   ```bash
   python3 scripts/vibe_workspace_spec.py --project-id <PROJECT_ID> --email <owner_email> --app <app_slug> --render-service-yaml service.yaml
   python3 scripts/vibe_lint.py --service-yaml service.yaml --src-dir ./src
   bash scripts/vibe_deploy.sh --mode broker --project-id <PROJECT_ID> --owner-email <owner_email> --app <app_slug> --app-dir . --service-yaml service.yaml
   ```
5. **Safe Composition With Official `google/skills` Plugins:**
   - Use `alloydb-plugin` (MCP Toolbox) during Devbox iteration strictly over `127.0.0.1:5432` (`vibe_builder_<owner>` non-superuser role).
   - Use `db-context-enrichment` to generate and hill-climb `context_set.json` for `QueryData`.
   - Delegate live Cloud Build / `gcloud run services replace` (`cloud-run-basics`) to `sa-vibe-deployer` inside the Housing Project.
