# Antigravity Enterprise Workflow: Vibe-Coded Apps from Prompt to Cloud Run + AlloyDB Express

> [!IMPORTANT]
> **Core Design Goal:** Give product builders ("Maya") a **<30-minute prompt-to-URL loop** inside Antigravity Enterprise while giving Security ("Elena"), Architecture ("Vikram"), and FinOps ("Marcus") **deterministic, code-enforced guardrails** against `DROP TABLE`, `max_connections = 200` storms, `20s` cold-wake abandonment, and `\$84–\$168/mo` keep-alive pinger sprawl.

---

## End-to-End Lifecycle Overview

```mermaid
flowchart LR
    P0["0. Platform Paved Road\nPre-warmed VPC-SC Project\nOrg Skill + Provisioner API"] --> P1["1. Birth (~2s–20s)\nAntigravity Devbox + MCP\nDDL Shield + Scoped IAM"]
    P1 --> P2["2. Inner-Loop Build\nPG18 ScaNN + Gemini SQL\nZero-Spinner Shell + Pre-DDL Dump"]
    P2 --> P3["3. Policy Gate & Ship\nFinOps/Probe Linter\n3-Sidecar Cloud Run + IAP"]
    P3 --> P4["4. Autonomous Day-2\nSleep-Safe Backups\n14d Cryo-Freeze or Auto-Graduate"]
```

---

## Phase 0: One-Time Platform Paved Road (Org Admin Setup)

Before any builder writes a prompt, Platform Engineering configures three shared primitives once per organization or business unit:

1. **Pre-Warmed VPC-SC Host Project (`prj-vibe-factory-prod`):**
   * Pre-creates the Shared VPC subnet for **Cloud Run Direct VPC Egress** and **Private Service Connect (PSC)** service attachments.
   * Pre-grants `roles/aiplatform.user` to the AlloyDB service agent (`service-<PROJECT_NUMBER>@gcp-sa-alloydb.iam.gserviceaccount.com`) so newly birthed Express clusters have **0-second Vertex AI IAM latency** (avoiding the 7-minute IAM propagation failure on `ai.if()` / `google_ml.embedding()`).
2. **`vibe-provisioner` Control Plane (Thin Cloud Run Admin Service + Custom MCP Server):**
   *Coding agents never receive `roles/alloydb.admin` or PostgreSQL `superuser`.* Instead, Antigravity calls a governed `vibe_create_workspace` MCP tool backed by `vibe-provisioner`, which:
   * Provisions the `1 vCPU / 4 GB` AlloyDB Express cluster (`--enable-express`) and binds two non-superuser IAM DB roles:
     * `vibe-builder-<app>@...` (`CONNECTION LIMIT 15`, used by Antigravity during dev).
     * `vibe-runtime-<app>@...` (`CONNECTION LIMIT 135`, `idle_in_transaction_session_timeout = '15s'`, used by Cloud Run).
   * Runs as platform superuser to enable `alloydb_scann`, `pg_textsearch`, and `google_ml_integration`, sets `<10k`-row vector safety flags (`scann.enable_index_maintenance=on`, `scann.enable_index_with_insufficient_data=on`), and installs the **Ring-1 Destructive DDL Event Trigger** (`_vibe_guard_destructive_ddl`) + `_vibe_recycle_bin` schema.
3. **Antigravity Enterprise Workspace Customizations:**
   * **Org-Enforced Skill (`vibe-express-cloudrun`):** Automatically loaded whenever a builder scaffolds an internal app. Encodes the 3-container `service.yaml`, shallow `/healthz` rule, `connect_timeout=35`, PgBouncer transaction-pooling rules, and the 4-layer cold-wake UI pattern.
   * **Connected Enterprise Plugins:** GitHub (scoped repo creation/PRs) + AlloyDB Remote MCP (`https://alloydb.googleapis.com/mcp` with Workforce Identity OAuth) inside Antigravity's managed Linux Cloud Devbox.

---

## Phase 1: Workspace Initialization & `~2s` Database Birth (`T+0m` → `T+2m`)

```mermaid
sequenceDiagram
    actor Builder as Maya (Builder)
    participant AG as Antigravity Enterprise (Devbox)
    participant Prov as vibe-provisioner MCP
    participant DB as AlloyDB Express (PG 18)

    Builder->>AG: "Create 'DealDesk Radar' to triage MSA redlines against Healthcare clauses"
    AG->>AG: Loads org skill: vibe-express-cloudrun
    AG->>Prov: vibe_create_workspace(app="dealdesk-radar", region="us-west1")
    Prov->>DB: Create Express Cluster (1 CU, 15m auto-pause, PSC) [~2s birth / ~20s PSC]
    Prov->>DB: Install ScaNN + BM25 + Ring-1 ON sql_drop Shield + IAM Roles
    Prov-->>AG: Returns PSC URI, GCS cache bucket, & scoped IAM role (Zero Passwords)
    AG->>AG: Starts local AlloyDB Auth Proxy daemon (--psc --auto-iam-authn :5432)
```

* **Zero-Secret Devbox Connectivity:** Inside the Antigravity Cloud Devbox, the agent launches `alloydb-auth-proxy --psc --auto-iam-authn` as a background daemon listening on `127.0.0.1:5432`. Whether the app uses **Next.js (TypeScript/Drizzle/Prisma)** or **FastAPI (Python)**, it connects cleanly via `postgresql://vibe-builder-dealdesk@127.0.0.1:5432/postgres?connect_timeout=35` — bypassing the missing Node.js AlloyDB Language Connector without ever opening `0.0.0.0/0` Public IP or generating static passwords.
* **GitHub Repo Attachment:** Antigravity calls `create_github_repository` under the enterprise org (`acme-internal/vibe-dealdesk-radar`) and scaffolds the Golden Path monorepo template.

---

## Phase 2: Inner-Loop "Vibe Coding" with Built-In Guardrails (`T+2m` → `T+20m`)

Guided by the `vibe-express-cloudrun` skill, Antigravity builds the application following four strict architectural rules:

### 1. In-Database AI Over Fragile Orchestration Glue
Instead of pulling thousands of rows into Node.js/Python loops, Antigravity writes single-roundtrip **PostgreSQL 18 SQL** combining relational filters, `alloydb_scann` (`quantizer = 'sq8'`), `pg_textsearch` BM25 (`<@>`), and batched Vertex AI calls (`ai.if()`, `ai.rank()`, `ai.generate()`), plus Row-Level Security reading `current_setting('app.iap_user_email', true)`.

### 2. Safe Schema Evolution (Ring-1 & Ring-2 Data Protection)
* **Pre-Migration Snapshot Wrapper (`vibe db push`):** Before executing any `ALTER` or migration, the skill's wrapper script streams a `2–6s` `pg_dump -Fc --compress=zstd:3` backup to `gs://vibe-snapshots/dealdesk-radar/pre-ddl-<timestamp>.dump`.
* **Live Agent Interception:** If Antigravity (or an ORM reset command) emits `DROP TABLE clauses;` or `TRUNCATE clauses;`, the PostgreSQL superuser event trigger rejects it immediately:
  > `ERROR: BLOCKED BY VIBE SHIELD: DROP TABLE on public.clauses. Move to _vibe_recycle_bin instead.`
  Antigravity reads the Postgres error and automatically refactors the migration to `ALTER TABLE public.clauses SET SCHEMA _vibe_recycle_bin;`.

### 3. Implementing the 4-Layer Zero-Spinner Cold-Wake Stack
Because AlloyDB Express sleeps after `15m` of inactivity and takes `~20s` to wake, the skill scaffolds a built-in cold-start state machine into every app:
1. **`wakeUpSingleflight` Server Mutex:** If 25 users click a link on Monday morning, the app backend holds 24 requests in memory behind a single Promise while firing **one** `SELECT 1` wake connection (`connect_timeout=35`), preventing connection-pileup timeouts.
2. **GCS Stale-While-Revalidate UI Shell (`350ms` First Paint):** Read routes cache non-sensitive summary state in the app's regional GCS bucket so the dashboard shell renders immediately with a subtle SSE status pill (*"Waking dedicated database enclave (~18s remaining)..."*).
3. **Optimistic Client Write Queue:** Small form submissions queue in `IndexedDB`/memory during the `~20s` wake window and flush automatically once the SSE stream emits `db_ready`.
4. **Devbox "Simulate Cold DB" Toggle:** Antigravity tests the UI in preview mode with an injected `20s` proxy delay to verify the app never flashes a raw HTTP 500 or blank white screen.

---

## Phase 3: Automated Policy Gate & Multi-Container Cloud Run Deploy (`T+20m` → `T+28m`)

When the builder says *"Ship this for the Legal team to test"*, Antigravity commits, pushes a PR (or deploys to preview), and runs the **Vibe Factory CI Gate** before rolling out to Cloud Run.

### 1. The Automated FinOps & SRE Policy Gate (`vibe-lint`)
Blocks deployment if any of the following anti-patterns exist in the repo:
* **Keep-Alive Pinger Detection:** Rejects `cron`, Cloud Scheduler configs, `setInterval` background DB pollers, or `/healthz` endpoints that execute SQL queries *(a single 5-minute pinger defeats the 15m auto-pause and burns `\$83.95–\$167.90/mo` per app)*.
* **Shallow Probe Enforcement:** Verifies Cloud Run `startupProbe` / `livenessProbe` hit `/_vibe/alive` (pure HTTP 200 memory check, **zero** database calls).
* **PgBouncer & Timeout Enforcement:** Verifies app `DATABASE_URL` points to `127.0.0.1:6432` (never directly to `:5432`), `connect_timeout >= 35`, and Prisma/Drizzle disables unpooled prepared-statement assumptions unless `pgbouncer=true` / `MAX_PREPARED_STATEMENTS=200` is set.
* **IAM & Ingress Enforcement:** Rejects `--allow-unauthenticated`; enforces native Cloud Run `--iap`.

### 2. Reference 3-Container Cloud Run Deployment (`service.yaml`)

```yaml
apiVersion: serving.knative.dev/v1
kind: Service
metadata:
  name: vibe-dealdesk-radar
  annotations:
    run.googleapis.com/ingress: all
    run.googleapis.com/iap-enabled: "true" # Direct Cloud Run IAP (injects X-Goog-Authenticated-User-Email)
    run.googleapis.com/launch-stage: BETA
spec:
  template:
    metadata:
      annotations:
        run.googleapis.com/execution-environment: gen2
        run.googleapis.com/network-interfaces: '[{"network":"vibe-shared-vpc","subnetwork":"vibe-us-west1"}]'
        run.googleapis.com/vpc-access-egress: private-ranges-only
        autoscaling.knative.dev/minScale: "0"  # Scales to $0 alongside AlloyDB Express!
        autoscaling.knative.dev/maxScale: "10" # 10 pods * 12 pool_size = 120 max DB conns (<200 hard cap)
        run.googleapis.com/container-dependencies: '{"app":["pgbouncer"],"pgbouncer":["alloydb-proxy"]}'
    spec:
      containerConcurrency: 80
      timeoutSeconds: 120
      serviceAccountName: vibe-rt-dealdesk@prj-vibe-factory-prod.iam.gserviceaccount.com
      containers:
        - name: app
          image: us-west1-docker.pkg.dev/prj-vibe-factory-prod/vibe-apps/dealdesk-radar:sha-8f3a21
          ports:
            - containerPort: 8080
          env:
            - name: DATABASE_URL
              value: "postgresql://vibe-rt-dealdesk%40prj-vibe-factory-prod.iam@127.0.0.1:6432/postgres?connect_timeout=35"
          startupProbe:
            httpGet:
              path: /_vibe/alive # Shallow check ONLY — never touches Postgres!
              port: 8080

        - name: pgbouncer
          image: us-west1-docker.pkg.dev/prj-vibe-factory-prod/golden-sidecars/pgbouncer:1.23
          env:
            - name: DB_HOST
              value: "127.0.0.1"
            - name: DB_PORT
              value: "5432"
            - name: POOL_MODE
              value: "transaction"
            - name: DEFAULT_POOL_SIZE
              value: "12"
            - name: MAX_PREPARED_STATEMENTS
              value: "200"
            - name: SERVER_CONNECT_TIMEOUT
              value: "35"
            - name: QUERY_WAIT_TIMEOUT
              value: "35"

        - name: alloydb-proxy
          image: gcr.io/alloydb-connectors/alloydb-auth-proxy:latest
          args:
            - "projects/prj-vibe-factory-prod/locations/us-west1/clusters/vibe-dealdesk/instances/primary"
            - "--psc"
            - "--auto-iam-authn"
            - "--address=127.0.0.1"
            - "--port=5432"
```

Once deployed, Antigravity surfaces an actionable URL card (`https://vibe-dealdesk-radar-xyz.a.run.app`) protected by Google IAP and registers the domain with the enterprise **Slack `link_shared` Unfurl Pre-Warmer** (so pasting the app link into Slack silently triggers an async wake ping `15–45s` before teammates click it).

---

## Phase 4: Day-2 Autonomous Fleet Governance (Zero Ops, Zero Waste)

Once the app is live, every Express cluster transitions automatically across four states managed by central platform automation — requiring zero developer babysitting:

```mermaid
stateDiagram-v2
    [*] --> ActiveExpress: Prompt & Deploy (~2s DB Birth)
    ActiveExpress --> SleepingExpress: 15m Zero SQL Queries ($0.00/hr Compute)
    SleepingExpress --> ActiveExpress: Slack Unfurl or User Request (~20s Wake)
    SleepingExpress --> CryoFrozen: 14 Days Idle (Dump to GCS Coldline + DELETE ?force=true)
    CryoFrozen --> ActiveExpress: 1-Click [Thaw Workspace] (~35s Restore)
    ActiveExpress --> StandardAlloyDB: >16.5 GiB Disk OR >75 Weekly IAP Users
```

| Day-2 Lifecycle Loop | Trigger Condition | Automated Platform Action | Antigravity Integration |
| :--- | :--- | :--- | :--- |
| **1. Sleep-Safe Backups (Ring 3)** | Hourly Cloud Scheduler | Queries Cloud Monitoring `max(postgresql/backends)` over prior 60m. **If `0`, exits immediately without waking DB!** If `>0`, streams `pg_dump --compress=zstd:3` to GCS. | Developers can invoke `vibe restore --point-in-time=2h` directly inside Antigravity to hydrate a side-by-side table or dev branch. |
| **2. Anti-Pinger FinOps Patrol** | `uptime == 100%` over 24h AND `avg(cpu) < 1.5%` | Flags zombie keep-alive loop burning `\$84–\$168/mo`. | Dispatches a headless **Antigravity background agent** on the app's repo to locate the polling loop, refactor it, and open an automated fix PR. |
| **3. 14-Day "Cryo-Freeze"** | `0` IAP requests for 14 days | Takes verified dump to **GCS Coldline (`\$0.004/GB-mo`)**, deletes Express cluster via `DELETE ?force=true` (**99.5% storage cost reduction** + reclaims PSC quota), routes Cloud Run URL to `[Thaw Workspace (35s)]` UI. | Clicking `[Edit in Antigravity]` on a frozen app automatically thaws the Express cluster in the background while booting the builder's Cloud Devbox. |
| **4. Viral Auto-Graduation** | Storage `>= 16.5 GiB` *(before 20 GB write cliff)* OR `>= 75` weekly IAP users | Eventarc triggers Cloud Workflow: pre-flight dump → **resizes `1 -> 2 vCPUs` first** *(bypasses `us-west1` 1-vCPU non-C4A error)* → `--no-enable-express` → enables 14d PITR + Regional HA (**zero DNS/PSC downtime**). | Spawns an **Antigravity Infrastructure Agent** that generates the `terraform import` blocks and opens a PR into the central Platform IaC repo for Tier-1 ownership handoff. |

---

## Summary of Economics Across the Fleet (1,000 Vibe-Coded Apps)

* **Ungoverned Naive Vibe Coding:** 30% have keep-alive crons + 70% become abandoned zombies = **~\$48,000–\$72,000/month** + inevitable `DROP TABLE` incidents.
* **Antigravity Enterprise Vibe Factory:** Active apps sleep ~85% of the week (`~\$12–\$18/mo` while actively used), idle experiments Cryo-Freeze after 14 days to `~\$0.01/mo`, and breakout hits (`~2%` of apps) auto-graduate cleanly to HA Standard AlloyDB — bringing 1,000-app fleet baseline cost down to **~\$2,500–\$4,000/month** with enterprise-grade blast shields.
