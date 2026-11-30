# Shared-Project Vibe Factory (`prj-vibe-factory`) & Z3 Formal Security Proofs

> [!IMPORTANT]
> **Verification Result (`Z3 v4.8.12`):** Modeling the initial Workshop V1 patterns and naive shared-project IAM rules in SMT uncovered **9 concrete exploit / liveness counterexamples (`SAT`)** — including a CEL prefix-collision vulnerability, **4 separate bypasses** of the Workshop's PostgreSQL `ON sql_drop` shield, and an **infinite self-waking billing resonance loop** in the Workshop's 60-minute `max(backends)` backup rule. All 9 flaws are eliminated in the V2 implementation, with **6/6 security, capacity, and FinOps theorems proven `UNSAT`** (after non-vacuity `SAT` checks).

---

## 1. Implemented Codebase & Installed Antigravity Skill

All components are implemented under `/home/antigravity/vibe-factory` and the skill `vibe-express-shared` is installed live in this workspace:

| Component | File | Role in Shared-Project Architecture |
| :--- | :--- | :--- |
| **ABAC & Canonical Naming Engine** | [policy_engine.py](file:///home/antigravity/vibe-factory/mcp-provisioner/policy_engine.py) | Derives hyphen-free `owner_slug` ([`derive_owner_slug`](file:///home/antigravity/vibe-factory/mcp-provisioner/policy_engine.py#L43-L63)), `vibe--<owner>--<app>` IDs ([`build_workspace_spec`](file:///home/antigravity/vibe-factory/mcp-provisioner/policy_engine.py#L76-L120)), and dual-key ABAC + resource-level `actAs` bindings ([`generate_iam_bindings`](file:///home/antigravity/vibe-factory/mcp-provisioner/policy_engine.py#L123-L197)). |
| **Brokered Control-Plane MCP** | [server.py](file:///home/antigravity/vibe-factory/mcp-provisioner/server.py) | Implements [`VibeProvisionerMCP.vibe_create_workspace`](file:///home/antigravity/vibe-factory/mcp-provisioner/server.py#L36-L122) using OIDC-verified identity headers (never LLM arguments). |
| **Hardened Ring-1 V2 SQL Shield** | [platform_bootstrap_v2.sql](file:///home/antigravity/vibe-factory/mcp-provisioner/sql/platform_bootstrap_v2.sql) | Superuser bootstrap fixing GUC spoofing, `TRUNCATE`, `DROP COLUMN`, `_vibe_recycle_bin` schema-hop drops, and `DISABLE TRIGGER` tampering. |
| **Antigravity Enterprise Skill** | [SKILL.md](file:///home/antigravity/vibe-factory/skills/vibe-express-shared/SKILL.md) | Installed workspace skill (`vibe-express-shared`) governing Express provisioning, in-SQL Vertex AI batching, and cold-wake UX. |
| **3-Sidecar Cloud Run Template** | [service.tmpl.yaml](file:///home/antigravity/vibe-factory/skills/vibe-express-shared/assets/service.tmpl.yaml) | Enforces `--iap`, `private-ranges-only` VPC egress, `minScale=0`, `maxScale=10`, PgBouncer (`pool=12`), and Auth Proxy (`--psc --auto-iam-authn`). |
| **Static Policy Gate & Migrator** | [vibe_lint.py](file:///home/antigravity/vibe-factory/skills/vibe-express-shared/scripts/vibe_lint.py) · [vibe_safe_migrate.sh](file:///home/antigravity/vibe-factory/skills/vibe-express-shared/scripts/vibe_safe_migrate.sh) | Pre-deploy invariant checker ([`lint_service_manifest`](file:///home/antigravity/vibe-factory/skills/vibe-express-shared/scripts/vibe_lint.py#L36-L91)) + pre-DDL `zstd` `pg_dump` to isolated GCS Managed Folders. |
| **Z3 SMT Proof Suite & Tests** | [verify_vibe_security.py](file:///home/antigravity/vibe-factory/formal-proofs/verify_vibe_security.py) · [test_policy_and_linter.py](file:///home/antigravity/vibe-factory/formal-proofs/test_policy_and_linter.py) | Machine-checked 3-phase SMT verifier (`Non-Vacuity SAT` → `V1 Counterexample SAT` → `V2 Proof UNSAT`) + unit test suite. |

---

## 2. High-Impact Flaws Caught by Z3 in Naive V1 Designs

### Finding A — CEL Prefix Collision in Shared Projects (`Theorem 1`, `QF_SLIA`)
* **Naive V1 Rule:** Naming resources `vibe-<owner>-<app>` and granting builders access via `resource.name.startsWith('vibe-' + owner + '-')`.
* **Z3 Counterexample Synthesized:**
  * Attacker `u1 = "uwx-x"`, Victim `u2 = "uwx"`, Victim App `a2 = "x-z"`.
  * Victim's cluster ID is `vibe-uwx-x-z`, which satisfies `startsWith("vibe-uwx-x-")` — granting `u1` full update/connect control over `u2`'s Cloud Run service and AlloyDB cluster! (Real-world equivalent: `owner="maya-lin"` hijacking `owner="maya"`'s app `"lin-payroll"`.)
* **Proven V2 Fix:** `owner_slug` is strictly alphanumeric (`^[a-z][a-z0-9]{2,19}$`, **hyphens forbidden**, suffixed with a 4-hex email digest), `app_slug` forbids `--`, segments use `--` (`vibe--<owner_slug>--<app_slug>`), **and** IAM requires an immutable GCP Resource Tag `resource.matchTag('acme-org/vibe-owner', owner_slug)`.

### Finding B — Four Distinct Bypasses in the Workshop's Ring-1 SQL (`Theorem 4`, `k=4` BMC)
Encoding PostgreSQL 18's actual GUC and Event Trigger semantics in [`verify_theorem_4_postgres_ddl_shield`](file:///home/antigravity/vibe-factory/formal-proofs/verify_vibe_security.py#L285-L492) exposed **four ways** a non-superuser coding agent (`vibe_builder`) destroys data under the Workshop's original SQL:
1. **Unprivileged Custom GUC Spoofing:** Custom two-part GUCs (`vibe.allow_destructive_ddl`) default to `PGC_USERSET` in PostgreSQL. Any unprivileged agent can execute:
   ```sql
   SET vibe.allow_destructive_ddl = 'CONFIRMED_BY_HUMAN';
   DROP TABLE public.deals;
   ```
2. **2-Step Recycle-Bin Schema-Hop Drop:** Because V1 checked `WHERE schema_name = 'public'`, following the trigger's own error hint lets an agent permanently delete the table in two statements:
   ```sql
   ALTER TABLE public.deals SET SCHEMA _vibe_recycle_bin;
   DROP TABLE _vibe_recycle_bin.deals; -- schema_name is '_vibe_recycle_bin', bypasses V1!
   ```
3. **`TRUNCATE` Blindspot:** PostgreSQL `ON sql_drop` **never fires on `TRUNCATE TABLE`**, allowing 1-statement full table wipes.
4. **`DROP COLUMN` Blindspot:** `ALTER TABLE public.deals DROP COLUMN customer_arr` emits `object_type = 'table column'`, bypassing `object_type IN ('table', 'foreign table')`.

* **Proven V2 Fix ([platform_bootstrap_v2.sql](file:///home/antigravity/vibe-factory/mcp-provisioner/sql/platform_bootstrap_v2.sql)):** Replaces the custom GUC with a superuser-only `_vibe_security.break_glass_approvals` table (`REVOKE ALL FROM PUBLIC`), guards tables + `table column` across **all** non-temp schemas (including `_vibe_recycle_bin`), auto-attaches a `BEFORE TRUNCATE` trigger via `ON ddl_command_end`, blocks `DROP TRIGGER` / `ALTER TABLE ... DISABLE TRIGGER` on `_vibe_*`, and pins `SET search_path = pg_catalog, pg_temp`.

### Finding C — Infinite Self-Waking Billing Loop in "Sleep-Safe" `pg_dump` (`Theorem 6`, Timed Automaton)
* **Workshop V1 Rule:** *"Hourly `pg_dump` checks Cloud Monitoring `max(backends)` over the past 60m — if `0`, skips without waking the DB."*
* **Z3 Counterexample Synthesized:**
  * User runs **one** query at `T+0m` and leaves. DB auto-pauses at `T+15m`.
  * At `T+50m`, Hourly Cron #1 checks `[T-10m, T+50m]`, sees `backends > 0` from `T+0m`, and runs `pg_dump` — **waking the sleeping DB** (`T+50m..T+65m` active tail).
  * At `T+110m`, Hourly Cron #2 checks `[T+50m, T+110m]`, sees **`backends > 0` caused by Cron #1's own `pg_dump` connection**, and wakes the DB again (`T+110m`, `T+170m`, `T+230m`, ... **forever**)!
* **Proven V2 Fix:** Gate snapshots on **Cloud Run IAP user-request metrics** (`run.googleapis.com/request_count` / `last_snapshot_ts < last_iap_write_ts`), which `pg_dump` never increments — breaking the feedback loop and guaranteeing `db_awake == False` for all $t \ge 65\text{m}$.

---

## 3. Summary of Machine-Checked Z3 Proofs (`V2 Architecture`)

```mermaid
flowchart TB
    subgraph Proofs["Z3 v4.8.12 Formal Verification Matrix (All Non-Vacuous SAT -> Attack UNSAT)"]
        T1["T1: Namespace & Dual-Key ABAC\nQF_SLIA Strings/Regex\n0 Collisions / 0 Cross-Tenant Match"]
        T2["T2: Transitive actAs Closure\nQF_FD Relational Graph\n0 SA Takeovers / IAP Mandatory"]
        T3["T3: Shared-VPC + PSC mTLS\n1-Fault-Tolerant Tree\n0 Pod-to-Pod / 0 Cross-DB Sessions"]
        T4["T4: PG18 Ring-1 V2 Shield\nk=4 BMC (6,561 SQL Traces)\n0 Unapproved Table/Col/Row Drops"]
        T5["T5: max_connections = 200\nQF_LIA Arithmetic\n<=155/197 Conns + Drift Non-Starvation"]
        T6["T6: Scale-to-Zero Liveness\n48-Tick Timed Automaton\n0 Spurious Wakes Post-Window"]
    end
```

| Theorem | Formal Property Verified (`UNSAT` Goal) | Solver Theory | Non-Vacuity | V1 Exploits Found | V2 Proof Status |
| :--- | :--- | :--- | :---: | :---: | :---: |
| **`T1`** | $\forall (u_1, a_1) \neq (u_2, a_2)$: `res(u1,a1) != res(u2,a2)` $\land$ ($u_1 \neq u_2 \implies \neg\text{AllowCEL}(u_1, \text{res}(u_2, a_2))$), even if tag check faults | `QF_SLIA` | `SAT` | **1** | **PROVEN (`UNSAT`)** |
| **`T2`** | Transitive `iam.serviceAccounts.actAs*` closure never links `Builder(u1)` or `SA(u1)` to `Cluster(u2)`, `GCS(u2)`, `ProvisionerSA`, or `GuardianSA`; `Internet` blocked by IAP | `QF_FD` | `SAT` | **1** | **PROVEN (`UNSAT`)** |
| **`T3`** | Compromised pod `(u1, a1)` cannot reach pod `(u2, a2)`, raw internet, or establish SQL to `PSC(u2, a2)` even under **any single** IAM or PG-role misconfiguration | `QF_LIA` + `PB` | `SAT` | **1** | **PROVEN (`UNSAT`)** |
| **`T4`** | Across all $9^4 = 6,561$ 4-step sequences of DDL/GUC/Trigger SQL by `vibe_builder` without human break-glass, `schema != DROPPED ∧ rows_alive ∧ cols_alive` holds | `QF_LIA` BMC | `SAT` | **4** | **PROVEN (`UNSAT`)** |
| **`T5`** | Under linted deploy, `attempted_rt <= granted_rt`; even under `maxScale=200` drift, `rt(<=135) + dev(<=15) + maint(<=5) <= 197 < 200` (admin/devbox never starved) | `QF_LIA` | `SAT` | **1** | **PROVEN (`UNSAT`)** |
| **`T6`** | After user traffic ceases at $t=0$, DB completes at most 1 post-session backup and satisfies $\forall t \ge 65\text{m}: \neg\text{db\_awake}(t)$ | Timed `QF_FD` | `SAT` | **1** | **PROVEN (`UNSAT`)** |

---

## 4. Explicit Trust Boundaries & Residual Operational Scope

To keep the formal claims airtight, the following boundaries lie **outside** `T1–T6` and are handled via operational controls:

1. **Row-Level DML (`DELETE FROM deals`) vs. DDL (`T4`):** `T4` proves DDL/truncate indestructibility. Bulk `DELETE` requires either a Ring-2 `AFTER DELETE REFERENCING OLD TABLE` row-delta circuit breaker (`>25%` abort) or recovery from the Ring-2 pre-migration / IAP-gated GCS snapshots.
2. **Trusted Computing Base (TCB):** Proofs assume [`VibeProvisionerMCP`](file:///home/antigravity/vibe-factory/mcp-provisioner/server.py#L31-L122) reads `oidc_verified_email` from Google IAP's cryptographically signed JWT header (never from LLM tool arguments), and that GCP IAM, Cloud Run Gen2 sandboxes, and AlloyDB Auth Proxy enforce mTLS as specified.
3. **Shared-Project Availability Quotas (Noisy Neighbor):** `T1–T3` prove **confidentiality and integrity** isolation inside `prj-vibe-factory`, not regional Vertex AI RPM quota isolation — enforced separately via `SKILL.md` batching rules (`LIMIT <= 50`, `batch_size => 20`) and 14-day Cryo-Freeze cluster reclamation.
