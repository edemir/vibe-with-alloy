# Vibe With Alloy

Installable Antigravity Enterprise plugin, composable domain-neutral skills, brokered shared-project control plane, **6-stage Deploy Broker**, one-time host **Terraform**, machine-checked **Z3 SMT formal security proofs**, and **Trigger / Planning / LTL Trajectory evaluations** for deploying internal "vibe-coded" apps onto **Cloud Run (`--iap`) + AlloyDB Express (PostgreSQL 18) + GCS Managed Folders**.

---

## Install With Official [`google/skills`](https://github.com/google/skills)

```bash
# Official Google Cloud CLI, auth/ADC, onboarding & skill discovery plugin (`gcloud`, `google-cloud-recipe-auth`, `finding-google-skills`)
npx skills add https://github.com/google/skills --skill gcloud --skill google-cloud-recipe-auth --skill alloydb-basics --skill cloud-run-basics --skill cloud-build-basics --skill google-cloud-storage-basics

# Enterprise Shared-Project Guardrail & Vibe-Coding Layer (`alloydb-ai-data`, `vibe-express-shared`)
npx skills add https://github.com/edemir/vibe-with-alloy
```

---

## One-Time Platform Admin Bootstrap & Zero-Jargon Workgroup Skill

Platform Admins provision one shared **GCP Housing Project** with Terraform, export `vibe-housing.json`, and generate a self-contained `<org>-vibe-workgroup` skill for employees — so non-technical vibe-coders can open an empty Antigravity chat, describe an internal tool in plain English, sign in with their company Google account, and get a live `--iap` URL without ever touching `gcloud`, project IDs, or database configs:

```bash
# 1. Provision the shared Housing Project (`us-west1` recommended for AlloyDB Express)
terraform -chdir=infra/terraform init
terraform -chdir=infra/terraform apply -var="project_id=acme-vibe-factory" -var="region=us-west1"
terraform -chdir=infra/terraform output -raw housing_config_json > vibe-housing.json

# 2. Generate a turnkey, org-specific workgroup skill (`acme-vibe-workgroup`) for employees
python3 scripts/generate_workgroup_skill.py \
  --housing-config vibe-housing.json \
  --workgroup-slug acme \
  --company-domain acme.example.com \
  --out-dir "$HOME/acme-vibe-workgroup"
```

---

## Repository Structure

```text
.
├── plugin.json                      # Antigravity plugin manifest (agent-plugins.org v1.0.0 schema)
├── mcp_config.json                  # Brokered `vibe-provisioner` MCP server config
├── com.google.antigravity/          # Antigravity client MCP auth config (`google_credentials`)
├── rules/
│   └── vibe-orchestration-routing.md # Safe composition rules with `google/skills` plugins
├── infra/terraform/                 # One-time host setup for `prj-vibe-factory`
│   ├── main.tf                      # Shared VPC, East-West deny firewall, HNS GCS, pre-warmed AI IAM, Broker SAs
│   ├── variables.tf
│   └── outputs.tf
├── mcp-provisioner/                 # Shared-project brokered control plane
│   ├── policy_engine.py             # Collision-free naming (`vibe--<owner>--<app>`) & dual-key ABAC CEL
│   ├── server.py                    # OIDC-verified MCP (`vibe_create_workspace`, `vibe_deploy_revision`, break-glass)
│   └── sql/
│       └── platform_bootstrap_v2.sql # Superuser Ring-1 V2 Postgres 18 Blast Shield
├── deploy-broker/                   # Governed 6-stage rollout pipeline (`sa-vibe-deployer` ONLY)
│   ├── orchestrate_deploy.py        # Admission (T1/T2/T7) -> lint/secret scan -> migrate -> Context Set -> `@sha256` rollout
│   ├── cloudbuild.vibe.yaml         # Cloud Build pipeline running under `sa-vibe-deployer`
│   ├── vibe_safe_migrate.sh         # Pre-DDL `zstd` `pg_dump` snapshot helper
│   └── test_orchestrate_deploy.py
├── scripts/
│   └── generate_workgroup_skill.py  # Generates org-specific `<slug>-vibe-workgroup` zero-jargon skills from `vibe-housing.json`
├── skills/                          # Two composable, domain-neutral Agent Skills
│   ├── alloydb-ai-data/             # Capability skill (ScaNN, BM25, RUM, Context Sets, ai.if, TimesFM, Iceberg, GCS state)
│   │   ├── SKILL.md
│   │   └── references/
│   │       ├── sql_recipes.sql
│   │       └── context_set_example.json
│   └── vibe-express-shared/         # Platform skill (Cloud Run 3-sidecar IAP, cold-wake UX, GCS pointers, live GCP playbook)
│       ├── SKILL.md
│       ├── references/gcp_playbook.md
│       ├── assets/
│       │   ├── platform_bootstrap_v2.sql
│       │   └── service.tmpl.yaml
│       └── scripts/
│           ├── vibe_workspace_spec.py
│           └── vibe_lint.py
├── formal-proofs/                   # Machine-checked Z3 SMT verification & policy unit tests
│   ├── verify_vibe_security.py      # 6 Theorems (T1-T6): Non-Vacuity SAT -> V1 Exploits SAT -> V2 UNSAT
│   └── test_policy_and_linter.py
├── evals/                           # 25-case Trigger, Planning, and LTL Trajectory evaluation suite
│   ├── benchmark_cases.json         # 4 quadrants: Capability, Platform, Compositional, Hard Negative
│   ├── graders.py
│   ├── run_evals.py
│   ├── test_evals_suite.py
│   └── results/                     # Saved live A/B subagent scorecard JSONs
└── docs/                            # Deep-dive design, proof, eval, and meta-learning writeups
```

---

## Quick Verification

```bash
# 1. Run policy engine, SQL recipe, and static linter tests
python3 formal-proofs/test_policy_and_linter.py

# 2. Run Deploy Broker cross-tenant admission, secret-scan, and rollout tests
python3 deploy-broker/test_orchestrate_deploy.py

# 3. Run eval grader calibration tests (25-case dataset + LTL ordering invariants)
python3 evals/test_evals_suite.py

# 4. Run machine-checked Z3 SMT formal security proofs (requires python3-z3 / z3-solver)
python3 formal-proofs/verify_vibe_security.py
```

---

## Key Highlights

- **Shared-Project Isolation Proven in Z3 (`6/6 UNSAT`):** Synthesized **9 concrete V1 vulnerabilities** (CEL prefix collision, confused-deputy `actAs`, 4 Postgres `ON sql_drop` bypasses, connection-storm overflow, and an infinite self-waking `max(backends)` backup loop) and formally proved V2 eliminates all of them.
- **Safe Composition With `google/skills`:** Reuses `alloydb-plugin` and `db-context-enrichment` in the builder Devbox (zero admin IAM) while delegating privileged Cloud Build / `gcloud run services replace` rollouts strictly to `sa-vibe-deployer` via `deploy-broker/cloudbuild.vibe.yaml`.
- **Empirical A/B Skill Evals:** `100%` Trigger Exact-Match (`F1 = 1.00`, `0%` hijack rate), `100%` Planning compliance (vs. `30%` unskilled baseline), and `50%` fewer compositional build steps (`30 -> 15`).
