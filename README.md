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

Platform Admins simply ask their agent (with **`vibe-admin-bootstrap`** + `google-cicd-terraform` installed) to bootstrap a shared **GCP Housing Project** and author a tailored `<org>-vibe-workgroup` skill for employees — so non-technical builders can describe an internal tool in plain English, sign in with their company Google account, and get a live `--iap` URL without ever touching `gcloud`, project IDs, or database configs:

```text
Bootstrap our shared Vibe Housing Project in `acme-vibe-factory` (`us-west1`), publish the golden PgBouncer sidecar, and create our `acme-vibe-workgroup` skill for `@acme.example.com`.
```

---

## Repository Structure

```text
.
├── plugin.json                      # Plugin manifest (agent-plugins.org v1.0.0 schema)
├── mcp_config.json                  # Optional brokered `vibe-provisioner` MCP server config
├── rules/
│   └── vibe-orchestration-routing.md # Safe composition rules with `google/skills`
├── infra/
│   ├── terraform/                   # One-time host setup for a shared GCP Housing Project
│   └── sidecars/pgbouncer/          # Non-root (`65534`) PgBouncer 1.23 golden sidecar image
├── skills/                          # Pure declarative Agent Skills (0 lines of Python or Shell)
│   ├── alloydb-ai-data/             # PG 18 AI/search/Context-Set/TimesFM/Iceberg/GCS-state deltas
│   │   ├── SKILL.md
│   │   └── references/
│   │       ├── sql_recipes.sql
│   │       └── context_set_example.json
│   ├── vibe-express-shared/         # Cloud Run 3-sidecar IAP, cold-wake UX, & Express PG 18 deltas
│   │   ├── SKILL.md
│   │   ├── references/gcp_playbook.md
│   │   └── assets/
│   │       ├── platform_bootstrap_v2.sql
│   │       └── service.tmpl.yaml
│   └── vibe-admin-bootstrap/        # Platform-Admin Housing Project & `<org>-vibe-workgroup` authoring skill
│       ├── SKILL.md
│       └── references/workgroup_skill_template.md
├── mcp-provisioner/                 # Server-side zero-trust OIDC control plane (optional untrusted-builder mode)
├── deploy-broker/                   # Server-side 6-stage CI/Broker admission gate (`vibe_lint.py`, `orchestrate_deploy.py`)
├── formal-proofs/                   # Machine-checked Z3 SMT verification (Theorems T1-T7) & policy tests
│   ├── verify_vibe_security.py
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
