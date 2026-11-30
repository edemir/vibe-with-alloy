# Vibe With Alloy

Reference architecture, composable Antigravity Enterprise skills, brokered shared-project control plane, machine-checked **Z3 SMT formal security proofs**, and **Trigger / Planning / LTL Trajectory evaluations** for deploying internal "vibe-coded" apps onto **Cloud Run (`--iap`) + AlloyDB Express (PostgreSQL 18) + GCS Managed Folders**.

---

## Repository Structure

```text
.
├── mcp-provisioner/                 # Shared-project (`prj-vibe-factory`) brokered control plane
│   ├── policy_engine.py             # Collision-free naming (`vibe--<owner>--<app>`) & dual-key ABAC CEL
│   ├── server.py                    # OIDC-verified `vibe-provisioner` MCP server
│   └── sql/
│       └── platform_bootstrap_v2.sql # Superuser Ring-1 V2 Postgres 18 Blast Shield
├── skills/                          # Two composable, domain-neutral Antigravity skills
│   ├── alloydb-ai-search/           # Capability skill (ScaNN, BM25, RUM, Context Sets, ai.if, TimesFM, Iceberg, GCS state)
│   │   ├── SKILL.md
│   │   └── references/
│   │       ├── sql_recipes.sql
│   │       └── context_set_example.json
│   └── vibe-express-shared/         # Platform skill (Cloud Run 3-sidecar IAP, cold-wake UX, GCS pointers, policy gate)
│       ├── SKILL.md
│       ├── assets/service.tmpl.yaml
│       └── scripts/
│           ├── vibe_workspace_spec.py
│           ├── vibe_lint.py
│           └── vibe_safe_migrate.sh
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
    ├── antigravity_enterprise_vibe_workflow.md
    ├── shared_project_formal_verification.md
    ├── skill_evals_report.md
    └── meta_learnings.md
```

---

## Quick Verification

```bash
# 1. Run policy engine, SQL recipe, and static linter tests
python3 formal-proofs/test_policy_and_linter.py

# 2. Run eval grader calibration tests (25-case dataset + LTL ordering invariants)
python3 evals/test_evals_suite.py

# 3. Run machine-checked Z3 SMT formal security proofs (requires python3-z3 / z3-solver)
python3 formal-proofs/verify_vibe_security.py
```

---

## Key Highlights

- **Shared-Project Isolation Proven in Z3 (`6/6 UNSAT`):** Automatically synthesized **9 concrete V1 vulnerabilities** (CEL prefix collision, confused-deputy `actAs`, 4 Postgres `ON sql_drop` bypasses, connection-storm overflow, and an infinite self-waking `max(backends)` backup loop) and formally proved the V2 architecture eliminates all of them.
- **Composable, Domain-Neutral Skills:** Separates *what the app computes* (`alloydb-ai-search`) from *where/how it ships* (`vibe-express-shared`), enforcing a `<2,000`-row Cardinality Gate, AlloyDB `QueryData` Context Sets, and thin-DB / external-GCS object pointers.
- **Empirical A/B Skill Evals:** `100%` Trigger Exact-Match (`F1 = 1.00`, `0%` hijack rate), `100%` Planning compliance (vs. `30%` unskilled baseline), and `50%` fewer compositional build steps (`30 -> 15`) after bundling `vibe_workspace_spec.py`.
