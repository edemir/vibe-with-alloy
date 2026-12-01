# Vibe With Alloy

Enterprise guardrails, machine-checked **Z3 SMT formal security proofs**, **Trigger / Planning / LTL Trajectory evaluations**, and two cleanly separated **Antigravity (`agy`) plugins** for running company-login-protected "vibe-coded" apps on **Cloud Run (`--iap`) + AlloyDB Express (PostgreSQL 18) + GCS Managed Folders**:

1. **[`vibe-builder/`](./vibe-builder/README.md) — End-User Skills Plugin** (`0` lines of Python or Shell): pure declarative skills (`alloydb-ai-data`, `vibe-express-shared`) for non-technical builders and developers creating internal apps.
2. **[`vibe-server/`](./vibe-server/README.md) — Platform-Admin & Server Setup Plugin**: one-time GCP Housing Project Terraform, golden PgBouncer sidecar, optional zero-trust OIDC/Deploy brokers, and `vibe-admin-bootstrap` skill for authoring tailored `<org>-vibe-workgroup` skills.

---

## Install With Antigravity (`agy`)

### 1. For End Users / App Builders (`vibe-builder`)

```bash
# Official Google Cloud CLI, auth & skill-discovery foundation
agy plugin install https://github.com/google/skills/plugins/cloud/google-cloud-developer

# End-user AlloyDB Express + Cloud Run vibe-coding skills
agy plugin install https://github.com/edemir/vibe-with-alloy/vibe-builder
```

*(Install alongside your organization's `<org>-vibe-workgroup` skill distributed by your Platform Admin so you can describe apps in plain English with zero project IDs or CLI flags.)*

### 2. For Platform Admins / Server Setup (`vibe-server`)

```bash
# Official Google Cloud CLI, auth & Terraform foundation
agy plugin install https://github.com/google/skills/plugins/cloud/google-cloud-developer

# Platform-Admin Housing Project Terraform & workgroup-skill bootstrap plugin
agy plugin install https://github.com/edemir/vibe-with-alloy/vibe-server
```

Then ask your agent:
```text
Bootstrap our shared Vibe Housing Project in `acme-vibe-factory` (`us-west1`), publish the golden PgBouncer sidecar, and create our `acme-vibe-workgroup` skill for `@acme.example.com`.
```

---

## Repository Structure

```text
.
├── .agents/plugins/marketplace.json # Multi-plugin registry (`vibe-builder` & `vibe-server`)
├── .claude-plugin/marketplace.json  # Multi-client plugin marketplace manifest
├── vibe-builder/                    # END-USER PLUGIN (0 lines of Python or Shell)
│   ├── plugin.json                  # agent-plugins.org v1.0.0 manifest
│   ├── .antigravity-plugin/
│   ├── com.google.antigravity/      # Optional brokered MCP auth config
│   ├── rules/
│   │   └── vibe-orchestration-routing.md
│   └── skills/
│       ├── alloydb-ai-data/         # PG 18 AI/search/Context-Set/TimesFM/Iceberg/GCS-state deltas
│       └── vibe-express-shared/     # Cloud Run 3-sidecar IAP, cold-wake UX, & Express PG 18 deltas
├── vibe-server/                     # SERVER-SIDE SETUP & PLATFORM-ADMIN PLUGIN
│   ├── plugin.json                  # agent-plugins.org v1.0.0 manifest
│   ├── .antigravity-plugin/
│   ├── skills/
│   │   └── vibe-admin-bootstrap/    # Guides Housing Terraform + `<org>-vibe-workgroup` authoring
│   ├── infra/
│   │   ├── terraform/               # Shared VPC, east-west deny, PSC, HNS GCS, scoped IAM
│   │   └── sidecars/pgbouncer/      # Non-root (`65534`) PgBouncer 1.23 golden sidecar image
│   ├── mcp-provisioner/             # Optional server-side OIDC control plane
│   └── deploy-broker/               # Optional server-side 6-stage AST admission & deploy broker
├── formal-proofs/                   # Machine-checked Z3 SMT verification (Theorems T1-T7) & policy tests
├── evals/                           # 25-case Trigger, Planning, and LTL Trajectory evaluation suite
└── docs/                            # Deep-dive design, proof, eval, and meta-learning writeups
```

---

## Quick Verification

```bash
# 1. Run policy engine, dual-plugin manifest, and static linter tests
python3 formal-proofs/test_policy_and_linter.py

# 2. Run Deploy Broker cross-tenant admission, secret-scan, and rollout tests
python3 vibe-server/deploy-broker/test_orchestrate_deploy.py

# 3. Run eval grader calibration tests (25-case dataset + LTL ordering invariants)
python3 evals/test_evals_suite.py

# 4. Run machine-checked Z3 SMT formal security proofs (Theorems T1-T7)
python3 formal-proofs/verify_vibe_security.py
```
