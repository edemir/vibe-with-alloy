# Vibe With Alloy

Pure declarative **Agent Skills** (`0` lines of Python or Shell inside either plugin, `0` custom container images, `0` custom MCP servers), shared-project **Terraform**, machine-checked **Z3 SMT formal security proofs**, and **25-case Trigger / Planning / Trajectory evaluations** for running company-login-protected internal apps on **Cloud Run (`--iap`) + AlloyDB Express (PostgreSQL 18) + GCS Managed Folders**:

1. **[`vibe-builder/`](./vibe-builder/README.md) — End-User Skills Plugin**: `alloydb-ai-data` + `vibe-express-shared` for builders creating and publishing internal web apps.
2. **[`vibe-server/`](./vibe-server/README.md) — Platform-Admin Setup Plugin**: one-time GCP Housing Project `infra/terraform/` + `vibe-admin-bootstrap` skill for authoring tailored `<org>-vibe-workgroup` skills.

---

## Install With Antigravity (`agy`)

### 1. For End Users / App Builders (`vibe-builder`)

```bash
git clone --depth 1 https://github.com/edemir/vibe-with-alloy.git /tmp/vibe-with-alloy
agy plugin install google-cloud-developer
agy plugin install /tmp/vibe-with-alloy/vibe-builder
```

*(Install alongside your organization's `<org>-vibe-workgroup` skill distributed by your Platform Admin so you can describe apps in plain English with zero project IDs or CLI flags.)*

### 2. For Platform Admins / Server Setup (`vibe-server`)

```bash
git clone --depth 1 https://github.com/edemir/vibe-with-alloy.git /tmp/vibe-with-alloy
agy plugin install google-cloud-developer
agy plugin install /tmp/vibe-with-alloy/vibe-server
```

Then ask your agent:
```text
Bootstrap our shared Vibe Housing Project in `acme-vibe-factory` (`us-west1`) and create our `acme-vibe-workgroup` skill for `@acme.example.com`.
```

---

## Repository Structure

```text
.
├── .agents/plugins/marketplace.json # Multi-plugin registry (`vibe-builder` & `vibe-server`)
├── .claude-plugin/marketplace.json  # Multi-client plugin marketplace manifest
├── vibe-builder/                    # END-USER PLUGIN (0 scripts, 0 MCP servers)
│   ├── plugin.json                  # agent-plugins.org v1.0.0 manifest
│   ├── .antigravity-plugin/
│   ├── rules/
│   │   └── vibe-orchestration-routing.md
│   └── skills/
│       ├── alloydb-ai-data/         # PG 18 AI/search/Context-Set/TimesFM/Iceberg/GCS-state deltas
│       └── vibe-express-shared/     # 2-container Cloud Run IAP, cold-wake UX, & Express PG 18 deltas
├── vibe-server/                     # PLATFORM-ADMIN PLUGIN (0 scripts, 0 custom images)
│   ├── plugin.json                  # agent-plugins.org v1.0.0 manifest
│   ├── .antigravity-plugin/
│   ├── skills/
│   │   └── vibe-admin-bootstrap/    # Guides Housing Terraform + `<org>-vibe-workgroup` authoring
│   └── infra/terraform/             # Shared VPC, east-west deny, PSC, HNS GCS, scoped IAM
├── formal-proofs/                   # Z3 SMT formal security proofs & static policy tests
└── evals/                           # 25-case Trigger, Planning, and LTL Trajectory evaluation suite
```

---

## Quick Verification

```bash
# 1. Validate Housing Project Terraform HCL
terraform -chdir=vibe-server/infra/terraform init -backend=false && terraform -chdir=vibe-server/infra/terraform validate

# 2. Run policy model, dual-plugin manifest, and static linter tests
python3 formal-proofs/test_policy_and_linter.py

# 3. Run 25-case Trigger, Planning, and LTL Trajectory eval suite
python3 evals/test_evals_suite.py

# 4. Run machine-checked Z3 SMT formal security proofs
python3 formal-proofs/verify_vibe_security.py
```
