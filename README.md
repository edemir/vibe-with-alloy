# Vibe With Alloy

Pure declarative **Agent Skills** (`0` lines of Python or Shell inside either plugin, `0` custom MCP servers), a small server-side **`vibe-publisher`** service, shared-project **Terraform**, machine-checked **Z3 SMT formal security proofs**, and **Trigger / Planning / Trajectory evaluations** for building internal apps **locally first** (PGlite) and publishing them for the team on **Cloud Run (`--iap`) + AlloyDB Express (PostgreSQL 18) + GCS Managed Folders**:

1. **[`vibe-builder/`](./vibe-builder/README.md) — End-User Skills Plugin**: `alloydb-ai-data` + `vibe-publish` (deploy-time only) for builders who build locally and publish when they want to share.
2. **[`vibe-server/`](./vibe-server/README.md) — Platform-Admin Setup Plugin**: one-time GCP Housing Project `infra/terraform/` + `vibe-admin-bootstrap` skill for deploying `vibe-publisher` and authoring tailored `<org>-vibe-workgroup` skills.
3. **[`publisher/`](./publisher/README.md) — `vibe-publisher` service**: the only privileged component. It runs in the housing project; builders need just `run.invoker` on it. It provisions a per-app AlloyDB Express cluster, identities, and storage, enforces the policy gate, applies migrations as a non-superuser, builds digest-pinned images, and deploys behind IAP.

```mermaid
flowchart LR
  B["Builder agent (vibe-publish)"] -- "ID token, run.invoker only" --> P["vibe-publisher (Cloud Run, private)"]
  B -- "PUT bundle.tgz (signed URL)" --> S["State bucket: cloudbuild-staging/owner/"]
  P -- "lint, then claim, provision, migrate" --> D["AlloyDB Express per app"]
  P -- "sha256-pinned build" --> CB["Cloud Build (sa-vibe-builder)"]
  P -- "digest-only deploy + IAP" --> R["App on Cloud Run (per-app runtime SA)"]
  U["Teammates"] -- "company sign-in (IAP)" --> R
```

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
│       └── vibe-publish/            # Deploy-time only: port local state, package, call vibe-publisher
├── vibe-server/                     # PLATFORM-ADMIN PLUGIN (0 scripts)
│   ├── plugin.json                  # agent-plugins.org v1.0.0 manifest
│   ├── .antigravity-plugin/
│   ├── skills/
│   │   └── vibe-admin-bootstrap/    # Guides Housing Terraform + `<org>-vibe-workgroup` authoring
│   └── infra/terraform/             # Shared VPC, east-west deny, PSC, HNS GCS, scoped IAM, vibe-publisher
├── publisher/                       # vibe-publisher service (FastAPI): pipeline, policy gate, GCP adapter, tests
├── formal-proofs/                   # Z3 SMT formal security proofs & static policy tests
└── evals/                           # Trigger, Planning, and LTL Trajectory evaluation suite
```

---

## Quick Verification

```bash
# 1. Validate Housing Project Terraform HCL
terraform -chdir=vibe-server/infra/terraform init -backend=false && terraform -chdir=vibe-server/infra/terraform validate

# 2. Run publisher unit tests, then policy model, dual-plugin manifest, and static linter tests
pip install -r publisher/requirements-dev.txt
python3 -m unittest discover -s publisher/tests -t publisher/tests
python3 formal-proofs/test_policy_and_linter.py

# 3. Run Trigger, Planning, and LTL Trajectory eval suite
python3 evals/test_evals_suite.py

# 4. Run machine-checked Z3 SMT formal security proofs
python3 formal-proofs/verify_vibe_security.py
```
