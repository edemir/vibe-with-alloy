# Vibe With Alloy

A pure declarative **Agent Skills** plugin (`0` lines of Python or Shell, `0` custom MCP servers), a small server-side **`vibe-publisher`** service, shared-project **Terraform** with a one-command bootstrap script, machine-checked **Z3 SMT formal security proofs**, and **Trigger / Planning / Trajectory evaluations** for building internal apps **locally first** (PGlite) and publishing them for the team on **Cloud Run (`--iap`) + AlloyDB Express (PostgreSQL 18) + GCS Managed Folders**:

1. **[`vibe-builder/`](./vibe-builder/README.md) — End-User Skills Plugin**: `alloydb-ai-data` + `vibe-publish` (deploy-time only) for builders who build locally and publish when they want to share.
2. **[`housing/`](./housing/bootstrap.sh) — Platform-admin setup (no skill needed)**: Terraform for the shared housing project plus `bootstrap.sh`, which applies it, builds and deploys `vibe-publisher`, and writes a tiny `<org>-vibe-workgroup` skill for builders.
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

### 2. For Platform Admins (housing project)

Plain Terraform and a script; no plugin or agent required.

```bash
git clone --depth 1 https://github.com/edemir/vibe-with-alloy.git && cd vibe-with-alloy
cp housing/terraform/terraform.tfvars.example housing/terraform/terraform.tfvars   # fill in
gcloud auth login && gcloud auth application-default login
housing/bootstrap.sh            # --plan to preview, --yes to skip prompts, re-run to upgrade
```

The script runs two Terraform applies around a digest-pinned `vibe-publisher` image build, smoke-tests the publisher, and writes `./<org_slug>-vibe-workgroup/SKILL.md` (about 20 lines: local-first defaults plus the publisher URL). Distribute that folder to builders with `vibe-builder`.

---

## Repository Structure

```text
.
├── .agents/plugins/marketplace.json # Plugin registry (`vibe-builder`)
├── .claude-plugin/marketplace.json  # Multi-client plugin marketplace manifest
├── vibe-builder/                    # END-USER PLUGIN (0 scripts, 0 MCP servers)
│   ├── plugin.json                  # agent-plugins.org v1.0.0 manifest
│   ├── .antigravity-plugin/
│   ├── rules/
│   │   └── vibe-orchestration-routing.md
│   └── skills/
│       ├── alloydb-ai-data/         # PG 18 AI/search/Context-Set/TimesFM/Iceberg/GCS-state deltas
│       └── vibe-publish/            # Deploy-time only: port local state, package, call vibe-publisher
├── housing/                         # PLATFORM ADMIN (not a plugin)
│   ├── bootstrap.sh                 # apply → build publisher → apply → smoke test → write workgroup skill
│   └── terraform/                   # Shared VPC, east-west deny, PSC, HNS GCS, scoped IAM, vibe-publisher,
│                                    #   workgroup_skill.md.tftpl
├── publisher/                       # vibe-publisher service (FastAPI): pipeline, policy gate, GCP adapter, tests
├── formal-proofs/                   # Z3 SMT formal security proofs & static policy tests
└── evals/                           # Trigger, Planning, and LTL Trajectory evaluation suite
```

---

## Quick Verification

```bash
# 1. Validate Housing Project Terraform HCL
terraform -chdir=housing/terraform init -backend=false && terraform -chdir=housing/terraform validate
shellcheck housing/bootstrap.sh

# 2. Run publisher unit tests, then policy model, plugin/housing layout, workgroup template, and static linter tests
pip install -r publisher/requirements-dev.txt
python3 -m unittest discover -s publisher/tests -t publisher/tests
python3 formal-proofs/test_policy_and_linter.py

# 3. Run Trigger, Planning, and LTL Trajectory eval suite
python3 evals/test_evals_suite.py

# 4. Run machine-checked Z3 SMT formal security proofs
python3 formal-proofs/verify_vibe_security.py
```
