# `vibe-builder` — End-User Vibe-Coding Plugin

Pure declarative skills (`0` lines of Python, Shell, or Terraform) for building internal web apps **locally first** (PGlite, local files) and publishing them for the team onto **Cloud Run (`--iap`) + AlloyDB Express (PostgreSQL 18) + GCS Managed Folders** through the organization's `vibe-publisher` service.

## Install in Antigravity (`agy`)

```bash
git clone --depth 1 https://github.com/edemir/vibe-with-alloy.git /tmp/vibe-with-alloy

# 1. Official Google Cloud CLI, auth & skill-discovery foundation
agy plugin install google-cloud-developer

# 2. End-user AlloyDB Express + Cloud Run vibe-coding skills
agy plugin install /tmp/vibe-with-alloy/vibe-builder
```

*(Combine with your organization's `<org>-vibe-workgroup` config skill authored by your Platform Admin via `vibe-server` so builders never have to specify project IDs, regions, or CLI flags.)*

## Bundled Skills & Rules
- **[`alloydb-ai-data`](./skills/alloydb-ai-data/SKILL.md)** — PG 18 vector/BM25/RUM search, `QueryData` Context Sets, `ai.*` functions, `TimesFM`, `ltree`, and `USING iceberg`.
- **[`vibe-publish`](./skills/vibe-publish/SKILL.md)** — Deploy-time only: ports local state (PGlite/SQLite/JSONL/files) to an RLS-protected team database, packages the app, and hands it to the org's `vibe-publisher` service (server-side provisioning, policy gate, Cloud Run + company sign-in). Builders need only permission to call the publisher.
- **[`vibe-orchestration-routing.md`](./rules/vibe-orchestration-routing.md)** — Skill selection and composition with `google/skills`.
