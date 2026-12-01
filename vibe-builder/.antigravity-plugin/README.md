# `vibe-builder` — End-User Vibe-Coding Plugin

Pure declarative skills (`0` lines of Python or Shell) for building and publishing company-login-protected internal web apps onto **Cloud Run (`--iap`) + AlloyDB Express (PostgreSQL 18) + GCS Managed Folders**.

## Install in Antigravity (`agy`)

```bash
# 1. Official Google Cloud CLI, auth & skill-discovery foundation
agy plugin install https://github.com/google/skills/plugins/cloud/google-cloud-developer

# 2. End-user AlloyDB Express + Cloud Run vibe-coding skills
agy plugin install https://github.com/edemir/vibe-with-alloy/vibe-builder
```

*(Combine with your organization's `<org>-vibe-workgroup` config skill authored by your Platform Admin via `vibe-server` so builders never have to specify project IDs, regions, or CLI flags.)*

## Bundled Skills & Rules
- **[`alloydb-ai-data`](./skills/alloydb-ai-data/SKILL.md)** — PG 18 vector/BM25/RUM search, `QueryData` Context Sets, `ai.*` functions, `TimesFM`, `ltree`, and `USING iceberg`.
- **[`vibe-express-shared`](./skills/vibe-express-shared/SKILL.md)** — Scale-to-zero Express PG 18 (`15m` sleep / `35s` wake), 3-sidecar Cloud Run `--iap`, IAP RLS, and GCS pointer patterns.
- **[`vibe-orchestration-routing.md`](./rules/vibe-orchestration-routing.md)** — Safe composition rules alongside `google/skills`.
