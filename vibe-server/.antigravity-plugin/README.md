# `vibe-server` — Platform-Admin Housing Setup Plugin

Server-side Housing Project Terraform and `vibe-admin-bootstrap` skill (`0` lines of Python or Shell inside the plugin, `0` MCP servers) for Platform Admins setting up a shared **GCP Vibe Housing Project** once, deploying its **`vibe-publisher`** service (source in the repo-root [`publisher/`](../publisher/README.md)), and distributing a zero-jargon `<org>-vibe-workgroup` skill to coworkers.

## Install in Antigravity (`agy`)

```bash
git clone --depth 1 https://github.com/edemir/vibe-with-alloy.git /tmp/vibe-with-alloy

# 1. Official Google Cloud CLI, auth & Terraform foundation
agy plugin install google-cloud-developer

# 2. Platform-Admin Housing Project & workgroup-skill bootstrap plugin
agy plugin install /tmp/vibe-with-alloy/vibe-server
```

## What's Included
- **[`skills/vibe-admin-bootstrap`](./skills/vibe-admin-bootstrap/SKILL.md)** — Two-phase Terraform apply (infrastructure, then the digest-pinned publisher), builder access, and tailored local-first `<org>-vibe-workgroup` skill authoring.
- **[`infra/terraform`](./infra/terraform/main.tf)** — Shared VPC, east-west deny firewall, PSC Service Connection Policy, HNS GCS bucket, `sa-vibe-publisher` (conditional grants only), `sa-vibe-builder` (no storage), de-privileged default compute SA, the private `vibe-publisher` Cloud Run service, and `run.invoker` for `builder_principals`.
