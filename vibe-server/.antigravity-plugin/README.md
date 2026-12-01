# `vibe-server` — Platform-Admin Housing Setup Plugin

Server-side infrastructure and `vibe-admin-bootstrap` skill for Platform Admins setting up a shared **GCP Vibe Housing Project** once and distributing a zero-jargon `<org>-vibe-workgroup` skill to coworkers.

## Install in Antigravity (`agy`)

```bash
# 1. Official Google Cloud CLI, auth & Terraform foundation
agy plugin install https://github.com/google/skills/plugins/cloud/google-cloud-developer

# 2. Platform-Admin Housing Project & workgroup-skill bootstrap plugin
agy plugin install https://github.com/edemir/vibe-with-alloy/vibe-server
```

## What's Included
- **[`skills/vibe-admin-bootstrap`](./skills/vibe-admin-bootstrap/SKILL.md)** — Guides Terraform provisioning, golden PgBouncer sidecar build, and `<org>-vibe-workgroup` skill authoring.
- **[`infra/terraform`](./infra/terraform/main.tf)** — Shared VPC, east-west deny firewall, PSC Service Connection Policy, HNS GCS bucket, scoped IAM tags/roles, and pre-warmed Service Agents.
- **[`infra/sidecars/pgbouncer`](./infra/sidecars/pgbouncer/Dockerfile)** — Non-root (`65534`) PgBouncer 1.23 golden sidecar image with Cloud Run Gen2 `:9091/startup` probe.
- **[`mcp-provisioner`](./mcp-provisioner/server.py) & [`deploy-broker`](./deploy-broker/orchestrate_deploy.py)** — Optional server-side OIDC MCP & 6-stage AST admission gate for locked-down untrusted-builder environments.
