# `vibe-server` — Platform-Admin Housing Setup Plugin

Server-side Housing Project Terraform and `vibe-admin-bootstrap` skill (`0` lines of Python or Shell, `0` custom container images, `0` MCP servers) for Platform Admins setting up a shared **GCP Vibe Housing Project** once and distributing a zero-jargon `<org>-vibe-workgroup` skill to coworkers.

## Install in Antigravity (`agy`)

```bash
git clone --depth 1 https://github.com/edemir/vibe-with-alloy.git /tmp/vibe-with-alloy

# 1. Official Google Cloud CLI, auth & Terraform foundation
agy plugin install google-cloud-developer

# 2. Platform-Admin Housing Project & workgroup-skill bootstrap plugin
agy plugin install /tmp/vibe-with-alloy/vibe-server
```

## What's Included
- **[`skills/vibe-admin-bootstrap`](./skills/vibe-admin-bootstrap/SKILL.md)** — Guides Terraform provisioning and tailored `<org>-vibe-workgroup` skill authoring.
- **[`infra/terraform`](./infra/terraform/main.tf)** — Shared VPC, east-west deny firewall, PSC Service Connection Policy, HNS GCS bucket, scoped IAM tags/roles, and pre-warmed Service Agents.
