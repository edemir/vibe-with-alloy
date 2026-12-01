# Vibe With Alloy — Antigravity Plugin

Installs the formally verified **Shared-Project AlloyDB Express + Cloud Run** skills, brokered `vibe-provisioner` MCP configuration, and companion `google/skills` routing rules.

## Install Alongside Official `google/skills` Plugins

```bash
# 1. Official execution & Context Engineering plugins from google/skills
agy plugin install https://github.com/google/skills/plugins/cloud/data-cloud/alloydb
agy plugin install https://github.com/google/skills/plugins/cloud/data-cloud/db-context-enrichment
agy plugin install https://github.com/google/skills/plugins/cloud/google-cloud-developer

# 2. Enterprise Shared-Project Guardrail & Vibe-Coding Layer
agy plugin install https://github.com/edemir/vibe-with-alloy
```

## Included Components

- **Skills:** [`alloydb-ai-data`](../skills/alloydb-ai-data/SKILL.md) · [`vibe-express-shared`](../skills/vibe-express-shared/SKILL.md)
- **Routing Rules:** [`vibe-orchestration-routing.md`](../rules/vibe-orchestration-routing.md)
- **Brokered MCP Config:** [`mcp_config.json`](../mcp_config.json) · [`com.google.antigravity/mcp_config.json`](../com.google.antigravity/mcp_config.json)
- **Deploy Broker & IaC:** [`deploy-broker/`](../deploy-broker/) · [`infra/terraform/`](../infra/terraform/)
