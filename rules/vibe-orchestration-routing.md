# Vibe Orchestration & Companion Skill Routing Rules

This routing map governs how `vibe-with-alloy` composes with official plugins from `google/skills` while preserving the formally proven shared-project isolation invariants (`T1–T6`).

## 1. Skill Selection Matrix

- **Data, AI, Search, Context Sets & Multimodal SQL (`alloydb-ai-data`):**
  Trigger whenever the app needs semantic/hybrid search, `QueryData` Context Sets, LLM filtering/ranking/grounded aggregations (`ai.if`, `ai.rank`, `ai.generate`), `TimesFM` forecasting, PG 18 graphs, Iceberg joins, or external GCS object state (`gcs_uri` + `ltree` + `SKIP LOCKED`).
- **Shared-Project App Provisioning & Cloud Run Shipping (`vibe-express-shared`):**
  Trigger whenever building, hosting, or sharing a stateful internal web app on Cloud Run + AlloyDB Express (`prj-vibe-factory`).

## 2. Safe Composition With `google/skills` Companion Plugins

| Companion Plugin / Skill (`google/skills`) | Allowed Plane | Mandatory Guardrail |
| :--- | :--- | :--- |
| `plugins/cloud/data-cloud/alloydb` (`alloydb-plugin` MCP Toolbox) | **Devbox Inner Loop** | Connect **only** via local `alloydb-auth-proxy --psc --auto-iam-authn` using the non-superuser `vibe_builder_<owner>` role (`CONNECTION LIMIT 15`). Never grant builders `roles/alloydb.admin`. |
| `plugins/cloud/data-cloud/db-context-enrichment` | **Devbox Inner Loop** | Use to generate, evaluate, and hill-climb `context_set.json` (`templates`, `facets`, `value_searches`) against the provisioned Express DB. Always execute resulting SQL inside IAP RLS transactions. |
| `skills/cloud/cloud-run-basics` & `skills/cloud/google-cicd-deploy` | **Deploy Broker (`sa-vibe-deployer`) ONLY** in shared projects; **Direct Devbox** ONLY in single-owner personal sandboxes | **NEVER grant project-wide `roles/run.admin`, `roles/storage.admin`, or `roles/iam.serviceAccountUser` to builders in `prj-vibe-factory`** (breaks Z3 Theorem `T2` cross-tenant isolation!). All shared-project rollouts MUST pass through `deploy-broker/orchestrate_deploy.py` (`--mode=broker`). |
| `skills/cloud/google-cloud-storage-basics` | **Deploy Broker & Day-2 Ops** | Enforces uniform bucket-level access, `public_access_prevention = enforced`, and Coldline lifecycle policies for `cryo/`. |
