# Housing-Project Platform Deltas

For standard Google Cloud CLI syntax, SDK setup, authentication/ADC, Direct VPC Egress, Cloud Run `--iap`, Auth Proxy, Cloud Build, and GCS commands, defer to [`google/skills`](https://github.com/google/skills) (`gcloud`, `google-cloud-recipe-auth`, `google-cloud-recipe-onboarding`, `alloydb-basics`, `cloud-build-basics`, `cloud-run-basics`, `google-cloud-storage-basics`, `retrieving-developer-knowledge`) — keeping CLI setup and auth mechanics silent behind plain product language for non-technical users.

Apply only these **Housing-Project & AlloyDB Express (`POSTGRES_18`) Preview deltas** on top of standard GCP workflows:

1. **Deterministic Collision-Free Identifiers:**
   Given lowercase signed-in `EMAIL` and `APP_SLUG` (`^[a-z][a-z0-9-]{1,22}[a-z0-9]$`, no `--`):
   - `OWNER_SLUG`: lowercase `[a-z0-9]` of email local-part (prefix `u` if starting with a digit), truncated to 12 chars + first 4 hex chars of `sha256(EMAIL)` (`printf '%s' "$EMAIL" | sha256sum | cut -c1-4`).
   - `RESOURCE_ID`: `vibe--${OWNER_SLUG}--${APP_SLUG}`
   - `RUNTIME_SA_ID`: `vrt-${OWNER_SLUG:0:14}-$(printf '%s' "${OWNER_SLUG}:${APP_SLUG}" | sha256sum | cut -c1-8)` (`RUNTIME_SA_EMAIL="${RUNTIME_SA_ID}@${PROJECT_ID}.iam.gserviceaccount.com"`, `DB_RUNTIME_ROLE="${RUNTIME_SA_ID}@${PROJECT_ID}.iam"`)
   - `VIBE_STATE_FOLDER`: `gs://${STATE_BUCKET}/tenants/${OWNER_SLUG}/${APP_SLUG}/`

2. **AlloyDB Express (`POSTGRES_18`) Preview Deltas (Not in `alloydb-basics`):**
   - **Passwordless IAM-Only Cluster:** `gcloud beta alloydb clusters create` enforces a client-side `--password` check; create Express clusters via `v1beta` REST (`POST .../clusters?clusterId=${RESOURCE_ID}` with `{"databaseVersion": "POSTGRES_18", "expressConfig": {"enabled": true}}` and `X-Goog-User-Project: ${PROJECT_ID}`).
   - **Primary Instance:** Use `ZONAL`, `1` CPU, auto-PSC (`--allowed-psc-projects=${PROJECT_ID}`, `--psc-auto-connections=project=${PROJECT_ID},network=projects/${PROJECT_ID}/global/networks/${VPC_NETWORK}`, `--enable-psc-auto-connection-policy`, `--enable-psc-auto-dns`), and flags `alloydb.iam_authentication=on,google_ml_integration.enable_model_support=on,google_ml_integration.enable_ai_query_engine=on`.
   - **Role Connection Quota:** Express caps `max_connections` at `200` and has no managed PgBouncer; enforce `ALTER ROLE "${DB_RUNTIME_ROLE}" CONNECTION LIMIT 120` in Postgres alongside `min_size=0, max_size=10` in the single-process app pool.

3. **Scoped Tenant Storage & Build Identities:**
   - Grant `roles/storage.objectAdmin` for `${RUNTIME_SA_EMAIL}` (and `sa-vibe-provisioner@${PROJECT_ID}.iam.gserviceaccount.com` when streaming `pg_dump` snapshots) **strictly on the tenant GCS Managed Folder** (`${VIBE_STATE_FOLDER}`), never bucket- or project-wide; register `--type=IAM_BASED` AlloyDB users for `sa-vibe-provisioner@${PROJECT_ID}.iam` (`--superuser=true`), `${DB_RUNTIME_ROLE}`, and `${EMAIL}`.
   - Submit Cloud Builds under `sa-vibe-deployer@${PROJECT_ID}.iam.gserviceaccount.com` (`CLOUD_LOGGING_ONLY`, staging in the isolated `gs://${STATE_BUCKET}/cloudbuild-staging/source` Managed Folder).

4. **Conditional VPC Schema Bootstrap & Migrations:**
   - **Skip DB jobs on UI/code-only iterations** — run migrations only on initial bootstrap or when `migrations/*.sql` changes.
   - Apply `assets/platform_bootstrap_v2.sql` and unapplied `migrations/*.sql` via a short-lived VPC Cloud Run Job running as `sa-vibe-provisioner` (`connect_timeout >= 35`). Set `ALTER ROLE "${DB_RUNTIME_ROLE}" CONNECTION LIMIT 120` and execute app DDL under `SET LOCAL ROLE "vibe_builder_${OWNER_SLUG}"` (omit `NOSUPERUSER` in `CREATE ROLE` on AlloyDB; grant `google_ml_integration` inside an exception handler if needed, and avoid `GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public` which fails on `alloydbadmin` advisor functions).

5. **2-Container Cloud Run Gen2 Probes & Dual IAP/Invoker Sharing:**
   - Customize `service.yaml` from `assets/service.tmpl.yaml` freely for app env vars and CPU/RAM while keeping `alloydb-proxy`'s `--http-address=0.0.0.0 --http-port=9090` `/startup` probe (Cloud Run Gen2 probes container `eth0`, not `127.0.0.1`).
   - Pass the `SKILL.md` Section 3.2 self-audit checklist, deploy `@sha256`-pinned `service.yaml`, and grant **both** Cloud Run `roles/run.invoker` and IAP `roles/iap.httpsResourceAccessor` (`--resource-type=cloud-run`) to `user:${EMAIL}` (plus `team_share_principal` when sharing with coworkers).
