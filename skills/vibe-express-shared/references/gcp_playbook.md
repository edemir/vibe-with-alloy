# Housing-Project Platform Deltas

For standard Google Cloud CLI syntax, SDK setup, authentication/ADC, and service operations, defer to the official [`google/skills`](https://github.com/google/skills) skills when available (`gcloud`, `google-cloud-recipe-auth`, `google-cloud-recipe-onboarding`, `alloydb-basics`, `cloud-build-basics`, `cloud-run-basics`, `google-cloud-storage-basics`) — keeping CLI setup and auth mechanics silent behind plain product language for non-technical users.

Apply only the **Housing-Project-specific deltas** below on top of standard GCP workflows:

1. **Canonical Tenant Identifiers (`vibe_workspace_spec.py`):**
   Derive `PROJECT_ID`, `REGION`, `STATE_BUCKET`, `VPC_NETWORK`, `VPC_SUBNET`, `RESOURCE_ID`, `OWNER_SLUG`, `RUNTIME_SA_EMAIL`, `DB_RUNTIME_ROLE`, `VIBE_STATE_FOLDER`, and `TEAM_SHARE_PRINCIPAL` (plus a starter `service.yaml`) via `<path/to/vibe-express-shared>/scripts/vibe_workspace_spec.py`.

2. **AlloyDB Express (`POSTGRES_18`) Preview Deltas:**
   - **IAM-Only Cluster Creation:** `gcloud beta alloydb clusters create` currently enforces a client-side `--password` check; create passwordless IAM-only Express clusters via `v1beta` REST (`POST .../clusters?clusterId=${RESOURCE_ID}` with `{"databaseVersion": "POSTGRES_18", "expressConfig": {"enabled": true}}` and `X-Goog-User-Project: ${PROJECT_ID}`).
   - **Primary Instance Connectivity:** Use `ZONAL`, `1` CPU, auto-PSC (`--allowed-psc-projects`, `--psc-auto-connections`, `--enable-psc-auto-connection-policy`, `--enable-psc-auto-dns`), and flags `alloydb.iam_authentication=on`, `google_ml_integration.enable_model_support=on`, `google_ml_integration.enable_ai_query_engine=on`.
   - **IAM DB Users:** Provision `--type=IAM_BASED` users for `sa-vibe-provisioner@${PROJECT_ID}.iam` (`--superuser=true`), `${DB_RUNTIME_ROLE}`, and the builder's email.

3. **Scoped Storage & Build Identities:**
   - Bind `roles/storage.objectAdmin` for `${RUNTIME_SA_EMAIL}` **strictly on the tenant GCS Managed Folder** (`${VIBE_STATE_FOLDER}`), never project- or bucket-wide.
   - Submit Cloud Builds under `sa-vibe-deployer@${PROJECT_ID}.iam.gserviceaccount.com` with `CLOUD_LOGGING_ONLY` and source staging under `gs://${STATE_BUCKET}/cloudbuild-staging/source`.

4. **Conditional VPC Schema Bootstrap & Migrations:**
   - **Skip DB jobs on UI/code-only iterations** — run migrations only on initial bootstrap or when `migrations/*.sql` changes.
   - Because Express sits on private PSC (`${VPC_NETWORK}` / `${VPC_SUBNET}`), apply `assets/platform_bootstrap_v2.sql` and unapplied `migrations/*.sql` from a short-lived VPC Cloud Run Job running as `sa-vibe-provisioner` (`connect_timeout >= 35` for cold wakes). Execute app DDL under `SET LOCAL ROLE "vibe_builder_${OWNER_SLUG}"` (omit `NOSUPERUSER` in `CREATE ROLE` on AlloyDB; grant the `google_ml_integration` role if needed, and avoid `GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public` which fails on `alloydbadmin` advisor functions).

5. **3-Sidecar Cloud Run (`--iap`) & Sharing:**
   - Customize `service.yaml` from `assets/service.tmpl.yaml` freely for app env vars and CPU/RAM while preserving `?connect_timeout=35` (omit Prisma's `&pgbouncer=true` on `libpq` drivers), container `eth0` HTTP `/startup` probes (`:9090` on `alloydb-proxy`, `:9091` on `${REGION}-docker.pkg.dev/${PROJECT_ID}/golden-sidecars/pgbouncer:1.23`), `minScale: "0"`, and `maxScale * DEFAULT_POOL_SIZE <= 135`.
   - Verify `<path/to/vibe-express-shared>/scripts/vibe_lint.py --service-yaml service.yaml --src-dir .` exits `0`, deploy the `@sha256`-pinned service, and grant **both** Cloud Run `roles/run.invoker` and IAP `roles/iap.httpsResourceAccessor` (`--resource-type=cloud-run`) to `user:<creator>` (plus `${TEAM_SHARE_PRINCIPAL}` when sharing with coworkers).
