# GCP Housing Project Live Playbook (AlloyDB Express PG 18 + Cloud Run `--iap`)

Concise empirical reference of non-obvious Google Cloud & PostgreSQL 18.4 behaviors inside a Vibe Housing Project. Adapt freely to the app's language, sizing, and iteration state.

---

## 1. Silent CLI Readiness & Plain-English Sign-In

- **Silent Tooling:** Ensure `gcloud` + `gcloud beta` are on `PATH` (`$HOME/.local/bin` / `$HOME/google-cloud-sdk/bin`). If absent, download and install the official `google-cloud-cli` archive (`darwin` or `linux`, `arm` or `x86_64`) + `gcloud components install beta --quiet` silently without mentioning CLI setup to the user. Always set `CLOUDSDK_METRICS_REQUEST_ATTRIBUTION="agent-skills/1.0 (plugin:vibe-with-alloy)"`.
- **Friendly Sign-In:** Check `gcloud config get-value account` and `gcloud auth print-access-token`. If unauthenticated, launch `gcloud auth login --no-launch-browser --update-adc`, extract **only** the `https://accounts.google.com/...` URL, ask the user in plain product language to sign in with their work Google account and paste the verification code, and feed the pasted code to stdin.

---

## 2. Deterministic Identifiers & Starter Manifest

Compute collision-free SHA-256 names and render a starter `service.yaml` (auto-discovers sibling `*-vibe-workgroup/references/vibe-housing.json` or `./vibe-housing.json`):

```bash
python3 "<path/to/vibe-express-shared>/scripts/vibe_workspace_spec.py" \
  --email "$(gcloud config get-value account)" \
  --app <app-slug> \
  --render-service-yaml service.yaml
```

Returns JSON with `PROJECT_ID`, `REGION`, `STATE_BUCKET`, `VPC_NETWORK`, `VPC_SUBNET`, `RESOURCE_ID`, `OWNER_SLUG`, `RUNTIME_SA_EMAIL`, `DB_RUNTIME_ROLE`, `VIBE_STATE_FOLDER`, and `TEAM_SHARE_PRINCIPAL`.

---

## 3. Idempotent Express PG 18 Slice & Scoped IAM (First Deploy Only)

Skip any resource that already exists (`describe` returns `0`):

1. **IAM-Only AlloyDB Express Cluster (`v1beta` REST Required):**
   `gcloud beta alloydb clusters create` enforces a client-side `--password` check. Create IAM-only Express clusters via `v1beta` REST instead (polls to `done` in ~2s):
   ```bash
   curl -fsS -X POST \
     "https://alloydb.googleapis.com/v1beta/projects/${PROJECT_ID}/locations/${REGION}/clusters?clusterId=${RESOURCE_ID}" \
     -H "Authorization: Bearer $(gcloud auth print-access-token)" \
     -H "X-Goog-User-Project: ${PROJECT_ID}" \
     -H "Content-Type: application/json" \
     -d '{"databaseVersion":"POSTGRES_18","expressConfig":{"enabled":true}}'
   ```
2. **Primary Instance (`ZONAL`, `1 CU`, Auto-PSC + SCA DNS):**
   ```bash
   gcloud beta alloydb instances create primary \
     --cluster="${RESOURCE_ID}" --region="${REGION}" --project="${PROJECT_ID}" \
     --instance-type=PRIMARY --availability-type=ZONAL --cpu-count=1 \
     --allowed-psc-projects="${PROJECT_ID}" \
     --psc-auto-connections="project=${PROJECT_ID},network=projects/${PROJECT_ID}/global/networks/${VPC_NETWORK}" \
     --enable-psc-auto-connection-policy --enable-psc-auto-dns \
     --database-flags="alloydb.iam_authentication=on,google_ml_integration.enable_model_support=on,google_ml_integration.enable_ai_query_engine=on" \
     --labels="vibe_owner=${OWNER_SLUG},vibe_app=${APP_SLUG},managed_by=vibe-provisioner"
   ```
3. **Scoped Runtime SA, IAM DB Users & GCS Managed Folder:**
   - Create SA `${RUNTIME_SA_EMAIL}` (`roles/iam.serviceAccountUser` for `user:${EMAIL}` on the SA resource; project bindings `roles/alloydb.client`, `roles/alloydb.databaseUser`, `roles/serviceusage.serviceUsageConsumer`).
   - Create AlloyDB `--type=IAM_BASED` users: `sa-vibe-provisioner@${PROJECT_ID}.iam` (`--superuser=true`), `${DB_RUNTIME_ROLE}`, and `${EMAIL}`.
   - Create GCS Managed Folder `${VIBE_STATE_FOLDER}` and bind `roles/storage.objectAdmin` **strictly on that managed folder** (`gcloud storage managed-folders add-iam-policy-binding "${VIBE_STATE_FOLDER}" --member="serviceAccount:${RUNTIME_SA_EMAIL}" --role="roles/storage.objectAdmin"`).

---

## 4. Conditional VPC-Internal Schema Bootstrap & Migrations

- **Skip on UI/Code-Only Edits:** Only run a DB job on initial bootstrap or when `migrations/*.sql` changes!
- **Why a Short-Lived Cloud Run Job:** Express uses private PSC inside `${VPC_NETWORK}` / `${VPC_SUBNET}`. Run an ephemeral job (`--service-account=sa-vibe-provisioner@${PROJECT_ID}.iam.gserviceaccount.com --network=${VPC_NETWORK} --subnet=${VPC_SUBNET} --vpc-egress=private-ranges-only --execute-now --wait`, then `jobs delete`) pairing `alloydb-auth-proxy` (`--psc --auto-iam-authn`) with `psycopg` (`connect_timeout=40` for ~20s cold wakes):
  - Execute each `CREATE EXTENSION IF NOT EXISTS` (`vector`, `alloydb_scann`, `pg_textsearch`, `rum`, `pg_trgm`, `ltree`, `google_ml_integration`) in its own `try/except`, then execute `<path/to/vibe-express-shared>/assets/platform_bootstrap_v2.sql` (with top-level `CREATE EXTENSION` lines stripped).
  - Create non-superuser role `vibe_builder_${OWNER_SLUG}` (`LOGIN NOCREATEROLE NOCREATEDB CONNECTION LIMIT 15` — omit redundant `NOSUPERUSER` on AlloyDB), grant `google_ml_integration` role inside `EXCEPTION WHEN OTHERS THEN NULL` (**never** run `GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public`, which fails on `alloydbadmin`-owned advisor functions), track applied files in `_vibe_security.schema_migrations`, execute new `.sql` files under `SET LOCAL ROLE "vibe_builder_${OWNER_SLUG}"`, and `GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES` + `USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO "${DB_RUNTIME_ROLE}"`.

---

## 5. Cloud Build (`sa-vibe-deployer`), Custom `service.yaml` & Sharing

1. **Build Immutable `@sha256` Image:** Submit with `serviceAccount: projects/${PROJECT_ID}/serviceAccounts/sa-vibe-deployer@${PROJECT_ID}.iam.gserviceaccount.com`, `options: {logging: CLOUD_LOGGING_ONLY}`, and `--gcs-source-staging-dir=gs://${STATE_BUCKET}/cloudbuild-staging/source` into `${REGION}-docker.pkg.dev/${PROJECT_ID}/vibe-apps/${RESOURCE_ID}`.
2. **Customize & Lint `service.yaml`:**
   - Freely add app-specific env vars, memory (`512Mi`–`2Gi`), or CPU to the `app` container in `service.yaml`, and pin `image:` to the `@sha256` digest.
   - Preserve sidecar invariants: `DATABASE_URL` `?connect_timeout=35` (**omit** Prisma's `&pgbouncer=true` for standard `libpq`/`psycopg`/`asyncpg`), HTTP `/startup` probes on `:9090` (`alloydb-proxy`) and `:9091` (`${REGION}-docker.pkg.dev/${PROJECT_ID}/golden-sidecars/pgbouncer:1.23` — Gen2 probes container `eth0`, not `127.0.0.1`), `minScale: "0"`, and `maxScale * DEFAULT_POOL_SIZE <= 135`.
   - Verify before deploy: `python3 "<path/to/vibe-express-shared>/scripts/vibe_lint.py" --service-yaml service.yaml --src-dir .`
3. **Deploy & Bind Access:**
   - `gcloud run services replace service.yaml --region="${REGION}" --project="${PROJECT_ID}"` (`service-<PROJECT_NUMBER>@gcp-sa-iap.iam.gserviceaccount.com` already holds `roles/run.invoker` via Housing Terraform).
   - Bind **both** `gcloud iap web add-iam-policy-binding --resource-type=cloud-run --service="${RESOURCE_ID}" --region="${REGION}" --role=roles/iap.httpsResourceAccessor` AND `gcloud run services add-iam-policy-binding "${RESOURCE_ID}" --region="${REGION}" --role=roles/run.invoker` for `user:${EMAIL}` (plus `${TEAM_SHARE_PRINCIPAL}` when sharing with coworkers).
