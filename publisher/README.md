# `vibe-publisher`: the Housing Project's Only Privileged Component

A small FastAPI service, deployed by [`housing/terraform`](../housing/terraform/main.tf) (via [`housing/bootstrap.sh`](../housing/bootstrap.sh)) as a **private** Cloud Run service. Builders' agents (the [`vibe-publish`](../vibe-builder/skills/vibe-publish/SKILL.md) skill) upload a source bundle and call it. Everything privileged happens here, in code that is unit-tested and coupled to the Z3 proofs. That covers AlloyDB Express provisioning, per-app identities, schema migrations, the policy gate, image builds, Cloud Run + IAP deployment, and sharing.

It replaces the old builder-side `gcp_playbook.md`. That playbook asked every builder's agent to run `gcloud alloydb|iam|run|builds` itself, which needed broad builder IAM and couldn't be enforced.

## API

Every call carries `Authorization: Bearer $(gcloud auth print-identity-token)`. Cloud Run validates it (`run.invoker` is granted only to `builder_principals`). The service then takes the caller from the validated token, checks it against `ALLOWED_EMAIL_DOMAINS`, and rejects request bodies with unknown fields.

| Method & path | Body | Result |
|---|---|---|
| `GET /healthz` | – | `{"ok": true, "version": …}` |
| `GET /v1/whoami` | – | `{email, owner_slug, allowed_domains, team_share_enabled}` (used by the agent to verify sign-in and group access). |
| `POST /v1/publish` | `multipart/form-data` (`bundle` ≤ 30 MB, `app`, `import`?, `share`?, `dry_run`?) **or** JSON `{"app", "upload_id", …}` | `application/x-ndjson` progress stream ending in `dry_run_ok` (with `tables` privacy map + `notes`), `done` (`url`), or `error` (`step`, `http_status`, `error`, `details` incl. Cloud Build / container log tails). Friendly app names (`"Team Tracker"`) normalize automatically. |
| `POST /v1/uploads` | – | `{upload_id, upload_url, method: "PUT", required_headers, expires_in: 900}` for 30–50 MB bundles (`cloudbuild-staging/<owner_id>/<upload_id>.tgz`). |
| `GET /v1/apps` | – | The caller's apps: `{app, resource, url, published, stale}` (stale = not republished in 90 days; never auto-deleted). |
| `GET /v1/apps/{app}` | – | `{app, url, published, migrations: [{filename, sha256}]}` (owner-only). |
| `GET /v1/apps/{app}/logs` | `?since_minutes=15&limit=200` | Owner-only Cloud Run log tail pinned to this service's canonical `resource_id`. |
| `POST /v1/apps/{app}/share` | `{"share": "team"\|"user:<email>"}` | Grants IAP access (`roles/iap.httpsResourceAccessor` only). |
| `POST /v1/apps/{app}/unpublish` | – | Deletes the Cloud Run service. **The database and state folder are kept.** |

Error codes: 400 bad request or bundle, 401/403 identity, 403 not your app, 404 unknown app, 422 policy-gate or SQL failure in the owner's bundle (the message is the owner's own SQL error), 500 platform error (safe to retry).

### Bundle layout

```text
Dockerfile                 # optional! Without it, Google Cloud buildpacks build Node/Python/Go apps
migrations/NNNN_name.sql   # applied in order, once each; immutable after apply (sha256-checked)
seed/<table>.jsonl         # optional; imported only with "import": "seed", once per table
...app source...
```

## Pipeline (`vibe_publisher/pipeline.py`)

| # | Step | Mutates? | Notes |
|---|---|---|---|
| 1 | `check_upload` | no | server-minted path for *this* caller; sha256 recorded |
| 2 | `extract_bundle` | no | safe extraction (no absolute/`..`/links/devices; size and member caps) |
| 3 | `lint_bundle` | no | **policy gate** (`lint.py`, strict mode); `dry_run` stops here |
| 4 | `claim_ownership` | first | 128-bit `vibe_owner_id` label on cluster/service; orphan, create-race, and re-read checks |
| 5 | `ensure_runtime_identity` | yes | per-app `vrt-*` SA; only the 4 runtime roles (`alloydb.client`, `alloydb.databaseUser`, `aiplatform.user`, `serviceusage.serviceUsageConsumer`) |
| 6 | `ensure_state_folder` | yes | managed folder `tenants/<owner>/<app>/`, `objectUser` for the runtime SA only |
| 7 | `apply_platform_sql` | yes | Ring-1/2 shields + role wiring (idempotent, every publish) |
| 8 | `apply_migrations` | yes | over the **runtime IAM login** (non-superuser) with `SET LOCAL ROLE vibe_app_owner`, followed atomically by `owner_policies.sql` (auto-RLS on `owner_email` tables); membership revoked in `finally` |
| 9 | `import_seed` | yes | runtime login **without** owner membership: RLS + triggers apply; rows attributed to the caller |
| 10 | `build_image` | yes | Cloud Build as `sa-vibe-builder` (Dockerfile or digest-pinned Google Cloud buildpacks); source fetched via a sha256-pinned signed URL; failure returns build log tail |
| 11 | `render_manifest` | no | server-rendered from `assets/service.tmpl.yaml`, then linted again |
| 12 | `deploy` | yes | ownership re-checked; digest-pinned app + proxy images; `only-dir` GCS mount at `/data/uploads`; `run.invoker` = IAP agent only; failure returns container log tail |
| 13 | `grant_access` | yes | owner (+ optional share) get IAP accessor |

## Trust model (what each boundary rests on)

| Boundary | Mechanism | Proof |
|---|---|---|
| Who is calling | Cloud Run IAM + `X-Serverless-Authorization`-first header precedence + domain allow-list | Z3 T11 |
| Whose app | `vibe_owner_id` label (128-bit), never the 16-bit name slug (real collisions exist) | T12 |
| Which bytes | server-minted staging path, safe extraction, sha256-pinned build input | T13, T14 |
| What can escalate | publisher's project-IAM grants conditioned to `hasOnly` the 4 runtime roles; humans get no `actAs`; default compute SA de-privileged | T15 |
| When it mutates | lint + ownership before the first mutation, including dry-run | T16 |
| Tenant SQL | never on the superuser connection | T17 |
| Who can open the app | IAP accessor only, never `run.invoker` (avoids forged IAP headers on `*.run.app`) | T18 |
| Who can read logs & mounted files | `assert_owner` pre-check + canonical quote-free log filter; gcsfuse `only-dir=tenants/<owner>/<app>` | T19 |

The lint is a **quality gate**, not a sandbox. Isolation rests on IAM, identity, upload, and database boundaries.

## Development

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r publisher/requirements-dev.txt
python -m unittest discover -s publisher/tests -t publisher/tests     # fakes: publisher/tests/fakes.py
python formal-proofs/verify_vibe_security.py                         # imports the real modules + FakeCloud
```

`vibe_publisher/cloud.py` defines the `Cloud` protocol. `gcp.py` implements it with Google REST APIs (AlloyDB v1beta Express, IAM, CRM, GCS managed folders, Cloud Build, Cloud Run v1/v2, IAP) and the AlloyDB Python connector.

## Live E2E checklist (verified on `demir-vibe-housing`, `us-west1`)

Verified end-to-end against real GCP with a zero-Dockerfile Node.js app:

- [x] AlloyDB Express cluster create (`expressConfig.enabled`, PSC, `initialUser`) finishes in seconds and the primary instance becomes `READY`.
- [x] The connector (`ip_type="PSC"`, IAM auth) and `alloydb-auth-proxy --psc` reach the instance from Direct VPC egress via the private `<region>.alloydb-psc.goog.` Cloud DNS zone.
- [x] The IAM DB users are created (`alloydbiamuser` + `alloydbsuperuser` for publisher, `alloydbiamuser` for runtime). Impersonated non-superuser tenant login applies migrations + auto-RLS + seed import.
- [x] Conditional `projectIamAdmin` lets the publisher grant exactly the 4 runtime roles.
- [x] Managed-folder IAM, direct multipart staging, V4 signed GET, and Cloud Run `gcsfuse` `only-dir=tenants/<owner>/<app>` mount at `/data/uploads` work without bucket-wide list rights (70 ms mount).
- [x] `buildpacks` build (without a `Dockerfile`) succeeds via `gcr.io/k8s-skaffold/pack` + `gcr.io/buildpacks/builder`, and build failures return HTTP `422` with the Cloud Build log tail in `details`.
- [x] Cloud Build as `sa-vibe-builder` fetches the signed URL, passes `sha256sum -c`, pushes, and returns a digest.
- [x] Cloud Run create & Knative `PUT` update with IAP enabled; `run.invoker` is the IAP service agent only; direct `curl` with forged IAP headers returns `401` (`x-goog-iap-generated-response: true`).
- [x] `GET /v1/apps`, `GET /v1/apps/{app}`, `GET /v1/apps/{app}/logs` (audit-noise filtered), and `POST /v1/apps/{app}/share` all succeed.
- [ ] Interactive browser sign-in click + `unpublish` -> `republish` restore (ready to verify in browser at the deployed URL).
