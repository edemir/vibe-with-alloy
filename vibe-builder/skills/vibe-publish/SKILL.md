---
name: vibe-publish
description: "Publish a locally built app to the company's shared Google Cloud housing project so teammates can use it behind company sign-in. Packages the app, ports local state (PGlite, SQLite, JSONL/JSON files, ./uploads, localStorage) to a managed PostgreSQL 18 database (AlloyDB Express) plus private file storage, then hands the bundle to the organization's vibe-publisher service, which provisions, checks, builds, and deploys everything server-side. Use ONLY when the user asks to deploy, publish, host, ship, go live, share with the team or a coworker, list or unpublish their published apps. Don't use while building, prototyping, or iterating locally (keep local state; follow the workgroup skill's local defaults), for setting up the housing project (admins run `housing/bootstrap.sh`), for SQL/search/AI query design (`alloydb-ai-data`), or for apps with no saved data that can stay static."
---

# Publish a Local App for the Team

The builder only packages and uploads. **`vibe-publisher`** (a private Cloud Run service in the housing project) owns everything privileged: database creation, per-app identities, schema migrations, the policy gate, image builds, Cloud Run + IAP deployment, and sharing. The builder needs nothing beyond permission to call it. Never run `gcloud alloydb|run|iam|builds` yourself to publish.

**Product-language UX:** say "publishing", "your team database", "company sign-in". Don't mention AlloyDB, IAP, PSC, service accounts, or Cloud Build unless asked. If the user isn't signed in, give them only `gcloud auth login` with their work account.

**Config:** read `publisher_url`, `allowed_email_domains`, and `team_share` from the `<org>-vibe-workgroup` skill (fallback: `$VIBE_PUBLISHER_URL`). If there's no publisher URL, stop and say that a platform admin has to run `housing/bootstrap.sh` first.

## Flow (do these in order; confirm the plan with the user in one short message first)

1. **Detect local state.** Look for PGlite (`@electric-sql/pglite`, `./data/pgdata`), SQLite (`*.db`, `*.sqlite`, `better-sqlite3`, `sqlite3`), JSON/JSONL files, `./uploads`/`./data/uploads`, and browser `localStorage`/`IndexedDB`. Pure static apps with no saved data skip steps 2–3 and seed.
2. **Port the schema** into `migrations/NNNN_description.sql` (e.g. `0001_init.sql`) by following `references/porting.md`. Every user-owned table gets `owner_email` + `ENABLE`/`FORCE ROW LEVEL SECURITY`. Migrations are immutable once published: change the schema by adding `0002_...`, never by editing `0001`. No `COMMIT`/`ROLLBACK`, role changes, `DROP TABLE/COLUMN`, or `TRUNCATE` (the gate rejects them).
3. **Keep one codebase, two modes.** Hide storage behind three thin seams, `db`, `currentUser()`, and `saveFile/getFile`, switched by `VIBE_MODE=local|cloud` (locally: PGlite, `VIBE_LOCAL_USER` or `me@localhost`, `./data/uploads`). Cloud mode must follow `references/runtime_contract.md`: the `/_vibe/alive` probe touches no SQL, pool min 0 / max 10, transaction-local identity from verified IAP headers, files in `$VIBE_STATE_FOLDER`, and no DDL at startup. Local mode keeps working unchanged.
4. **Package** a `.tgz` whose root contains a `Dockerfile` that listens on `:8080` (start from `assets/Dockerfile.node` or `assets/Dockerfile.python`), the source, `migrations/`, and optionally `seed/<table>.jsonl`. Exclude `.git`, `node_modules`, `.env*`, local databases, and `data/`. Size limits: 50 MB compressed and 250 MB unpacked.
   - **Data import is opt-in.** The default is a schema-only publish. Write `seed/` and publish with `"import": "seed"` only if the user explicitly wants their local rows to come along (warn first if they contain personal data). Each table imports once, and rows import *as the user*: RLS applies, so leave `owner_email` out and let the column default fill it.
5. **Upload, dry-run, publish** (where `TOKEN=$(gcloud auth print-identity-token)`; all calls send `Authorization: Bearer $TOKEN`):
   ```bash
   curl -sf -X POST "$PUB/v1/uploads" -H "Authorization: Bearer $TOKEN"      # → upload_id, upload_url, required_headers
   curl -sf -X PUT --upload-file bundle.tgz -H "Content-Type: application/gzip" \
        -H "x-goog-content-length-range: 0,52428800" "$UPLOAD_URL"           # send exactly required_headers
   curl -sN -X POST "$PUB/v1/publish" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
        -d '{"app":"team-tracker","upload_id":"<id>","dry_run":true}'         # NDJSON stream
   ```
   - `app` must match `^[a-z][a-z0-9-]{1,22}[a-z0-9]$` with no `--`.
   - The last NDJSON line is always one of `dry_run_ok`, `done` (includes `url`), or `error` (`step`, `http_status`, `error`, `details`).
   - Fix every `error` (a 422 means a policy or SQL problem in *your* bundle), re-package, and re-upload.
   - After `dry_run_ok`, repeat the call without `dry_run`, using the same `upload_id`.
   - The first publish creates the team database in seconds. Later publishes reuse it and apply only new migrations.
6. **Report and manage:**
   - Give the user the URL. Only they can open it at first.
   - Share: add `"share": "team"` or `"user:bob@<allowed domain>"` to the publish call, or `POST /v1/apps/<app>/share {"share": ...}`.
   - List: `GET /v1/apps` (flags apps not republished in 90 days as `stale`).
   - Unpublish: `POST /v1/apps/<app>/unpublish` removes the app but **keeps the database and files**, so republishing restores it.

> Composes with **`alloydb-ai-data`** when the app needs search, AI functions, Context Sets, or media pointers. Authenticate with `google-cloud-recipe-auth` when installed.
