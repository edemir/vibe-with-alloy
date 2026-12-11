---
name: vibe-publish
description: "Publish a locally built app to the company's shared Google Cloud housing project so teammates can use it behind company sign-in, or inspect logs, share, list, or unpublish a published app. Ports local state (PGlite, SQLite, JSONL/JSON files, ./uploads, localStorage) to a managed PostgreSQL 18 database (AlloyDB Express) plus private mounted file storage, then sends a tarball in one call to the organization's vibe-publisher service, which builds (via buildpacks or Dockerfile), applies auto-RLS and migrations, deploys, and streams build/runtime logs server-side. Use ONLY when the user asks to deploy, publish, host, ship, go live, share with the team or a coworker, check live logs, list, or unpublish their apps. Don't use while building or iterating locally, for setting up the housing project (`housing/bootstrap.sh`), for SQL/AI query design (`alloydb-ai-data`), or for purely static widgets."
---

# Publish a Local App for the Team

The agent drives authentication, packaging, and `curl`; **`vibe-publisher`** in the shell project handles everything heavy and privileged (buildpacks/Docker builds, per-app AlloyDB Express creation, auto-RLS, non-superuser migrations, digest-pinned Cloud Run + IAP deploy, sharing, and log tails). Never run `gcloud alloydb|run|iam|builds` yourself to publish.

**Plain-language UX:** say "publishing", "your team database", "company sign-in". Never mention AlloyDB, IAP, PSC, buildpacks, gcsfuse, service accounts, or Cloud Build unless asked.

**Config:** read `publisher_url`, `allowed_email_domains`, `team_share`, `builders_group`, and `admin_contact` from `<org>-vibe-workgroup` (fallbacks: `$VIBE_PUBLISHER_URL`, or `publisherUrl` in `~/.gemini/antigravity/sidecar_data/vibe-builder/vibe-apps/data/config.json` saved via the Vibe Apps side panel). If missing, stop and tell the user to paste their publisher URL in the [Vibe Apps](sidecar://vibe-builder/vibe-apps/) panel or ask their platform admin to run `housing/bootstrap.sh`.

## Flow (confirm the plan in one short plain-English message before publishing)

1. **Drive sign-in & access check yourself.**
   - Install `gcloud` quietly if missing. Check `gcloud config get-value account`; if empty or not in `allowed_email_domains`, run `gcloud auth login` (add `--no-launch-browser` on remote/SSH machines) so the user's only action is clicking their `@<company>` account once.
   - Mint a fresh token before each call (`T=$(gcloud auth print-identity-token)`) and check `curl -sf -H "Authorization: Bearer $T" "$PUB/v1/whoami"`.
   - On HTTP 403, stop and say: *"You don't have publish access yet — ask `<admin_contact>` to add you to `<builders_group>`."*
2. **Port local state (`references/porting.md`).**
   - Put DDL in `migrations/0001_init.sql`. If the app was already published, check `GET $PUB/v1/apps/<app>` first and add `0002_...sql` — never edit an applied migration.
   - **Auto-RLS convention:** add an `owner_email text` column to every per-user table; `vibe-publisher` automatically sets the current-user default, index, and `FORCE ROW LEVEL SECURITY` owner policy. Tables *without* `owner_email` are shared across all signed-in users of the app (write explicit `CREATE POLICY` only for custom rules like team-read / author-write).
   - No `COMMIT`/`ROLLBACK`, role changes, `DROP TABLE/COLUMN`, `TRUNCATE`, or `BYTEA`/base64 blobs.
3. **Check the 6-item runtime contract (`references/runtime_contract.md`).**
   - Listen on `0.0.0.0:$PORT` (`8080`).
   - Connect via `DATABASE_URL` with pool `min=0, max=10`, `connect_timeout>=35` (in cloud mode `vibe-publisher` sets `PGSSLMODE=require` — or `PGSSLMODE=no-verify` automatically for Node.js `pg` bundles — for direct private PSC TLS; passing `ssl: process.env.VIBE_MODE === "cloud" ? { rejectUnauthorized: false } : undefined` in Node `pg` is also supported). Locally, `mkdir -p ./data && pglite-server --db=./data/pgdata -m 10 --run "<dev>" --include-database-url` lets Node and Python use the exact same driver.
   - `GET /_vibe/alive` returns 200 from memory with zero SQL; no timer/cron SQL pingers.
   - Every DB request runs in a transaction starting with `SELECT set_config('app.iap_user_email', $1, true)` from `X-Goog-Authenticated-User-Email` (`VIBE_LOCAL_USER` locally).
   - Read/write uploaded files in `VIBE_UPLOADS_DIR` (`./data/uploads` locally; private mounted folder `/data/uploads` in cloud — never put SQLite/PGlite on `VIBE_UPLOADS_DIR`).
   - **Dockerfile is optional:** `package.json` (with `"start"`), `requirements.txt`/`pyproject.toml` (with `Procfile`, e.g. `web: uvicorn main:app --host 0.0.0.0 --port $PORT`, or `gunicorn` + `main.py`/`app.py`), or `go.mod` builds automatically via buildpacks. Copy `assets/Dockerfile.node` or `assets/Dockerfile.python` only when custom system packages are needed.
   - **Traceable logs (`stdout`/`stderr` only):** `vibe-publisher`'s `/v1/apps/<app>/logs` and the Vibe Apps Logs drawer read Cloud Run `stdout`/`stderr` (`textPayload`/`jsonPayload`). Emit single-line structured JSON (`{"severity":"ERROR","msg":"...","route":"...","ms":42,"trace_id":"...","pg_code":"..."}`) — read `trace_id` from `X-Cloud-Trace-Context` (split on `/`), flush Python logs (`flush=True` / `logging` to `stdout`), **never silently swallow DB/RLS/AI errors into fallbacks without logging the underlying error code & message**, and never log secrets, `DATABASE_URL`, `Authorization` headers, or JWTs.
4. **Package, dry-run, and publish** (exclude `.git`, `node_modules`, `.venv`, `data/`, `.env*`, local DB files; add `seed/<table>.jsonl` + `-F import=seed` only if the user explicitly opts in to importing local rows):
   ```bash
   COPYFILE_DISABLE=1 tar czf /tmp/app.tgz --exclude-vcs --exclude=node_modules --exclude=.venv --exclude=data --exclude='.env*' .
   T=$(gcloud auth print-identity-token)
   curl -sN -H "Authorization: Bearer $T" -F bundle=@/tmp/app.tgz -F app="Team Tracker" -F dry_run=true "$PUB/v1/publish" \
     | tee /tmp/publish.ndjson | jq --unbuffered -r '.message // .error // .detail.error // .detail // empty'
   ```
   -*(For bundles 30–50 MB, `POST /v1/uploads` → `PUT` to `upload_url` → JSON `POST /v1/publish` with `upload_id`.)*
   - Friendly names (`"Team Tracker"`) are normalized automatically (`team-tracker`).
   - Read `/tmp/publish.ndjson` for structured details (`tables`, `notes`, `url`, `details`) — never dump raw JSON or internal step names to the user. If any table is `shared`, confirm with the user that all app users should see those rows.
   - On `status: "error"` (HTTP 422), read `details` in `/tmp/publish.ndjson` — it includes policy violations, SQL errors, or the **build / startup log tail** — fix the code, repackage, and re-run dry-run.
   - After `dry_run_ok`, tell the user briefly you're starting the publish (~1–2 minutes), mint a fresh `T`, and run the same `POST /v1/publish` without `dry_run=true` (piped through `tee /tmp/publish.ndjson | jq --unbuffered -r '.message // .error // .detail.error // .detail // empty'` so the user sees live plain-English progress of each stage).
5. **Report, share, and debug:**
   - Share the live URL and remind the user to open it in the browser signed into their `@<company>` account (`vibe-publisher` pre-warms company sign-in during the build and waits until activation completes before returning the URL).
   - Share on request (additive): `-F share=team` during publish, or `curl -sf -H "Authorization: Bearer $T" -H "Content-Type: application/json" -d '{"share":"team"}' "$PUB/v1/apps/<app>/share"` (or `"user:bob@<domain>"`).
   - Live logs & DB/schema inspection: `GET $PUB/v1/apps/<app>/logs?since_minutes=15` (owner-only; summarize app errors in plain language, skipping platform startup lines) and `GET $PUB/v1/apps/<app>` (returns DB instance coordinates, applied migrations, and live `public` schema tables/columns/RLS).
   - List / inspect / unpublish: `GET /v1/apps`, `GET /v1/apps/<app>`, `POST /v1/apps/<app>/unpublish` (keeps the database and files intact).

> Composes with **`alloydb-ai-data`** when the app needs semantic/hybrid search, Gemini in SQL, Context Sets, forecasting, or media lineage (Vertex AI works via default runtime credentials with no API key).
