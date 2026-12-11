# Cloud-Mode Runtime Contract (6 Rules)

`vibe-publisher` builds the container (with Google Cloud buildpacks when there is no `Dockerfile`), applies auto-RLS, mounts private file storage, and deploys the Cloud Run service. Your app only honours these six rules; starred (★) items are enforced by the server-side policy gate.

## Environment variables provided in cloud mode

| Env var | Cloud value | Local default |
|---|---|---|
| `PORT` | `8080` (listen on `0.0.0.0:$PORT`) | `3000` / `8080` |
| `VIBE_MODE` | `cloud` | unset or `local` |
| `DATABASE_URL` | `postgresql://<runtime-role>:<secret>@<psc-dns>:5432/postgres?connect_timeout=35` (injected from per-app Secret Manager; direct private PSC TLS, no sidecar proxy) | `pglite-server --include-database-url` (or in-process PGlite) |
| `PGSSLMODE` | `require` (`psycopg`, `asyncpg`, `pgx`, `postgres.js`, `psql`), or `no-verify` automatically when `package.json` depends on `pg` (`node-postgres`) | unset |
| `VIBE_DB_POOL_MIN` / `VIBE_DB_POOL_MAX` | `0` / `10` | `0` / `5` |
| `VIBE_UPLOADS_DIR` | `/data/uploads` (this app's private storage folder, mounted automatically) | `./data/uploads` |
| `VIBE_STATE_FOLDER` | `gs://<bucket>/tenants/<owner>/<app>/` (for optional direct GCS SDK streaming or AlloyDB media URIs) | unset |
| `VIBE_PROJECT_ID` | housing project id (Vertex AI / Gemini works via default credentials, no API key) | unset |

## The 6 rules

1. ★ **Shallow health probe (`GET /_vibe/alive`).** Return 200 from memory with zero SQL, and never run `setInterval` / cron "keep-alive" queries. Idle databases auto-pause to \$0; SQL probes keep them awake forever.
2. **One `DATABASE_URL` pool (`min=0, max=10`, `connect_timeout>=35s`, TLS in cloud) + cold-wake UX.** Install `@electric-sql/pglite` and `@electric-sql/pglite-socket` as `devDependencies` and run local dev with `mkdir -p ./data && npx pglite-server --db=./data/pgdata -m 10 --run "<dev cmd>" --include-database-url` so Node (`pg`) and Python (`psycopg` / `asyncpg`) use the exact same driver locally and in cloud mode (`-m 10` avoids PGlite's default single-connection cap). Cloud mode connects directly over private PSC TLS (`vibe-publisher` sets `PGSSLMODE=require` for Python/Go/`postgres.js`, and automatically sets `PGSSLMODE=no-verify` when `package.json` depends on `pg` so `node-postgres` encrypts without rejecting AlloyDB's private cluster CA; passing `ssl: process.env.VIBE_MODE === "cloud" ? { rejectUnauthorized: false } : undefined` explicitly in Node `pg` is also supported). Serve the HTML shell immediately, coalesce concurrent wake calls (`wakeUpSingleflight`), and show a brief "waking up…" state if the first API call waits a few seconds for the database to resume.
3. ★ **Verified company identity + transaction-local RLS context.** In cloud mode read `X-Goog-Authenticated-User-Email` (strip `accounts.google.com:` and reject with HTTP 401 if empty; Cloud Run `--iap` already validates the user before forwarding, and you can optionally verify `X-Goog-IAP-JWT-Assertion`). Never trust `X-User-Email`, `X-Forwarded-User`, query params, or bodies. Wrap every DB request in a transaction whose first statement is `SELECT set_config('app.iap_user_email', $1, true)` (`true` = transaction-local; `false` leaks identity across pooled connections). Note: locally PGlite runs as superuser without auto-RLS, so add `WHERE owner_email = current_setting('app.iap_user_email', true)` if you test multi-user isolation locally.
4. ★ **Schema in `migrations/NNNN_*.sql`, zero DDL at runtime.** The runtime role has `SELECT/INSERT/UPDATE/DELETE` only (`statement_timeout=30s`, `idle_in_transaction_session_timeout=15s`). Apply each new `migrations/*.sql` once on startup **only** when `VIBE_MODE !== 'cloud'` (track applied files locally because `--db=./data/pgdata` persists across restarts); never run `CREATE TABLE`, `prisma migrate deploy`, `drizzle-kit push`, or `create_all()` in cloud mode. Never `DROP TABLE/COLUMN` or `TRUNCATE` (move retired tables to `_vibe_recycle_bin`, rename retired columns to `_deprecated_<name>`).
5. ★ **Files in `VIBE_UPLOADS_DIR` (or `$VIBE_STATE_FOLDER`), never in the DB.** Read and write user files with normal filesystem calls under `process.env.VIBE_UPLOADS_DIR ?? "./data/uploads"`, and track ownership in a table row so RLS gates every download route. ★ Never mount `VIBE_UPLOADS_DIR` as a static web directory (`express.static` / `StaticFiles` bypasses per-user RLS!), never store `BYTEA` or base64 data URIs in PostgreSQL, never expose `allUsers` / `make_public()`, and **never open SQLite or PGlite on `VIBE_UPLOADS_DIR`** (Cloud Storage FUSE has no POSIX file locks).
6. **Buildpack-ready entrypoint (no `Dockerfile` required).**
   - **Node.js:** `package.json` at bundle root with `"scripts": {"start": "node server.js"}` (if TypeScript/Vite, include a `"build"` script).
   - **Python:** `requirements.txt` or `pyproject.toml` plus `Procfile` (`web: uvicorn main:app --host 0.0.0.0 --port $PORT`) or `main.py`/`app.py`. Use version ranges (e.g. `psycopg[binary]>=3.2,<4`) rather than tight `==` pins on C-extension wheels, and avoid pinning `.python-version` below `3.13` (buildpacks ships Python 3.13+).
   - Add a `Dockerfile` (from `assets/Dockerfile.node` or `assets/Dockerfile.python`) only if you need extra OS packages.

## Minimal single-driver setup

```ts
// db.ts — identical driver locally (via pglite-server) and in cloud mode (direct PSC TLS)
import pg from "pg";
export const pool = new pg.Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.VIBE_MODE === "cloud" ? { rejectUnauthorized: false } : undefined,
  min: Number(process.env.VIBE_DB_POOL_MIN ?? 0),
  max: Number(process.env.VIBE_DB_POOL_MAX ?? 10),
  connectionTimeoutMillis: 35_000,
});

const WAKE_ERRS = new Set(["57P03", "ECONNREFUSED", "ECONNRESET", "ETIMEDOUT"]);
async function connectWithWakeRetry(): Promise<pg.PoolClient> {
  for (let i = 0; ; i++) {
    try { return await pool.connect(); } catch (e: any) {
      if (i >= 3 || !WAKE_ERRS.has(e?.code)) throw e;
      await new Promise((r) => setTimeout(r, 2000 * (i + 1)));
    }
  }
}

export async function withUser<T>(email: string, fn: (c: pg.PoolClient) => Promise<T>): Promise<T> {
  const client = await connectWithWakeRetry();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('app.iap_user_email', $1, true)", [email]);
    const out = await fn(client);
    await client.query("COMMIT");
    return out;
  } catch (e) {
    await client.query("ROLLBACK");
    throw e;
  } finally {
    client.release();
  }
}

export function currentUser(req: { headers: Record<string, string | undefined> }): string {
  if (process.env.VIBE_MODE !== "cloud") return process.env.VIBE_LOCAL_USER ?? "me@localhost";
  const email = (req.headers["x-goog-authenticated-user-email"] ?? "").replace(/^accounts\.google\.com:/, "").trim();
  if (!email) throw Object.assign(new Error("unauthenticated"), { status: 401 });
  return email;
}

// Run once at startup: applies each new migrations/*.sql once locally, no-op in cloud.
import fs from "node:fs";
export async function initLocalDb() {
  if (process.env.VIBE_MODE === "cloud" || !fs.existsSync("migrations")) return;
  await pool.query("CREATE TABLE IF NOT EXISTS _vibe_local_migrations (filename text primary key)");
  const done = new Set((await pool.query("SELECT filename FROM _vibe_local_migrations")).rows.map((r) => r.filename));
  for (const f of fs.readdirSync("migrations").filter((n) => n.endsWith(".sql")).sort()) {
    if (done.has(f)) continue;
    await pool.query(fs.readFileSync(`migrations/${f}`, "utf8"));
    await pool.query("INSERT INTO _vibe_local_migrations (filename) VALUES ($1)", [f]);
  }
}

export const uploadsDir = process.env.VIBE_UPLOADS_DIR ?? "./data/uploads";
```

> **Note on mounted storage:** `VIBE_UPLOADS_DIR` uses a Cloud Run GCS volume scoped with `only-dir=tenants/<owner>/<app>`. For large media pipelines or AlloyDB multimodal `gcs_uri` columns (`alloydb-ai-data`), stream directly to `${VIBE_STATE_FOLDER}assets/<uuid>/<name>` via the GCS SDK and record `gcs_uri text`.

## Observability & trace logging (so `vibe-publisher` sees your traces)

`vibe-publisher` tails your app's Cloud Run container `stdout` and `stderr` via `GET /v1/apps/<app>/logs` and the Vibe Apps **Logs** drawer (up to 1,000 characters per log line). Follow these habits so runtime, DB, and AI issues are immediately visible:

1. **Write single-line structured JSON to `stdout`/`stderr` (never local log files).** Cloud Run automatically parses a top-level `"severity"` (`INFO`, `WARNING`, `ERROR`) and `"logging.googleapis.com/trace"` into Cloud Logging severity and trace correlation. In Python, log to `sys.stdout` with `flush=True` (or `logging.basicConfig(stream=sys.stdout, level=logging.INFO)`).
2. **Propagate request trace IDs.** Read the `X-Cloud-Trace-Context` header (`<trace_id>/<span_id>;o=...`), extract `<trace_id>`, and include it alongside `route`, `status`, and `ms` on slow requests (`> 500ms`) and every warning/error.
3. **Never silently swallow DB, RLS, or AI/embedding errors.** If you fall back from semantic search to keyword search or retry a cold-wake connection, always log a `WARNING` or `ERROR` containing `pg_code` (`err.code` / `err.sqlstate`), `pg_detail`, and `err.message` (e.g., `expected 768 dimensions, not 3072` or `42501` RLS denial).
4. **Keep logs secret-free.** Never log `DATABASE_URL`, `Authorization`, cookies, IAP JWTs, or full binary/PII payloads.

```ts
// log.ts — structured single-line JSON picked up by Cloud Run + vibe-publisher logs
export function traceIdFrom(req: { headers: Record<string, string | undefined> }): string {
  return String(req.headers["x-cloud-trace-context"] ?? "").split("/")[0] || "";
}

export function logEvent(severity: "INFO" | "WARNING" | "ERROR", msg: string, fields: Record<string, unknown> = {}) {
  const entry = { severity, msg, ...fields };
  const line = JSON.stringify(entry);
  if (severity === "ERROR") console.error(line);
  else console.log(line);
}
// Example on DB / AI catch:
// logEvent("ERROR", "semantic_search_failed", {
//   route: "/api/search", trace_id: traceIdFrom(req),
//   pg_code: err?.code, pg_detail: err?.detail, error: err?.message, ms,
// });
```

