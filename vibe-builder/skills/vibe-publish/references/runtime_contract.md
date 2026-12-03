# Cloud-Mode Runtime Contract (what the published container can rely on and must do)

`vibe-publisher` renders and deploys the Cloud Run service for you. Your container only has to honour this contract. The server-side policy gate checks the starred (★) items and rejects bundles that violate them.

## What the platform provides

| Env var | Value |
|---|---|
| `PORT` | `8080`. Listen on `0.0.0.0:$PORT`. |
| `VIBE_MODE` | `cloud` (locally, unset or `local`) |
| `DATABASE_URL` | `postgresql://<runtime-role>@127.0.0.1:5432/postgres?connect_timeout=35`. A local sidecar handles IAM auth + mTLS. **No password.** Use it as-is. |
| `VIBE_DB_POOL_MIN` / `VIBE_DB_POOL_MAX` | `0` / `10` |
| `VIBE_STATE_FOLDER` | `gs://<bucket>/tenants/<owner>/<app>/`: the only storage path this app can read or write |
| `VIBE_PROJECT_ID` | housing project id |

Users reach the app only through company sign-in (IAP). Direct `*.run.app` calls without IAP are refused.

## Must do

1. ★ **Shallow health probe.** `GET /_vibe/alive` returns 200 from memory and never touches the database. The database pauses when idle (that's what makes idle apps cost \$0), and SQL in probes, `setInterval`/cron "keep-alive" queries, or background pollers keep it awake forever.
2. **Pool:** `min = $VIBE_DB_POOL_MIN` (0), `max = $VIBE_DB_POOL_MAX` (10), connect timeout ≥ 35 s. Run one pool per process. Don't fork workers that each open a pool.
3. **Cold wake UX:** the first request after an idle period may wait a few seconds while the database resumes. Serve the HTML shell immediately and show a small "waking up…" state while the first API call is pending, and coalesce concurrent wake attempts into one.
4. **Identity:** read the signed-in user from `X-Goog-Authenticated-User-Email` (strip the `accounts.google.com:` prefix). For defense in depth, verify `X-Goog-IAP-JWT-Assertion` (ES256, Google IAP public keys) and use its `email` claim. ★ Never trust `X-User-Email`, `X-Forwarded-User`, query params, or request bodies for identity.
5. ★ **Transaction-local identity for RLS:** every request that touches the DB runs inside a transaction that first executes `SELECT set_config('app.iap_user_email', $1, true)`. Use `true` (transaction-local). `false` leaks one user's identity to the next request on a pooled connection.
6. **No DDL at runtime.** The runtime login can read and write rows (`SELECT/INSERT/UPDATE/DELETE`, sequences) but can't create or alter tables. Don't run `prisma migrate deploy`, `drizzle-kit push`, `create_all()`, or `CREATE TABLE IF NOT EXISTS` at startup in cloud mode. Ship schema changes as new `migrations/NNNN_*.sql` files. Statement timeout is 30 s; idle-in-transaction timeout is 15 s.
7. ★ **Files go to GCS, not the DB.** Write objects under `${VIBE_STATE_FOLDER}assets/<uuid>/<filename>` with the default credentials, and store `gcs_uri text` + `status` (`UPLOADING` → `READY`) in a row. Serve downloads through an app route that first reads the row (so RLS decides access) and then streams the object. ★ No `BYTEA`, base64 data URIs, `make_public()`, or `allUsers`.
8. ★ **Non-destructive schema evolution.** No `DROP TABLE/COLUMN/SCHEMA` or `TRUNCATE`. Retire a table with `ALTER TABLE ... SET SCHEMA _vibe_recycle_bin`, retire a column by renaming it to `_deprecated_<name>`. Bulk deletes over 25% of a table are blocked by the database.
9. ★ **Migrations** are applied in filename order, once each, inside a transaction the publisher manages. They are immutable after publish (edits are rejected by hash), contain no `COMMIT`/`ROLLBACK`/`SET ROLE`, and never touch roles or `_vibe_*` schemas.

## Local ↔ cloud seams (keep both modes working)

```ts
// db.ts: one module, two backends
export const db = process.env.VIBE_MODE === "cloud"
  ? new Pool({ connectionString: process.env.DATABASE_URL, min: 0, max: 10, connectionTimeoutMillis: 35_000 })
  : new PGlite("./data/pgdata");                          // local default (same SQL dialect)

export async function withUser<T>(email: string, fn: (q: Queryable) => Promise<T>): Promise<T> {
  // cloud: BEGIN; SELECT set_config('app.iap_user_email', $1, true); ...; COMMIT
  // local: same statements against PGlite, so RLS policies behave identically
}

// auth.ts
export const currentUser = (req) => process.env.VIBE_MODE === "cloud"
  ? verifiedIapEmail(req)                                  // header + JWT assertion
  : process.env.VIBE_LOCAL_USER ?? "me@localhost";

// files.ts
export const saveFile = process.env.VIBE_MODE === "cloud" ? saveToGcs : saveToDisk;   // ./data/uploads locally
```

Running the same migrations against PGlite locally (`for f in migrations/*.sql`) catches most porting mistakes before the first publish.
